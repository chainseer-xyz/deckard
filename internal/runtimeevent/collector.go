// Package runtimeevent collects bounded, read-only Tetragon event windows.
package runtimeevent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/chainseer-xyz/deckard/internal/ingest"
	"github.com/chainseer-xyz/deckard/internal/ingest/tetragon"
)

type Collector struct {
	client   kubernetes.Interface
	settings Settings
	now      func() time.Time
}

// Collect accepts only an all-successful, bounded event batch. It does not
// assert runtime coverage: new pods, rotation, restart and outage gaps may exist.
func (c *Collector) Collect(ctx context.Context) (ingest.Request, error) {
	if c == nil || c.client == nil {
		return ingest.Request{}, errors.New("tetragon collector is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, c.settings.Timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return ingest.Request{}, err
	}
	end := c.now().UTC()
	since := metav1.NewTime(end.Add(-c.settings.Lookback))
	pods, err := c.listPods(ctx)
	if err != nil {
		return ingest.Request{}, err
	}
	accumulator, err := tetragon.NewAccumulator(ingest.ParseOptions{Scope: c.settings.ClusterScope})
	if err != nil {
		return ingest.Request{}, err
	}
	defer func() {
		if failures := accumulator.ParseFailures(); failures > 0 {
			slog.Warn("Tetragon export JSON parse failures", "tetragon_parse_failures", failures)
		}
	}()
	err = c.fetchLogs(ctx, pods, &since, accumulator)
	if err != nil {
		return ingest.Request{}, err
	}
	findings, err := accumulator.Findings()
	if err != nil {
		return ingest.Request{}, err
	}
	if err := ctx.Err(); err != nil {
		return ingest.Request{}, err
	}
	report := ingest.Request{Tool: tetragon.Tool, Scope: c.settings.ClusterScope, Complete: false, ObservedAt: &end, Findings: findings}
	if len(ingest.Validate(&report, ingest.Options{Now: end})) != 0 {
		return ingest.Request{}, errors.New("collected runtime envelope failed validation")
	}
	encoded, err := json.Marshal(report)
	if err != nil || len(encoded) > ingest.MaxBodyBytes {
		return ingest.Request{}, errors.New("collected runtime envelope exceeds the wire limit")
	}
	return report, nil
}

func (c *Collector) listPods(ctx context.Context) ([]corev1.Pod, error) {
	pods, err := c.podPages(ctx)
	if err != nil {
		return nil, err
	}
	if len(pods) == 0 {
		return nil, errors.New("tetragon sensor pod set is empty")
	}
	seen := map[string]bool{}
	for _, pod := range pods {
		if pod.Namespace != c.settings.Namespace || pod.Name == "" || pod.UID == "" || seen[pod.Name] {
			return nil, errors.New("tetragon sensor pod identity is invalid or duplicated")
		}
		seen[pod.Name] = true
		found := false
		for _, container := range pod.Spec.Containers {
			if container.Name == c.settings.Container {
				found = true
			}
		}
		if !found {
			return nil, errors.New("configured Tetragon export container is absent")
		}
	}
	sort.Slice(pods, func(i, j int) bool { return pods[i].Name < pods[j].Name })
	return pods, nil
}

func (c *Collector) podPages(ctx context.Context) ([]corev1.Pod, error) {
	var pods []corev1.Pod
	seen := map[string]bool{}
	opts := metav1.ListOptions{LabelSelector: c.settings.Selector}
	for pages := 0; pages <= MaxPods; pages++ {
		opts.Limit = int64(c.settings.MaxPods + 1 - len(pods))
		page, err := c.client.CoreV1().Pods(c.settings.Namespace).List(ctx, opts)
		if err != nil {
			return nil, requestError(ctx, fmt.Sprintf("tetragon pod listing failed (namespace=%q)", c.settings.Namespace), err)
		}
		pods = append(pods, page.Items...)
		if len(pods) > c.settings.MaxPods {
			return nil, errors.New("tetragon sensor pod count exceeds the limit")
		}
		if page.Continue == "" {
			return pods, nil
		}
		if seen[page.Continue] {
			return nil, errors.New("tetragon pod list pagination is inconsistent")
		}
		seen[page.Continue] = true
		opts.Continue = page.Continue
	}
	return nil, errors.New("tetragon pod list pagination exceeds the limit")
}

func (c *Collector) fetchLogs(ctx context.Context, pods []corev1.Pod, since *metav1.Time, accumulator *tetragon.Accumulator) error {
	var total atomic.Int64
	group, workerCtx := errgroup.WithContext(ctx)
	group.SetLimit(c.settings.Concurrency)
	for _, pod := range pods {
		if workerCtx.Err() != nil {
			break
		}
		group.Go(func() error {
			return c.readLog(workerCtx, pod.Name, since, &total, accumulator)
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (c *Collector) readLog(ctx context.Context, pod string, since *metav1.Time, total *atomic.Int64, accumulator *tetragon.Accumulator) error {
	source := fmt.Sprintf("namespace=%s pod=%s container=%s", c.settings.Namespace, pod, c.settings.Container)
	open := func() (io.ReadCloser, error) {
		return c.client.CoreV1().Pods(c.settings.Namespace).GetLogs(pod, &corev1.PodLogOptions{
			Container: c.settings.Container, SinceTime: since,
		}).Stream(ctx)
	}
	stream, err := open()
	if err != nil {
		failure := requestError(ctx, "tetragon pod log request failed", err)
		return accumulator.RejectFrom(source, failure.Error(), failure)
	}
	defer func() { _ = stream.Close() }()
	reader := &budgetReader{Reader: stream, total: total, limit: c.settings.MaxTotalBytes, podLimit: c.settings.MaxPodBytes}
	return accumulator.AddStreamWithReplay(ctx, reader, source, func() (io.Reader, error) {
		_ = stream.Close()
		replay, err := open()
		if err != nil {
			return nil, requestError(ctx, "tetragon pod log replay request failed", err)
		}
		stream = replay
		reader.Reader = replay
		return reader, nil
	})

}

type logLimitError string

func (e logLimitError) Error() string { return string(e) }

const (
	errPodLogLimit   logLimitError = "tetragon per-pod log bound exceeded"
	errTotalLogLimit logLimitError = "tetragon aggregate log bound exceeded"
)

type budgetReader struct {
	io.Reader
	total    *atomic.Int64
	limit    int64
	podLimit int64
	podBytes int64
}

func (r *budgetReader) Read(p []byte) (int, error) {
	if len(p) > 32<<10 {
		p = p[:32<<10]
	}
	n, err := r.Reader.Read(p)
	r.podBytes += int64(n)
	if r.podBytes > r.podLimit {
		return n, &tetragon.ReadLimitError{LimitBytes: r.podLimit, Cause: errPodLogLimit}
	}
	if r.total.Add(int64(n)) > r.limit {
		return n, &tetragon.ReadLimitError{LimitBytes: r.limit, Aggregate: true, Cause: errTotalLogLimit}
	}
	return n, err
}

// The API error retains machine-readable status/context, never response text.
type requestFailure struct {
	message string
	cause   error
}

func (e *requestFailure) Error() string { return e.message }
func (e *requestFailure) Unwrap() error { return e.cause }

func requestError(ctx context.Context, message string, cause error) error {
	cause = errors.Join(cause, ctx.Err())
	reason := "transport"
	var timeout net.Error
	switch {
	case apierrors.IsForbidden(cause):
		reason = "forbidden"
	case apierrors.IsNotFound(cause):
		reason = "notfound"
	case errors.Is(cause, context.DeadlineExceeded), apierrors.IsTimeout(cause), apierrors.IsServerTimeout(cause), errors.As(cause, &timeout) && timeout.Timeout():
		reason = "timeout"
	case errors.Is(cause, context.Canceled):
		reason = "canceled"
	}
	return &requestFailure{message: message + " (" + reason + ")", cause: cause}
}
