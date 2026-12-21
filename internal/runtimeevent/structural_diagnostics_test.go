package runtimeevent

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCollectSkipsTruncatedJSONAndWarnsOnce(t *testing.T) {
	client := fixtureClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/tetragon/pods":
			writePods(w, sensorPod("sensor-a"), sensorPod("sensor-b"))
		case "/api/v1/namespaces/tetragon/pods/sensor-a/log":
			_, _ = w.Write([]byte(nativeEvent + "\n"))
		case "/api/v1/namespaces/tetragon/pods/sensor-b/log":
			later := strings.ReplaceAll(nativeEvent, "12:04:00Z", "12:04:30Z")
			_, _ = w.Write([]byte("\n  {\"SECRET\":\r\n" + later + "\n" + later + "\n{\"SECRET\":"))
		default:
			t.Error("unexpected Kubernetes request")
			http.NotFound(w, r)
		}
	})
	collector, err := New(client, validSettings(), WithClock(func() time.Time {
		return time.Date(2026, 10, 14, 12, 5, 0, 0, time.UTC)
	}))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	report, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete || len(report.Findings) != 1 || report.Findings[0].Evidence["runtime_batch_count"] != int64(2) {
		t.Fatal("expected both sensors' valid events in one incomplete report")
	}
	var warning struct {
		Level, Source       string
		Count, Line, Offset int
	}
	if err := json.Unmarshal(logs.Bytes(), &warning); err != nil {
		t.Fatalf("expected one warning: %v", err)
	}
	if warning.Level != "WARN" || warning.Count != 2 || warning.Source != "namespace=tetragon pod=sensor-b container=export-stdout" || warning.Line != 2 || warning.Offset != 10 {
		t.Fatal("incorrect skipped-line diagnostics")
	}
	for _, sensitive := range []string{"SECRET", "process_kprobe", "sensitive-file-write", "pod-123"} {
		if strings.Contains(logs.String(), sensitive) {
			t.Fatal("warning exposed event content")
		}
	}
}
