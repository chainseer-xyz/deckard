package finding_test

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/chainseer-xyz/deckard/internal/api/fakestore"
	"github.com/chainseer-xyz/deckard/internal/finding"
	"github.com/chainseer-xyz/deckard/internal/metrics"
	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/notify"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// dstore is a minimal in-memory Store for dispatcher tests; unimplemented
// methods panic via the nil embedded interface.
type dstore struct {
	store.Store
	history    fakestore.NotificationHistory
	mu         sync.Mutex
	open       []model.Finding
	resolved   []model.Finding
	expired    int
	sinceSeen  []time.Time
	listErr    error
	resolveErr error
	listCalls  int
}

func (s *dstore) ExpireSuppressions(context.Context, time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expired++
	return 0, nil
}
func (s *dstore) ListFindings(context.Context, store.FindingFilter) ([]model.Finding, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listCalls++
	return append([]model.Finding(nil), s.open...), len(s.open), s.listErr
}
func (s *dstore) ListNotificationPage(_ context.Context, q store.NotificationQuery) ([]model.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	candidates, err := s.open, s.listErr
	if q.Status == model.StatusResolved {
		candidates, err = s.resolved, s.resolveErr
		s.sinceSeen = append(s.sinceSeen, q.ResolvedSince)
	}
	if err != nil {
		return nil, err
	}
	var rows []model.Finding
	for _, f := range candidates {
		if f.ID > q.AfterID && s.history.Due(q, f) {
			rows = append(rows, f)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows[:min(len(rows), q.Limit)], nil
}

func (s *dstore) ListRetiredNotifications(_ context.Context, q store.NotificationQuery) ([]model.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.history.Retired(q, func(id int64) (model.Finding, bool) {
		for _, group := range [][]model.Finding{s.open, s.resolved} {
			for _, f := range group {
				if f.ID == id {
					return f, true
				}
			}
		}
		return model.Finding{ID: id}, false
	}), nil
}

func (s *dstore) RecordNotifications(_ context.Context, notifier string, fs []model.Finding, at time.Time, active bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.history.Record(notifier, fs, at, active)
	return nil
}

type fnotifier struct {
	name      string
	floor     model.Severity
	mu        sync.Mutex
	fail      bool
	failAfter int // >0: succeed for this many calls, then fail (until setFail(false))
	pan       bool
	hang      bool
	started   chan struct{}
	open      [][]int64
	res       [][]int64
}

func (n *fnotifier) Name() string { return n.name }
func (n *fnotifier) SeverityFloor() model.Severity {
	if n.floor == "" {
		return model.SeverityInfo
	}
	return n.floor
}
func (n *fnotifier) Notify(ctx context.Context, open, resolved []model.Finding) error {
	n.mu.Lock()
	n.open = append(n.open, ids(open))
	n.res = append(n.res, ids(resolved))
	fail, pan, hang := n.fail, n.pan, n.hang
	started := n.started
	if n.failAfter > 0 && len(n.open) > n.failAfter {
		fail = true
	}
	n.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if pan {
		panic("boom")
	}
	if hang {
		<-ctx.Done()
		return ctx.Err()
	}
	if fail {
		return errors.New("alertmanager unreachable")
	}
	return nil
}
func (n *fnotifier) setFail(v bool) {
	n.mu.Lock()
	n.fail = v
	if !v {
		n.failAfter = 0
	}
	n.mu.Unlock()
}
func (n *fnotifier) calls() int { n.mu.Lock(); defer n.mu.Unlock(); return len(n.open) }
func (n *fnotifier) lastRes() []int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.res[len(n.res)-1]
}

func ids(fs []model.Finding) []int64 {
	out := []int64{}
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func resolvedF(id int64, at time.Time) model.Finding {
	return model.Finding{ID: id, Status: model.StatusResolved, ResolvedAt: &at}
}

func eq(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFlushRenewsUnchangedOpenAfterResendInterval(t *testing.T) {
	clk := &clock{epoch}
	st := &dstore{open: []model.Finding{{ID: 1}, {ID: 2}}}
	n := &fnotifier{name: "am"}
	d := finding.NewDispatcher(st, notifyN{n}.list(), 4*time.Minute, quiet, finding.WithClock(clk.now))
	for i := 0; i < 3; i++ {
		if err := d.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		clk.advance(2 * time.Minute)
	}
	if n.calls() != 2 || !eq(n.open[1], []int64{1, 2}) {
		t.Fatalf("unchanged findings should renew at the resend interval: %v", n.open)
	}
	if st.expired != 3 {
		t.Fatalf("suppressions must expire each cycle: %d", st.expired)
	}
}

// notifyN is a tiny helper to build []notify.Notifier from fakes.
type notifyN []*fnotifier

func (l notifyN) list() []notify.Notifier {
	out := make([]notify.Notifier, len(l))
	for i, n := range l {
		out[i] = n
	}
	return out
}

func TestResolvedResentUntilEachNotifierSucceeds(t *testing.T) {
	clk := &clock{epoch}
	good := &fnotifier{name: "good"}
	bad := &fnotifier{name: "bad", fail: true}
	st := &dstore{resolved: []model.Finding{resolvedF(7, epoch.Add(time.Second))}}
	d := finding.NewDispatcher(st, notifyN{good, bad}.list(), 4*time.Minute, quiet, finding.WithClock(clk.now))
	clk.advance(time.Minute)

	err := d.Flush(context.Background())
	if err == nil {
		t.Fatal("failing notifier must surface an error")
	}
	if !eq(good.lastRes(), []int64{7}) || !eq(bad.lastRes(), []int64{7}) {
		t.Fatalf("both get the notice: %v %v", good.res, bad.res)
	}

	// Next cycle: good already acknowledged (no call: nothing open/pending),
	// bad is retried with the same resolved finding.
	clk.advance(2 * time.Minute)
	_ = d.Flush(context.Background())
	if good.calls() != 1 {
		t.Fatalf("good must not be re-sent a delivered resolution: %d calls", good.calls())
	}
	if bad.calls() != 2 || !eq(bad.lastRes(), []int64{7}) {
		t.Fatalf("bad must be retried: %v", bad.res)
	}

	// bad recovers: gets it once more, then never again.
	bad.setFail(false)
	clk.advance(2 * time.Minute)
	if err := d.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	callsAfter := bad.calls()
	clk.advance(2 * time.Minute)
	_ = d.Flush(context.Background())
	if bad.calls() != callsAfter {
		t.Fatal("resolution re-sent after success")
	}
}

func TestFailingNotifierDoesNotBlockOthers(t *testing.T) {
	st := &dstore{open: []model.Finding{{ID: 1}}}
	pan := &fnotifier{name: "pan", pan: true}
	hang := &fnotifier{name: "hang", hang: true}
	ok := &fnotifier{name: "ok"}
	d := finding.NewDispatcher(st, notifyN{pan, hang, ok}.list(), time.Minute, quiet, finding.WithNotifyTimeout(50*time.Millisecond))
	err := d.Flush(context.Background())
	if err == nil || ok.calls() != 1 {
		t.Fatalf("err=%v ok.calls=%d", err, ok.calls())
	}
}

func TestSlowNotifierDoesNotDelayHealthyNotifier(t *testing.T) {
	st := &dstore{open: []model.Finding{{ID: 1}}}
	slowStarted := make(chan struct{}, 1)
	fastStarted := make(chan struct{}, 1)
	slow := &fnotifier{name: "slow", hang: true, started: slowStarted}
	fast := &fnotifier{name: "fast", started: fastStarted}
	d := finding.NewDispatcher(st, notifyN{slow, fast}.list(), time.Minute, quiet, finding.WithNotifyTimeout(2*time.Second))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Flush(ctx) }()
	select {
	case <-slowStarted:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("slow notifier did not start")
	}
	select {
	case <-fastStarted:
	case <-time.After(200 * time.Millisecond):
		cancel()
		<-done
		t.Fatal("slow notifier blocked the healthy notifier")
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancelled slow notifier should surface an error")
	}
}

func TestResolvedLookbackShrinksAfterAllSucceed(t *testing.T) {
	clk := &clock{epoch}
	st := &dstore{open: []model.Finding{{ID: 1}}}
	n := &fnotifier{name: "n"}
	d := finding.NewDispatcher(st, notifyN{n}.list(), 4*time.Minute, quiet, finding.WithClock(clk.now))
	_ = d.Flush(context.Background())
	clk.advance(30 * time.Minute)
	_ = d.Flush(context.Background())
	clk.advance(30 * time.Minute)
	_ = d.Flush(context.Background())
	last := st.sinceSeen[len(st.sinceSeen)-1]
	if !last.After(epoch) || last.After(clk.t) {
		t.Fatalf("lookback should advance but stay <= now: %v", last)
	}
	// With a failing notifier and pending work the watermark must not move.
	n.setFail(true)
	st.resolved = []model.Finding{resolvedF(9, clk.t)}
	clk.advance(10 * time.Minute)
	_ = d.Flush(context.Background())
	first := st.sinceSeen[len(st.sinceSeen)-1]
	clk.advance(10 * time.Minute)
	_ = d.Flush(context.Background())
	clk.advance(10 * time.Minute)
	_ = d.Flush(context.Background())
	if got := st.sinceSeen[len(st.sinceSeen)-1]; !got.Equal(first) {
		t.Fatalf("watermark advanced despite failure: %v -> %v", first, got)
	}
}

func TestReresolvedFindingIsNotifiedAgain(t *testing.T) {
	clk := &clock{epoch}
	n := &fnotifier{name: "n"}
	st := &dstore{resolved: []model.Finding{resolvedF(3, epoch.Add(time.Second))}}
	d := finding.NewDispatcher(st, notifyN{n}.list(), 4*time.Minute, quiet, finding.WithClock(clk.now))
	clk.advance(time.Minute)
	_ = d.Flush(context.Background())
	// Same id resolves again later (reopened in between): new resolved_at.
	st.resolved = []model.Finding{resolvedF(3, clk.t.Add(time.Second))}
	clk.advance(time.Minute)
	_ = d.Flush(context.Background())
	if n.calls() != 2 || !eq(n.lastRes(), []int64{3}) {
		t.Fatalf("second resolution must be notified: %v", n.res)
	}
}

func TestFlushStoreErrorsAndNoNotifiers(t *testing.T) {
	st := &dstore{listErr: errors.New("db down")}
	n := &fnotifier{name: "am"}
	d := finding.NewDispatcher(st, notifyN{n}.list(), time.Minute, nil)
	if err := d.Flush(context.Background()); err == nil {
		t.Fatal("list error must surface")
	}
	st.listErr, st.resolveErr = nil, errors.New("db down")
	if err := d.Flush(context.Background()); err == nil {
		t.Fatal("resolved error must surface")
	}
	st.resolveErr = nil
	d = finding.NewDispatcher(st, nil, time.Minute, nil)
	if err := d.Flush(context.Background()); err != nil {
		t.Fatalf("no notifiers is not an error: %v", err)
	}
}

type fticker struct {
	c       chan time.Time
	stopped bool
}

func (f *fticker) C() <-chan time.Time { return f.c }
func (f *fticker) Stop()               { f.stopped = true }

func TestRunTicksUntilCancelled(t *testing.T) {
	st := &dstore{open: []model.Finding{{ID: 1}}}
	n := &fnotifier{name: "n"}
	ft := &fticker{c: make(chan time.Time)}
	var gotInterval time.Duration
	failed := make(chan struct{}, 1)
	meter := metrics.New("test", "test")
	d := finding.NewDispatcher(st, notifyN{n}.list(), 10*time.Second, quiet,
		finding.WithTicker(func(iv time.Duration) finding.Ticker { gotInterval = iv; return ft }),
		finding.WithDispatchFailure(func() {
			meter.DispatchFailure()
			failed <- struct{}{}
		}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()

	waitCalls := func(want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for n.calls() < want {
			if time.Now().After(deadline) {
				t.Fatalf("want %d calls, have %d", want, n.calls())
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitCalls(1) // immediate flush
	n.setFail(true)
	st.mu.Lock()
	st.open = append(st.open, model.Finding{ID: 2})
	st.mu.Unlock()
	ft.c <- epoch
	select {
	case <-failed:
	case <-time.After(2 * time.Second):
		t.Fatal("failed dispatch cycle went unreported")
	}
	waitCalls(2)
	cancel()
	<-done
	if !ft.stopped || gotInterval != 5*time.Second {
		t.Fatalf("stopped=%v interval=%v", ft.stopped, gotInterval)
	}
	families, err := meter.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "deckard_notification_dispatch_failures_total" && family.GetMetric()[0].GetCounter().GetValue() == 1 {
			return
		}
	}
	t.Fatal("expected one failed dispatch cycle in the metrics registry")
}

func TestRunIntervalMinimumAndRealTicker(t *testing.T) {
	st := &dstore{}
	var iv time.Duration
	d := finding.NewDispatcher(st, nil, 500*time.Millisecond, quiet,
		finding.WithTicker(func(x time.Duration) finding.Ticker { iv = x; return &fticker{c: make(chan time.Time)} }))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.Run(ctx)
	if iv != time.Second {
		t.Fatalf("minimum interval is 1s, got %v", iv)
	}
	// default real ticker path
	d = finding.NewDispatcher(st, nil, 2*time.Second, quiet)
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	d.Run(ctx)
}
