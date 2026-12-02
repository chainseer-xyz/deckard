package finding

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/notify"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// defaultBatchSize bounds the open findings per Notify call so a large open
// set never becomes one giant request.
const defaultBatchSize = 100

type severityFloorNotifier interface {
	SeverityFloor() model.Severity
}

// Dispatcher periodically pushes the current open findings and recent
// resolutions to every notifier.
type Dispatcher struct {
	st        store.Store
	notifiers []notify.Notifier
	resend    time.Duration
	log       *slog.Logger
	opts      options
	sup       *Suppressor

	mu    sync.Mutex // serialises Flush
	since time.Time  // overlap for recent recoveries without a recorded assertion
}

// NewDispatcher builds a Dispatcher. resend is notify.resend; the loop ticks
// at resend/2 bounded to [1s, 1m].
func NewDispatcher(st store.Store, notifiers []notify.Notifier, resend time.Duration, log *slog.Logger, opts ...Option) *Dispatcher {
	if log == nil {
		log = slog.Default()
	}
	o := buildOptions(opts)
	if !o.enricherSet && st != nil {
		o.enricher = NewEnricher(st)
	}
	if o.batchSize < 1 {
		o.batchSize = defaultBatchSize
	}
	sup, err := NewSuppressor(o.suppressions)
	if err != nil {
		log.Error("finding: invalid suppressions ignored entirely by dispatcher", "err", err)
		sup = &Suppressor{}
	}
	return &Dispatcher{st: st, notifiers: notifiers, resend: resend, log: log, opts: o, sup: sup, since: o.now().Add(-2 * resend)}
}

func (d *Dispatcher) interval() time.Duration {
	iv := d.resend / 2
	if iv < time.Second {
		iv = time.Second
	}
	return min(iv, time.Minute)
}

// Run flushes immediately and then on every tick until ctx is done.
func (d *Dispatcher) Run(ctx context.Context) {
	tk := d.opts.newTicker(d.interval())
	defer tk.Stop()
	for {
		if err := d.Flush(ctx); err != nil && ctx.Err() == nil {
			if d.opts.onDispatchFailure != nil {
				d.opts.onDispatchFailure()
			}
			d.log.Warn("finding: notification cycle had failures", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tk.C():
		}
	}
}

// Flush performs one cycle: expire suppressions, load OPEN findings and
// recent resolutions, and call every notifier concurrently. A failing
// notifier does not affect the others; its resolved notices are retried next
// cycle until it succeeds once. The returned error joins notifier failures.
func (d *Dispatcher) Flush(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cycleStart := d.opts.now()

	if n, err := d.st.ExpireSuppressions(ctx, cycleStart); err != nil {
		d.log.Warn("finding: expire suppressions", "err", err)
	} else if n > 0 {
		d.log.Info("finding: suppressions expired", "count", n)
	}
	if len(d.notifiers) == 0 {
		return nil
	}
	errs := make([]error, len(d.notifiers))
	var wg sync.WaitGroup
	for i, n := range d.notifiers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = d.dispatchNotifier(ctx, n, cycleStart)
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// A resolution may commit after its timestamp. Overlap the next query;
	// the database acknowledges successful deliveries independently per notifier.
	if since := cycleStart.Add(-2 * d.resend); since.After(d.since) {
		d.since = since
	}
	return nil
}

func (d *Dispatcher) dispatchNotifier(ctx context.Context, n notify.Notifier, now time.Time) error {
	query := store.NotificationQuery{
		Notifier: n.Name(), Floor: notifierSeverityFloor(n), Limit: d.opts.batchSize,
		RefreshBefore: now.Add(-d.resend), ResolvedSince: d.since,
	}
	if ex, ok := n.(interface{ ExcludedChecks() []string }); ok {
		query.ExcludedChecks = ex.ExcludedChecks()
	}
	if err := d.withdraw(ctx, n, query, now); err != nil {
		return err
	}
	openQuery, resolvedQuery := query, query
	openQuery.Status, resolvedQuery.Status = model.StatusOpen, model.StatusResolved
	openDone, resolvedDone := false, false
	for !openDone || !resolvedDone {
		open, err := d.page(ctx, &openQuery, &openDone)
		if err != nil {
			return err
		}
		resolved, err := d.page(ctx, &resolvedQuery, &resolvedDone)
		if err != nil {
			return err
		}
		open = d.opts.enricher.Enrich(ctx, d.dropSuppressed(open, now))
		if len(open)+len(resolved) == 0 {
			continue
		}
		nctx, cancel := context.WithTimeout(ctx, d.opts.notifyTimeout)
		err = safeNotify(nctx, n, open, resolved, false)
		cancel()
		if err != nil {
			return fmt.Errorf("notifier %s: %w", n.Name(), err)
		}
		if err := d.record(ctx, n, open, now, true); err != nil {
			return err
		}
		if err := d.record(ctx, n, resolved, now, false); err != nil {
			return err
		}
	}
	return nil
}

func (d *Dispatcher) withdraw(ctx context.Context, n notify.Notifier, q store.NotificationQuery, now time.Time) error {
	for {
		rows, err := d.st.ListRetiredNotifications(ctx, q)
		if err != nil {
			return fmt.Errorf("notifier %s: list retired alerts: %w", n.Name(), err)
		}
		if len(rows) == 0 {
			return nil
		}
		nctx, cancel := context.WithTimeout(ctx, d.opts.notifyTimeout)
		err = safeNotify(nctx, n, nil, rows, true)
		cancel()
		if err != nil {
			return fmt.Errorf("notifier %s: withdraw alerts: %w", n.Name(), err)
		}
		if err := d.record(ctx, n, rows, now, false); err != nil {
			return err
		}
		if len(rows) < q.Limit {
			return nil
		}
		q.AfterID = rows[len(rows)-1].ID
	}
}

func (d *Dispatcher) record(ctx context.Context, n notify.Notifier, fs []model.Finding, now time.Time, active bool) error {
	if len(fs) == 0 {
		return nil
	}
	if err := d.st.RecordNotifications(ctx, n.Name(), fs, now, active); err != nil {
		return fmt.Errorf("notifier %s: record delivery: %w", n.Name(), err)
	}
	return nil
}

func (d *Dispatcher) page(ctx context.Context, q *store.NotificationQuery, done *bool) ([]model.Finding, error) {
	if *done {
		return nil, nil
	}
	rows, err := d.st.ListNotificationPage(ctx, *q)
	if err != nil {
		return nil, fmt.Errorf("notifier %s: list %s findings after %d: %w", q.Notifier, q.Status, q.AfterID, err)
	}
	if len(rows) > 0 {
		q.AfterID = rows[len(rows)-1].ID
	}
	*done = len(rows) < q.Limit
	return rows, nil
}

func notifierSeverityFloor(n notify.Notifier) model.Severity {
	if f, ok := n.(severityFloorNotifier); ok {
		if floor := f.SeverityFloor(); floor.Valid() {
			return floor
		}
	}
	return model.SeverityInfo
}

// dropSuppressed removes findings that match a configured suppression: the
// Processor suppresses them right after reconciling, but a flush in between
// must not alert on them.
func (d *Dispatcher) dropSuppressed(open []model.Finding, now time.Time) []model.Finding {
	if len(d.sup.rules) == 0 {
		return open
	}
	out := open[:0:0]
	for _, f := range open {
		if _, _, ok := d.sup.Match(f, now); ok {
			continue
		}
		out = append(out, f)
	}
	return out
}

func safeNotify(ctx context.Context, n notify.Notifier, open, resolved []model.Finding, withdraw bool) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	if w, ok := n.(interface {
		Withdraw(context.Context, []model.Finding) error
	}); withdraw && ok {
		return w.Withdraw(ctx, resolved)
	}
	return n.Notify(ctx, open, resolved)
}
