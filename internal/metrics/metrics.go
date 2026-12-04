// Package metrics exposes deckard's Prometheus metrics (spec section 10).
//
// Gauge families that mirror database state (assets, open findings, source
// freshness) are emitted as const metrics at scrape time from a short-lived
// cache, so label sets that disappear from the store disappear from /metrics.
// Counters and histograms fed by the engine live in the registry directly.
package metrics

import (
	"context"
	"runtime"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/chainseer-xyz/deckard/internal/nuclei"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// Recorder is what the engine calls to report activity.
type Recorder interface {
	ObserveScan(check, tier string, d time.Duration, err error)
	ObserveSkip(check, tier, reason string)
	ObserveSync(source string, d time.Duration, ok bool)
	InventoryChange(kind string, n int)
	SetQueueDepth(queue string, n int)
	JobsReclaimed(kind string, n int)
}

// Nop is a Recorder that discards everything.
type Nop struct{}

func (Nop) ObserveScan(string, string, time.Duration, error) {}
func (Nop) ObserveSkip(string, string, string)               {}
func (Nop) ObserveSync(string, time.Duration, bool)          {}
func (Nop) InventoryChange(string, int)                      {}
func (Nop) SetQueueDepth(string, int)                        {}
func (Nop) JobsReclaimed(string, int)                        {}

// StateSource is the slice of store.Store the scrape-time collector needs.
type StateSource interface {
	Stats(ctx context.Context) (store.Stats, error)
	ListSyncs(ctx context.Context) ([]store.SyncStatus, error)
	LastCleanScan(context.Context) (time.Time, error)
}

// Metrics owns the registry and implements Recorder.
type Metrics struct {
	reg *prometheus.Registry

	scanDuration     *prometheus.HistogramVec
	scanErrors       *prometheus.CounterVec
	checksRun        *prometheus.CounterVec
	checksSkipped    *prometheus.CounterVec
	scopeRefusals    *prometheus.CounterVec
	heartbeats       *prometheus.CounterVec
	syncDuration     *prometheus.HistogramVec
	queueDepth       *prometheus.GaugeVec
	invChanges       *prometheus.CounterVec
	reclaimed        *prometheus.CounterVec
	collectErrors    prometheus.Counter
	dispatchFailures prometheus.Counter
	ref              *refdataMetrics

	templateUpdates *prometheus.CounterVec
	newTemplates    prometheus.Counter
	templates       *templateState
	vi              *vulnintelMetrics
	intel           *intelMetrics
	nucleiDuration  *prometheus.HistogramVec
	nucleiTargets   *prometheus.HistogramVec
	nucleiErrors    *prometheus.CounterVec
	nucleiSource    *prometheus.GaugeVec
	nucleiLastTry   prometheus.Gauge
	nucleiLastClean prometheus.Gauge
	nucleiMu        sync.Mutex
}

var _ Recorder = (*Metrics)(nil)

// New builds a registry with Go/process collectors, build info and the
// engine-fed metrics. Call RegisterState to add the store-backed gauges.
func New(version, commit string) *Metrics {
	m := &Metrics{reg: prometheus.NewRegistry(), ref: newRefdataMetrics(), vi: newVulnintelMetrics(), intel: newIntelMetrics()}
	buckets := []float64{.1, .5, 1, 2.5, 5, 10, 30, 60, 120, 300}
	m.scanDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "deckard_scan_duration_seconds", Help: "Duration of check executions.", Buckets: buckets,
	}, []string{"check", "tier"})
	m.scanErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deckard_scan_errors_total", Help: "Check executions that returned an error.",
	}, []string{"check"})
	m.nucleiDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "deckard_nuclei_run_duration_seconds", Help: "Duration of nuclei processes by template source.", Buckets: buckets,
	}, []string{"source"})
	m.nucleiTargets = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "deckard_nuclei_targets_per_run", Help: "Targets handed to each nuclei process.", Buckets: []float64{1, 2, 5, 10, 20, 50},
	}, []string{"source"})
	m.nucleiErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deckard_nuclei_errors_total", Help: "Nuclei process and template errors by reason.",
	}, []string{"reason"})
	m.nucleiSource = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "deckard_nuclei_templates_source", Help: "The template source last used by nuclei (one series is 1).",
	}, []string{"source"})
	m.nucleiLastClean = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "deckard_nuclei_last_clean_run_timestamp", Help: "Unix time of the last successful nuclei run.",
	})
	m.nucleiLastTry = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "deckard_nuclei_last_attempt_timestamp", Help: "Unix time of the last target-bearing nuclei process attempt.",
	})
	for _, source := range []string{"downloaded", "baked", "configured"} {
		m.nucleiSource.WithLabelValues(source)
	}
	m.checksRun = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deckard_checks_run_total", Help: "Check executions.",
	}, []string{"check", "tier"})
	m.checksSkipped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deckard_checks_skipped_total", Help: "Checks skipped before touching the network (for example an owned name on shared CDN infrastructure the tier may not probe). Not runs, not errors.",
	}, []string{"check", "tier", "reason"})
	m.scopeRefusals = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deckard_scope_refusals_total", Help: "Operations the scope guard refused, by tier, target class and reason (logged at WARN at most hourly per target unless anomalous).",
	}, []string{"tier", "class", "reason"})
	m.heartbeats = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deckard_heartbeat_total", Help: "External heartbeat attempts by result: ok, error (ping failed), unhealthy (withheld because deckard is not healthy).",
	}, []string{"result"})
	m.syncDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "deckard_source_sync_duration_seconds", Help: "Duration of source syncs.", Buckets: buckets,
	}, []string{"source"})
	m.queueDepth = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "deckard_queue_depth", Help: "Jobs waiting in a queue.",
	}, []string{"queue"})
	m.invChanges = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deckard_inventory_changes_total", Help: "Inventory changes by type (added, removed, changed, revived).",
	}, []string{"type"})
	m.reclaimed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deckard_jobs_reclaimed_total", Help: "Running jobs moved back to retryable (or finalized, like River's rescuer) because the instance running them stopped heartbeating: an instance died without a graceful stop.",
	}, []string{"kind"})
	m.dispatchFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "deckard_notification_dispatch_failures_total", Help: "Failed scheduled finding notification cycles.",
	})
	m.collectErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "deckard_metrics_collect_errors_total", Help: "Failed refreshes of store-backed gauges.",
	})
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "deckard_build_info", Help: "Build information; value is always 1.",
	}, []string{"version", "commit", "go_version"})
	build.WithLabelValues(version, commit, runtime.Version()).Set(1)

	m.reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.scanDuration, m.scanErrors, m.checksRun, m.checksSkipped, m.scopeRefusals, m.heartbeats, m.syncDuration,
		m.queueDepth, m.invChanges, m.reclaimed, m.collectErrors, m.dispatchFailures, build,
		m.nucleiDuration, m.nucleiTargets, m.nucleiErrors, m.nucleiSource, m.nucleiLastTry, m.nucleiLastClean,
		m.ref.entries, m.ref.total, m.ref,
		m.vi.refresh, m.vi.kevOpen, m.vi,
		m.intel.requests, m.intel.duration,
	)
	m.initTemplateMetrics()
	return m
}

// ObserveNucleiRun records process-level metrics. A zero-duration call is a
// validation event rather than a process execution.
func (m *Metrics) ObserveNucleiRun(d time.Duration, targets int, source string, err error) {
	if source != "downloaded" && source != "baked" && source != "configured" {
		source = "configured"
	}
	m.nucleiMu.Lock()
	for _, known := range []string{"downloaded", "baked", "configured"} {
		value := float64(0)
		if known == source {
			value = 1
		}
		m.nucleiSource.WithLabelValues(known).Set(value)
	}
	m.nucleiMu.Unlock()
	if d > 0 {
		m.nucleiDuration.WithLabelValues(source).Observe(d.Seconds())
	}
	if targets > 0 {
		m.nucleiTargets.WithLabelValues(source).Observe(float64(targets))
		if d > 0 {
			m.nucleiLastTry.Set(float64(time.Now().Unix()))
		}
	}
	if err != nil {
		m.nucleiErrors.WithLabelValues(nuclei.ErrorReason(err)).Inc()
	} else if targets > 0 {
		m.nucleiLastClean.Set(float64(time.Now().Unix()))
	}
}

// Registry returns the underlying registry.
func (m *Metrics) Registry() *prometheus.Registry { return m.reg }

// RegisterState registers the store-backed gauge families.
func (m *Metrics) RegisterState(src StateSource, ttl time.Duration) {
	m.reg.MustRegister(NewCollector(src, ttl, m.collectErrors))
}

// DispatchFailure records one failed scheduled flush, regardless of batch count.
func (m *Metrics) DispatchFailure() { m.dispatchFailures.Inc() }

// ObserveScan records one check execution.
func (m *Metrics) ObserveScan(check, tier string, d time.Duration, err error) {
	m.checksRun.WithLabelValues(check, tier).Inc()
	m.scanDuration.WithLabelValues(check, tier).Observe(d.Seconds())
	if err != nil {
		m.scanErrors.WithLabelValues(check).Inc()
	}
}

// ObserveSkip counts one skipped check.
func (m *Metrics) ObserveSkip(check, tier, reason string) {
	m.checksSkipped.WithLabelValues(check, tier, reason).Inc()
}

// ScopeRefusal counts one scope-guard refusal (scope.WithRefusalObserver).
func (m *Metrics) ScopeRefusal(tier, class, reason string) {
	m.scopeRefusals.WithLabelValues(tier, class, reason).Inc()
}

// InitHeartbeat creates the heartbeat series at zero, so rate and increase
// work from the first failure. Call it only when a heartbeat is configured:
// without one the series stays absent.
func (m *Metrics) InitHeartbeat(results ...string) {
	for _, r := range results {
		m.heartbeats.WithLabelValues(r)
	}
}

// HeartbeatResult counts one heartbeat attempt.
func (m *Metrics) HeartbeatResult(result string) {
	m.heartbeats.WithLabelValues(result).Inc()
}

// ObserveSync records a sync duration. Success freshness comes from the store
// (deckard_source_last_success_timestamp) so it survives restarts.
func (m *Metrics) ObserveSync(source string, d time.Duration, _ bool) {
	m.syncDuration.WithLabelValues(source).Observe(d.Seconds())
}

// InventoryChange counts n inventory changes of the given type.
func (m *Metrics) InventoryChange(kind string, n int) {
	if n > 0 {
		m.invChanges.WithLabelValues(kind).Add(float64(n))
	}
}

// SetQueueDepth sets the depth gauge for a queue.
func (m *Metrics) SetQueueDepth(queue string, n int) {
	m.queueDepth.WithLabelValues(queue).Set(float64(n))
}

// JobsReclaimed counts n jobs of kind reclaimed from a dead instance. n == 0
// creates the series at zero, so increase() sees the first reclaim.
func (m *Metrics) JobsReclaimed(kind string, n int) {
	c := m.reclaimed.WithLabelValues(kind)
	if n > 0 {
		c.Add(float64(n))
	}
}

var (
	descAssets      = prometheus.NewDesc("deckard_assets", "Inventory assets by kind, source and scope.", []string{"kind", "source", "scope"}, nil)
	descOpen        = prometheus.NewDesc("deckard_findings_open", "Open findings by severity and check.", []string{"severity", "check"}, nil)
	descCleanScan   = prometheus.NewDesc("deckard_scan_last_success_timestamp", "Completion time of the most recently started successful stored scan.", nil, nil)
	descSyncWarning = prometheus.NewDesc("deckard_source_sync_warning", "One when the latest source sync recorded a coverage warning.", []string{"source"}, nil)
	descLastOK      = prometheus.NewDesc("deckard_source_last_success_timestamp", "Unix time of the last successful sync per source.", []string{"source"}, nil)
	descLastApplied = prometheus.NewDesc("deckard_source_last_applied_timestamp", "Unix time of the last inventory applied per source, including additions retained during a guarded shrink.", []string{"source"}, nil)
	descShrinkGuard = prometheus.NewDesc("deckard_source_shrink_guard_active", "One when the latest source attempt applied inventory and held retirements for review.", []string{"source"}, nil)
)

// Collector emits store-backed gauges, refreshing at most once per ttl.
type Collector struct {
	src  StateSource
	ttl  time.Duration
	errs prometheus.Counter
	now  func() time.Time

	mu       sync.Mutex
	at       time.Time
	snapshot collectorSnapshot
	loaded   bool
}

type collectorSnapshot struct {
	stats    store.Stats
	syncs    []store.SyncStatus
	lastScan time.Time
}

// NewCollector builds the scrape-time collector. errs may be nil.
func NewCollector(src StateSource, ttl time.Duration, errs prometheus.Counter) *Collector {
	return &Collector{src: src, ttl: ttl, errs: errs, now: time.Now}
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descAssets
	ch <- descOpen
	ch <- descLastOK
	ch <- descLastApplied
	ch <- descShrinkGuard
	ch <- descSyncWarning
	ch <- descCleanScan
}

func (c *Collector) refresh() (collectorSnapshot, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded && c.now().Sub(c.at) < c.ttl {
		return c.snapshot, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var next collectorSnapshot
	var err error
	next.stats, err = c.src.Stats(ctx)
	if err == nil {
		next.syncs, err = c.src.ListSyncs(ctx)
	}
	if err == nil {
		next.lastScan, err = c.src.LastCleanScan(ctx)
	}
	if err == nil {
		c.snapshot, c.at, c.loaded = next, c.now(), true
	}
	if err != nil && c.errs != nil {
		c.errs.Inc()
	}
	// On failure serve the last good snapshot (if any) rather than nothing.
	return c.snapshot, c.loaded
}

// Collect implements prometheus.Collector. store.Stats carries separate
// marginals per dimension, so each deckard_assets / deckard_findings_open series
// sets one label and "all" on the others; sum over a single dimension.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	snapshot, ok := c.refresh()
	if !ok {
		return
	}
	g := prometheus.GaugeValue
	st := snapshot.stats
	if !snapshot.lastScan.IsZero() {
		ch <- prometheus.MustNewConstMetric(descCleanScan, g, float64(snapshot.lastScan.Unix()))
	}
	for k, v := range st.AssetsByKind {
		ch <- prometheus.MustNewConstMetric(descAssets, g, float64(v), k, "all", "all")
	}
	for k, v := range st.AssetsBySource {
		ch <- prometheus.MustNewConstMetric(descAssets, g, float64(v), "all", k, "all")
	}
	for k, v := range st.AssetsByScope {
		ch <- prometheus.MustNewConstMetric(descAssets, g, float64(v), "all", "all", k)
	}
	for k, v := range st.FindingsBySev {
		ch <- prometheus.MustNewConstMetric(descOpen, g, float64(v), k, "all")
	}
	for k, v := range st.FindingsByCheck {
		ch <- prometheus.MustNewConstMetric(descOpen, g, float64(v), "all", k)
	}
	for _, s := range snapshot.syncs {
		warning := float64(0)
		if s.Warning != "" {
			warning = 1
		}
		ch <- prometheus.MustNewConstMetric(descSyncWarning, g, warning, s.Source)
		var guarded float64
		if s.ShrinkGuardActive {
			guarded = 1
		}
		ch <- prometheus.MustNewConstMetric(descShrinkGuard, g, guarded, s.Source)
		if !s.LastApplied.IsZero() {
			ch <- prometheus.MustNewConstMetric(descLastApplied, g, float64(s.LastApplied.Unix()), s.Source)
		}
		if !s.LastOK.IsZero() {
			ch <- prometheus.MustNewConstMetric(descLastOK, g, float64(s.LastOK.Unix()), s.Source)
		}
	}
}
