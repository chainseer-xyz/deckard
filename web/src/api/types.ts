// Wire types. Mirror the json tags in internal/model/model.go and
// internal/store/store.go. Timestamps are RFC 3339 strings.

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type AssessmentTool = 'zgrab2' | 'zap' | 'strix';
export interface AssessmentCapabilities {
  enabled: boolean;
  tools: AssessmentTool[];
  results_additive: boolean;
  timeout_seconds: number;
}
export interface AssessmentSession {
  id: string;
  tool: AssessmentTool;
  asset_ids: number[];
  status: 'starting' | 'running' | 'complete' | 'partial' | 'failed';
  reason?: string;
  cleanup_pending?: boolean;
  created_at: string;
  expires_at: string;
}
export const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
export const severityRank = (s: string): number => SEVERITIES.indexOf(s as Severity);

export type AssetKind =
  | 'zone'
  | 'hostname'
  | 'ip'
  | 'service'
  | 'url'
  | 'certificate'
  | 'cloud_resource'
  | 'workload'
  | 'container_image'
  | 'package';
export const ASSET_KINDS: AssetKind[] = [
  'zone',
  'hostname',
  'ip',
  'service',
  'url',
  'certificate',
  'cloud_resource',
  'workload',
  'container_image',
  'package',
];

/** Metadata and external-report assets refresh through their producer, not probes. */
export const isProbeTarget = (asset: Pick<Asset, 'kind' | 'source'>): boolean =>
  ['zone', 'hostname', 'ip', 'service', 'url'].includes(asset.kind) && !asset.source.startsWith('ingest:');

export type ScopeClass = 'owned' | 'shared' | 'external' | 'excluded';
export const SCOPES: ScopeClass[] = ['owned', 'shared', 'external', 'excluded'];

export type FindingStatus =
  | 'open'
  | 'acknowledged'
  | 'suppressed'
  | 'false_positive'
  | 'resolved';
export const STATUSES: FindingStatus[] = [
  'open',
  'acknowledged',
  'suppressed',
  'false_positive',
  'resolved',
];

export type RelationType = string;

/** Facts from one inventory source, before canonical projection. */
export interface SourceFact {
  zone?: string;
  attrs?: Record<string, unknown>;
}

export interface Asset {
  id: number;
  kind: AssetKind;
  key: string;
  source: string;
  /** All sources reporting this identity; source remains the canonical source. */
  reporters?: string[];
  source_facts?: Record<string, SourceFact>;
  scope: ScopeClass;
  zone?: string;
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
  removed_at?: string | null;
  /** Included in asset-list responses when include_summary is true. */
  open_findings?: number;
  top_severity?: Severity;
  last_scan?: string | null;
}

export interface FindingGroup {
  key: string;
  label: string;
  total: number;
  counts: Record<Severity, number>;
  top: Severity;
}

export interface Finding {
  id: number;
  fingerprint: string;
  check: string;
  asset_id: number;
  asset_key: string;
  zone?: string;
  source?: string;
  severity: Severity;
  title: string;
  description: string;
  evidence?: Record<string, unknown>;
  remediation?: string;
  tags?: string[];
  status: FindingStatus;
  first_seen: string;
  last_seen: string;
  resolved_at?: string | null;
  missed_runs: number;
  reopened_count: number;
  suppressed_until?: string | null;
  suppression_note?: string;
}

export interface Observation {
  asset_id: number;
  check: string;
  data: Record<string, unknown>;
  observed_at: string;
}

export interface Baseline {
  asset_id: number;
  check: string;
  data: Record<string, unknown>;
  stable: boolean;
  consistent: number;
  updated_at: string;
}

/** Normalised edge; the wire form is `{direction, type, asset}` (see api.asset). */
export interface AssetEdge {
  other: Asset;
  type: RelationType;
  outbound: boolean;
}

export interface AssetDetail {
  asset: Asset;
  edges: AssetEdge[];
  observations: Observation[];
  baselines: Baseline[];
  findings: Finding[];
}

export interface GraphNode {
  id: number;
  kind: AssetKind;
  key: string;
  scope: ScopeClass;
}
export interface GraphEdge {
  from: number;
  to: number;
  type: RelationType;
}
export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated?: boolean;
}

export interface ChangeEvent {
  id: number;
  type: string;
  subject: string;
  data?: Record<string, unknown>;
  at: string;
}

export interface PatrolPage {
  since: string;
  until: string;
  counts: Record<string, number>;
  items: ChangeEvent[];
  next_cursor?: string;
}

export interface SyncStatus {
  source: string;
  type: string;
  last_run: string;
  last_ok: string;
  last_applied?: string;
  shrink_guard_active?: boolean;
  error?: string;
  /** Set when the last run succeeded with caveats, e.g. partial discovery (removals skipped). */
  warning?: string;
  asset_count: number;
  duration_ms: number;
  remote_only?: boolean;
  expected_interval_seconds?: number;
}

export interface ScanRun {
  id: number;
  asset_id: number;
  check: string;
  tier: string;
  started_at: string;
  duration_ms: number;
  error?: string;
  findings: number;
}

export interface CollectorState {
  tool: string;
  scope: string;
  last_report?: string;
  last_complete?: string;
  expected_interval_seconds: number;
  health: 'never' | 'healthy' | 'stale' | 'reporting';
  coverage: 'never' | 'complete' | 'incomplete' | 'event_only';
  open_findings: number;
}

export interface Stats {
  assets_by_kind: Record<string, number>;
  assets_by_source: Record<string, number>;
  assets_by_scope: Record<string, number>;
  findings_by_severity: Record<string, number>;
  findings_by_check: Record<string, number>;
}

export interface Me {
  identity: string;
  can_write: boolean;
  /** Present for cookie sessions; echoed back as X-CSRF-Token on writes. */
  csrf_token?: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export type FindingAction = 'acknowledge' | 'suppress' | 'false-positive' | 'reopen' | 'resolve';
export interface FindingActionBody {
  note: string;
  until?: string;
}
