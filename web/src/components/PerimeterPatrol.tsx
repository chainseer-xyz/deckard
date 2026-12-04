import { useState } from 'react';
import { Link } from 'react-router-dom';
import { usePatrol } from '../api/hooks';
import type { ChangeEvent } from '../api/types';
import { absTime, relTime, titleCase } from '../lib/format';
import { Card, Empty, ErrorBox, Loading } from './ui';

const assetChanges: Record<string, string> = {
  asset_added: 'Added',
  asset_changed: 'Changed',
  asset_removed: 'Removed',
  asset_revived: 'Reappeared',
};

const findingChanges = {
  finding_opened: 'Opened',
  finding_reopened: 'Reopened',
  finding_resolved: 'Resolved',
};

function ChangeCounts({ title, labels, counts }: {
  title: string;
  labels: Record<string, string>;
  counts: Record<string, number>;
}) {
  return (
    <div className="px-3 py-2">
      <h3 className="mb-1 text-xs font-semibold">{title}</h3>
      <dl className="space-y-1">
        {Object.entries(labels).map(([type, label]) => (
          <div key={type} className="flex justify-between gap-3 text-sm">
            <dt className="text-muted">{label}</dt>
            <dd className="font-mono tabular-nums">{(counts[type] ?? 0).toLocaleString()}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function PatrolRow({ event, now }: { event: ChangeEvent; now: number }) {
  const { kind, source, asset_id: assetID, scope, previous_scope: previousScope } = event.data ?? {};
  const action = assetChanges[event.type] ?? titleCase(event.type);
  const scopeChange = typeof previousScope === 'string' && typeof scope === 'string' && previousScope !== scope
    ? `Scope changed from ${previousScope} to ${scope}`
    : undefined;
  return (
    <li className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-3 gap-y-1 px-3 py-2 text-sm">
      <div className="min-w-0 break-all font-mono">
        {typeof assetID === 'number' && Number.isSafeInteger(assetID) && assetID > 0
          ? <Link to={`/assets/${assetID}`} className="text-accent hover:underline">{event.subject}</Link>
          : event.subject}
      </div>
      <time className="text-xs text-muted" dateTime={event.at} title={absTime(event.at)}>{relTime(event.at, now)}</time>
      <div className="col-span-2 flex flex-wrap items-baseline gap-x-2 text-xs">
        {(!scopeChange || event.type !== 'asset_changed') && <span className="font-semibold">{action}</span>}
        {scopeChange && <span className="font-semibold">{scopeChange}</span>}
        {typeof kind === 'string' && <span className="text-muted">{kind}</span>}
        {typeof source === 'string' && source && <span className="break-all text-muted">· {source}</span>}
      </div>
    </li>
  );
}

export function PerimeterPatrol({ now }: { now: number }) {
  const [history, setHistory] = useState<string[]>([]);
  const cursor = history.at(-1);
  const patrol = usePatrol(cursor);
  const page = patrol.data;
  const next = page?.next_cursor;

  return (
    <div className="grid items-start gap-4 lg:grid-cols-[2fr_1fr]">
      <Card title="Owned network changes" right={<span className="text-xs text-muted">Last 24 hours</span>}>
        {patrol.isLoading && <Loading label="Loading changes" />}
        {patrol.isError && <ErrorBox error={patrol.error} onRetry={() => void patrol.refetch()} />}
        {page && (page.items.length === 0
          ? <Empty>No owned network assets changed in this period.</Empty>
          : <ul className="divide-y divide-line">{page.items.map((event) => <PatrolRow key={event.id} event={event} now={now} />)}</ul>)}
        {(cursor || next) && (
          <nav aria-label="Network change pages" className="flex flex-wrap items-center gap-2 border-t border-line px-3 py-2">
            {cursor && <button className="btn btn-sm" onClick={() => setHistory([])}>Newest</button>}
            {history.length > 1 && <button className="btn btn-sm" onClick={() => setHistory((prev) => prev.slice(0, -1))}>Newer</button>}
            {next && <button className="btn btn-sm ml-auto" onClick={() => setHistory((prev) => [...prev, next])}>Older</button>}
          </nav>
        )}
      </Card>
      {page && (
        <Card title="All changes in 24 hours">
          <div className="grid grid-cols-2 divide-x divide-line lg:grid-cols-1 lg:divide-x-0 lg:divide-y">
            <ChangeCounts title="All assets" labels={assetChanges} counts={page.counts} />
            <ChangeCounts title="Findings" labels={findingChanges} counts={page.counts} />
          </div>
          <p className="border-t border-line px-3 py-2 text-xs text-muted">
            Through <time dateTime={page.until}>{absTime(page.until)}</time>
          </p>
        </Card>
      )}
    </div>
  );
}
