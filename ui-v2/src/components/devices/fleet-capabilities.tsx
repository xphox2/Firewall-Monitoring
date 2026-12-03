import { useMemo, useRef, useState } from 'react';
import { Link } from 'react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import type { ColumnDef } from '@tanstack/react-table';
import { apiFetch } from '@/lib/api';
import { cn } from '@/lib/utils';
import type { CapabilityTone } from '@/lib/device-capabilities';
import {
  featureLabel,
  normaliseCapabilityCatalogue,
  normaliseFleetCapability,
  stateLabel,
  verdictCounts,
  verdictExplanation,
  verdictTone,
  type FleetVerdict,
} from '@/lib/fleet-capabilities';
import { useFilterLoad } from '@/lib/use-filter-load';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';
import { FilterBar, FilterSelect } from '@/components/ui/filter-bar';

const TONE_CLASS: Record<CapabilityTone, string> = {
  ok: 'bg-sig-ok/15 text-sig-ok-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  accent: 'bg-accent/15 text-accent-text',
  muted: 'bg-bg-panel text-text-faint',
};

function VerdictBadge({ state }: { state: string }) {
  return (
    <span className={cn('inline-flex rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase', TONE_CLASS[verdictTone(state)])}>
      {stateLabel(state)}
    </span>
  );
}

/**
 * Which devices can report a feature: pick one (deny analytics, user
 * attribution, DNS visibility…) and see every active device's verdict, from
 * its vendor profile joined with the log fields it actually sent.
 */
export function FleetCapabilitiesView({ isAdmin, sessionKnown }: { isAdmin: boolean; sessionKnown: boolean }) {
  const [feature, setFeature] = useState('');
  const hostRef = useRef<HTMLDivElement>(null);

  const catalogue = useQuery({
    queryKey: ['capability-catalogue'],
    queryFn: ({ signal }) => apiFetch<unknown>('/admin/api/capabilities', { signal }),
    enabled: isAdmin,
    staleTime: 5 * 60_000,
  });
  const { features, windowHours } = useMemo(() => normaliseCapabilityCatalogue(catalogue.data), [catalogue.data]);
  // The first feature until the operator picks one.
  const selected = feature || features[0]?.name || '';

  const key = ['capability-fleet', selected] as const;
  const verdicts = useQuery({
    queryKey: key,
    queryFn: ({ signal }) =>
      apiFetch<unknown>(`/admin/api/capabilities?feature=${encodeURIComponent(selected)}`, { signal }),
    enabled: isAdmin && selected !== '',
    placeholderData: keepPreviousData,
    refetchInterval: 5 * 60_000,
  });
  const load = useFilterLoad({ query: verdicts, queryKey: key, filters: selected, restore: setFeature, what: 'verdicts' });
  const fleet = useMemo(() => normaliseFleetCapability(load.data), [load.data]);
  const counts = useMemo(() => verdictCounts(fleet.devices), [fleet.devices]);

  const columns = useMemo<ColumnDef<FleetVerdict, unknown>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Device',
        cell: ({ row }) => (
          <Link to={`/devices/${row.original.deviceId}`} className="font-medium text-text hover:text-accent-text">
            {row.original.name || `Device #${row.original.deviceId}`}
          </Link>
        ),
      },
      { accessorKey: 'vendor', header: 'Vendor', cell: ({ row }) => <span className="font-mono text-[11px] text-text-dim">{row.original.vendor || '—'}</span> },
      { accessorKey: 'state', header: 'Verdict', cell: ({ row }) => <VerdictBadge state={row.original.state} /> },
      {
        id: 'why',
        header: 'Why',
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {verdictExplanation(row.original.state, row.original.fields, fleet.windowHours)}
          </span>
        ),
      },
    ],
    [fleet.windowHours],
  );

  if (sessionKnown && !isAdmin) {
    return (
      <p className="rounded-lg border border-border bg-bg-panel px-3 py-6 text-center text-xs text-text-dim">
        The capability view is shown to administrators only: it says which log options every device has
        turned on.
      </p>
    );
  }
  if (catalogue.isError) {
    return (
      <div
        role="alert"
        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
      >
        <span>
          Could not load the feature list
          {catalogue.error instanceof Error ? `: ${catalogue.error.message}` : '.'}
        </span>
        <button
          type="button"
          onClick={() => void catalogue.refetch()}
          className="rounded border border-sig-crit/40 px-2 py-1 text-[11px] font-semibold hover:bg-sig-crit/10"
        >
          Retry
        </button>
      </div>
    );
  }

  const neededFields = features.find((f) => f.name === selected)?.fields ?? fleet.fields;

  return (
    <div className="space-y-3" data-testid="fleet-capabilities">
      <FilterBar testId="capability-filter">
        <FilterSelect
          aria-label="Feature"
          value={selected}
          disabled={features.length === 0}
          onChange={(e) => setFeature(e.target.value)}
        >
          {features.length === 0 ? <option value="">Loading features…</option> : null}
          {features.map((f) => (
            <option key={f.name} value={f.name}>
              {featureLabel(f.name)}
            </option>
          ))}
        </FilterSelect>
        <span className="text-[11px] text-text-dim">
          Needs{' '}
          <span className="font-mono text-text">{neededFields.length ? neededFields.join(', ') : '—'}</span> · observed
          over the last {windowHours} h
        </span>
      </FilterBar>

      {/* Counted from an answer only: before one arrives (or when none can be
          shown) "0 supported · 0 degraded…" would read as a fleet verdict. */}
      {load.data !== undefined && !load.showError ? (
        <div className="flex flex-wrap gap-1.5" aria-label="Verdicts" role="group" data-testid="verdict-counts">
          {counts.map(({ state, count }) => (
            <span key={state} className={cn('rounded px-2 py-0.5 text-[10px] font-semibold', TONE_CLASS[verdictTone(state)])}>
              {count} {stateLabel(state).toLowerCase()}
            </span>
          ))}
        </div>
      ) : null}

      <LoadNotice notice={load.notice} />
      {load.showError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>
            Could not load the verdicts
            {verdicts.error instanceof Error ? `: ${verdicts.error.message}` : '.'}
          </span>
          <button
            type="button"
            onClick={() => void verdicts.refetch()}
            className="rounded border border-sig-crit/40 px-2 py-1 text-[11px] font-semibold hover:bg-sig-crit/10"
          >
            Retry
          </button>
        </div>
      ) : (
        <div className="fwmon-load-host" ref={hostRef}>
          <ResponsiveDataView
            data={fleet.devices}
            columns={columns}
            isLoading={catalogue.isLoading || verdicts.isLoading}
            getRowId={(d) => String(d.deviceId)}
            emptyTitle="No active devices."
            renderMobileCard={(d) => (
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <Link to={`/devices/${d.deviceId}`} className="truncate text-sm font-semibold text-text">
                    {d.name || `Device #${d.deviceId}`}
                  </Link>
                  <VerdictBadge state={d.state} />
                </div>
                <div className="font-mono text-[10px] text-text-faint">{d.vendor || '—'}</div>
                <div className="text-[11px] text-text-dim">{verdictExplanation(d.state, d.fields, fleet.windowHours)}</div>
              </div>
            )}
          />
          <LoadingOverlay {...load.overlay} hostRef={hostRef} />
        </div>
      )}
    </div>
  );
}
