import { useCallback, useEffect, useRef, useState } from 'react';
import { Filter } from 'lucide-react';
import {
  FIREWALL_EVENT_OPTIONS,
  FLOW_SOURCE_OPTIONS,
  PROTOCOL_PILL_OPTIONS,
  isLikelyAddress,
  isValidPort,
  type FlowFilters,
} from '@/lib/flows';
import { sanitizeFlowFilterField } from '@/lib/flow-url';
import type { FlowEntityLookups } from '@/lib/flow-view';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Input, Select } from '@/components/ui/input';

import type { FlowFieldResetSeq } from './use-flow-url-state';
import { deviceOptionLabel } from '@/lib/device-label';

type DraftField = 'src' | 'dst' | 'dstPort' | 'servicePort';

interface DebouncedFlowInputProps {
  field: DraftField;
  urlValue: string;
  locationSearch: string;
  clearSeq: number;
  resetSeq: number;
  placeholder: string;
  ariaLabel: string;
  title?: string;
  inputMode?: 'text' | 'numeric';
  widthClass: string;
  onCommit: (field: DraftField, rawValue: string) => void;
  onDraftChange: (field: DraftField, draft: string) => void;
}

function DebouncedFlowInput({
  field,
  urlValue,
  locationSearch,
  clearSeq,
  resetSeq,
  placeholder,
  ariaLabel,
  title,
  inputMode = 'text',
  widthClass,
  onCommit,
  onDraftChange,
}: DebouncedFlowInputProps) {
  const [draft, setDraft] = useState(urlValue);
  const syncedValueRef = useRef(urlValue);
  const lastResetSeqRef = useRef(resetSeq);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const commitNow = useCallback(
    (rawText: string) => {
      clearTimer();
      const trimmed = rawText.trim();
      syncedValueRef.current = sanitizeFlowFilterField(field, trimmed);
      onCommit(field, trimmed);
    },
    [clearTimer, field, onCommit],
  );

  // External URL changes (back/forward or another control) reset this field
  // when its parsed URL value differs from `syncedValueRef`.
  useEffect(() => {
    if (urlValue !== syncedValueRef.current) {
      clearTimer();
      syncedValueRef.current = urlValue;
      setDraft(urlValue);
      onDraftChange(field, urlValue);
    }
  }, [locationSearch, urlValue, field, clearTimer, onDraftChange]);

  // Explicit external writes to this key (ranking-row click, conversation drill,
  // or chip ×) reset its draft even when the parsed URL value is unchanged
  // (e.g. invalid text in Dst port followed by a port-0 conversation drill).
  useEffect(() => {
    if (resetSeq === lastResetSeqRef.current) return;
    lastResetSeqRef.current = resetSeq;
    clearTimer();
    syncedValueRef.current = urlValue;
    setDraft(urlValue);
    onDraftChange(field, urlValue);
  }, [resetSeq, urlValue, field, clearTimer, onDraftChange]);

  // Explicit Clear cancels pending timers, empties drafts, and resets `syncedValueRef`.
  useEffect(() => {
    if (clearSeq === 0) return;
    clearTimer();
    syncedValueRef.current = '';
    setDraft('');
    onDraftChange(field, '');
  }, [clearSeq, field, clearTimer, onDraftChange]);

  useEffect(() => () => clearTimer(), [clearTimer]);

  return (
    <Input
      type="text"
      mono
      value={draft}
      placeholder={placeholder}
      aria-label={ariaLabel}
      title={title}
      inputMode={inputMode}
      autoComplete="off"
      spellCheck={false}
      onChange={(e) => {
        const next = e.target.value;
        setDraft(next);
        onDraftChange(field, next);
        clearTimer();
        timerRef.current = setTimeout(() => {
          timerRef.current = null;
          commitNow(next);
        }, 400);
      }}
      onKeyDown={(e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          commitNow(draft);
        }
      }}
      onBlur={() => {
        if (timerRef.current !== null) {
          commitNow(draft);
        }
      }}
      className={cn('h-7 py-0 px-2 text-[11px]', widthClass)}
    />
  );
}

export interface FlowFilterRowProps {
  filters: FlowFilters;
  locationSearch: string;
  clearSeq: number;
  fieldResetSeq: FlowFieldResetSeq;
  activeFilterCount: number;
  lookups: FlowEntityLookups;
  onPatchFilters: (patch: Partial<FlowFilters>) => void;
  onClearAll: () => void;
}

export function FlowFilterRow({
  filters,
  locationSearch,
  clearSeq,
  fieldResetSeq,
  activeFilterCount,
  lookups,
  onPatchFilters,
  onClearAll,
}: FlowFilterRowProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [drafts, setDrafts] = useState<Record<DraftField, string>>({
    src: filters.src,
    dst: filters.dst,
    dstPort: filters.dstPort,
    servicePort: filters.servicePort,
  });

  const handleDraftChange = useCallback((field: DraftField, value: string) => {
    setDrafts((prev) => (prev[field] === value ? prev : { ...prev, [field]: value }));
  }, []);

  const handleCommit = useCallback(
    (field: DraftField, rawValue: string) => {
      onPatchFilters({ [field]: rawValue });
    },
    [onPatchFilters],
  );

  // Computed from live input drafts rather than URL state so invalid partials warn immediately.
  const warnings = [
    drafts.dstPort.trim() !== '' && !isValidPort(drafts.dstPort)
      ? 'dst port must be 0–65535'
      : null,
    drafts.servicePort.trim() !== '' && !isValidPort(drafts.servicePort)
      ? 'service port must be 0–65535'
      : null,
    !isLikelyAddress(drafts.src) ? 'source must be an IP or CIDR' : null,
    !isLikelyAddress(drafts.dst) ? 'destination must be an IP or CIDR' : null,
  ].filter((x): x is string => x !== null);

  return (
    <div className="space-y-2 border-b border-border bg-bg-panel/40 px-4 py-2.5">
      <div className="flex items-center justify-between md:hidden">
        <Button
          variant="secondary"
          size="sm"
          aria-expanded={mobileOpen}
          onClick={() => setMobileOpen((o) => !o)}
          className="h-7 px-2.5 py-0"
        >
          <Filter className="h-3 w-3" aria-hidden="true" />
          {activeFilterCount > 0 ? `Filters (${activeFilterCount})` : 'Filters'}
        </Button>
        {activeFilterCount > 0 ? (
          <Button
            variant="secondary"
            size="sm"
            onMouseDown={(e) => e.preventDefault()}
            onClick={onClearAll}
            className="h-7 px-2.5 py-0"
          >
            Clear
          </Button>
        ) : null}
      </div>

      <div
        data-testid="flows-filter-row"
        className={cn(
          'flex-wrap items-center gap-1.5',
          mobileOpen ? 'flex' : 'hidden md:flex',
        )}
      >
        <Select
          value={filters.siteId}
          onChange={(e) => onPatchFilters({ siteId: e.target.value })}
          aria-label="Filter by site"
          className="h-7 w-auto min-w-24 py-0 px-2 text-[11px]"
        >
          <option value="">All sites</option>
          {(lookups.sites ?? []).map((site) => (
            <option key={site.id} value={String(site.id)}>
              {site.name}
            </option>
          ))}
        </Select>

        <Select
          value={filters.deviceId}
          onChange={(e) => onPatchFilters({ deviceId: e.target.value })}
          aria-label="Filter by device"
          className="h-7 w-auto min-w-28 py-0 px-2 text-[11px]"
        >
          <option value="">All devices</option>
          {(lookups.devices ?? []).map((dev) => (
            <option key={dev.id} value={String(dev.id)}>
              {deviceOptionLabel(dev)}
            </option>
          ))}
        </Select>

        <Select
          value={filters.probeId}
          onChange={(e) => onPatchFilters({ probeId: e.target.value })}
          aria-label="Filter by probe"
          className="h-7 w-auto min-w-24 py-0 px-2 text-[11px]"
        >
          <option value="">All probes</option>
          {(lookups.probes ?? []).map((probe) => (
            <option key={probe.id} value={String(probe.id)}>
              {probe.name}
            </option>
          ))}
        </Select>

        <Select
          value={filters.flowSource}
          onChange={(e) => onPatchFilters({ flowSource: e.target.value })}
          aria-label="Filter by source"
          className="h-7 w-auto min-w-24 py-0 px-2 text-[11px]"
        >
          <option value="">All sources</option>
          {FLOW_SOURCE_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </Select>

        <Select
          value={filters.firewallEvent}
          onChange={(e) => onPatchFilters({ firewallEvent: e.target.value })}
          aria-label="Filter by firewall event"
          title="Firewall event (NetFlow/IPFIX IE 233 firewallEvent — Cisco ASA NSEL, FortiGate)"
          className="h-7 w-auto min-w-24 py-0 px-2 text-[11px]"
        >
          <option value="">All events</option>
          {FIREWALL_EVENT_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </Select>

        <div
          role="group"
          aria-label="Protocol filter"
          className="inline-flex h-7 items-center gap-0.5 rounded-md border border-border bg-bg-panel p-0.5"
        >
          {PROTOCOL_PILL_OPTIONS.map((p) => {
            const active = filters.protocol === p.value;
            return (
              <button
                key={p.label}
                type="button"
                aria-pressed={active}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => onPatchFilters({ protocol: p.value })}
                className={cn(
                  'min-h-6 rounded px-1.5 py-0 font-mono text-[11px] font-medium transition-colors',
                  active ? 'bg-accent text-on-accent font-semibold' : 'text-text-dim hover:text-text',
                )}
              >
                {p.label}
              </button>
            );
          })}
        </div>

        <DebouncedFlowInput
          field="src"
          urlValue={filters.src}
          locationSearch={locationSearch}
          clearSeq={clearSeq}
          resetSeq={fieldResetSeq.src}
          placeholder="src IP or CIDR"
          ariaLabel="Filter by source address"
          widthClass="w-36"
          onCommit={handleCommit}
          onDraftChange={handleDraftChange}
        />

        <DebouncedFlowInput
          field="dst"
          urlValue={filters.dst}
          locationSearch={locationSearch}
          clearSeq={clearSeq}
          resetSeq={fieldResetSeq.dst}
          placeholder="dst IP or CIDR"
          ariaLabel="Filter by destination address"
          widthClass="w-36"
          onCommit={handleCommit}
          onDraftChange={handleDraftChange}
        />

        <DebouncedFlowInput
          field="dstPort"
          urlValue={filters.dstPort}
          locationSearch={locationSearch}
          clearSeq={clearSeq}
          resetSeq={fieldResetSeq.dstPort}
          placeholder="dst port"
          ariaLabel="Filter by destination port"
          inputMode="numeric"
          widthClass="w-20"
          onCommit={handleCommit}
          onDraftChange={handleDraftChange}
        />

        <DebouncedFlowInput
          field="servicePort"
          urlValue={filters.servicePort}
          locationSearch={locationSearch}
          clearSeq={clearSeq}
          resetSeq={fieldResetSeq.servicePort}
          placeholder="service port"
          ariaLabel="Filter by service port"
          title="The service side of the conversation, either direction"
          inputMode="numeric"
          widthClass="w-24"
          onCommit={handleCommit}
          onDraftChange={handleDraftChange}
        />

        <Button
          variant="secondary"
          size="sm"
          onMouseDown={(e) => e.preventDefault()}
          onClick={onClearAll}
          className="h-7 px-2.5 py-0"
        >
          Clear
        </Button>
      </div>

      {warnings.length > 0 ? (
        <p className="text-[11px] text-sig-warn-text">
          Ignored by the server: {warnings.join(' · ')}
        </p>
      ) : null}
    </div>
  );
}
