import { useState } from 'react';
import { Download, X } from 'lucide-react';
import { ApiError, apiFetch } from '@/lib/api';
import {
  FLOW_EXPORT_LIMIT,
  FLOW_RANGES,
  buildFlowQuery,
  exportFlowsCsv,
  parseFlowSamples,
  type FlowFilters,
  type FlowStats,
} from '@/lib/flows';
import {
  activeFlowChips,
  csvFilename,
  samplingChipText,
  type FlowEntityLookups,
} from '@/lib/flow-view';
import { cn } from '@/lib/utils';
import { RefreshButton } from '@/components/ui/refresh-button';
import { useToast } from '@/components/ui/toast';

export interface FlowHeaderProps {
  hours: number;
  filters: FlowFilters;
  lookups: FlowEntityLookups;
  stats: FlowStats | undefined;
  statsIsError: boolean;
  onHoursChange: (hours: number) => void;
  onClearChip: (field: keyof FlowFilters) => void;
  onRefresh: () => void;
}

export function FlowHeader({
  hours,
  filters,
  lookups,
  stats,
  statsIsError,
  onHoursChange,
  onClearChip,
  onRefresh,
}: FlowHeaderProps) {
  const { toast } = useToast();
  const [exporting, setExporting] = useState(false);

  const chips = activeFlowChips(filters, lookups);
  const samplingText = samplingChipText(stats, statsIsError);

  const handleExportCsv = async () => {
    if (exporting) return;
    setExporting(true);
    try {
      const raw = await apiFetch<unknown>(
        `/admin/api/flows?${buildFlowQuery(filters, hours, { limit: FLOW_EXPORT_LIMIT })}`,
      );
      const samples = parseFlowSamples(raw);
      if (samples.length === 0) {
        toast({
          title: 'No flow samples to export',
          variant: 'error',
        });
        return;
      }

      const csv = exportFlowsCsv(samples);
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = csvFilename(filters);
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);

      toast({
        title: `${samples.length.toLocaleString()} flow samples exported`,
        description:
          samples.length >= FLOW_EXPORT_LIMIT
            ? `Export capped at ${FLOW_EXPORT_LIMIT.toLocaleString()} rows — refine the filter for the full set.`
            : undefined,
        variant: samples.length >= FLOW_EXPORT_LIMIT ? 'info' : 'success',
      });
    } catch (err) {
      toast({
        title: 'Export failed',
        description: err instanceof ApiError ? err.message : 'Request failed',
        variant: 'error',
      });
    } finally {
      setExporting(false);
    }
  };

  return (
    <div
      data-testid="flows-header"
      className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5"
    >
      <div className="flex flex-wrap items-center gap-2.5">
        <h1 className="text-base font-semibold text-text whitespace-nowrap">Network Flows</h1>
        <div
          role="group"
          aria-label="Time range"
          className="inline-flex items-center gap-0.5 rounded-md border border-border bg-bg-panel p-0.5"
        >
          {FLOW_RANGES.map((r) => {
            const active = hours === r.hours;
            return (
              <button
                key={r.value}
                type="button"
                aria-pressed={active}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => onHoursChange(r.hours)}
                className={cn(
                  'min-h-6 rounded px-2 py-0.5 font-mono text-[11px] font-medium transition-colors',
                  active ? 'bg-accent text-on-accent font-semibold' : 'text-text-dim hover:text-text',
                )}
              >
                {r.value}
              </button>
            );
          })}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {chips.length > 0 ? (
          <div
            data-testid="flows-active-chips"
            className="flex flex-wrap items-center gap-1"
          >
            {chips.map((chip) => (
              <span
                key={chip.field}
                className="inline-flex items-center rounded-md border border-accent/40 bg-accent-soft pl-2 font-mono text-[11px] text-accent-text"
              >
                <span className="text-text-faint">{chip.key}:</span>
                <span className="ml-1 font-medium">{chip.value}</span>
                <button
                  type="button"
                  aria-label={`Clear ${chip.key} filter`}
                  title="Clear filter"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => onClearChip(chip.field)}
                  className="ml-0.5 inline-flex min-h-6 min-w-6 items-center justify-center rounded-r-md text-accent-text hover:bg-accent/20"
                >
                  <X className="h-3 w-3" aria-hidden="true" />
                </button>
              </span>
            ))}
          </div>
        ) : null}

        <button
          type="button"
          onClick={() => void handleExportCsv()}
          disabled={exporting}
          title="Export matching flow samples as CSV"
          className="inline-flex min-h-7 items-center gap-1.5 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text-dim transition-colors hover:text-text disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Download className="h-3 w-3" aria-hidden="true" />
          {exporting ? 'Exporting…' : 'Export CSV'}
        </button>

        <div
          title="Average sampling rate across the selected time range"
          className="inline-flex min-h-7 items-center gap-1.5 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px]"
        >
          <span className="text-text-faint">sampling</span>
          <span className="font-mono font-medium text-text tabular-nums">{samplingText}</span>
        </div>

        {/* Deliberately stays disabled while the refreshed stats stream is running:
            a second Refresh mid-stream would cancel and restart the report while the
            server still holds the first report's slot, and the loading panel offers Cancel. */}
        <RefreshButton
          queryKeys={[['flow-stats'], ['flow-detections']]}
          onRefresh={onRefresh}
          label="Refresh"
          className="min-h-7 py-1"
        />
      </div>
    </div>
  );
}
