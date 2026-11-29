import { useId } from 'react';
import type { FlowConversation, FlowFilters, FlowStats } from '@/lib/flows';
import type { FlowSamplesState } from '@/lib/flow-samples-state';
import type { FlowDataTab } from '@/lib/flow-url';
import type { FlowEntityLookups } from '@/lib/flow-view';
import { cn } from '@/lib/utils';
import { FlowConversations } from './flow-conversations';
import { FlowFilterRow } from './flow-filter-row';
import { FlowSamples } from './flow-samples';
import type { FlowFieldResetSeq } from './use-flow-url-state';

const DATA_TABS: Array<{ id: FlowDataTab; label: string }> = [
  { id: 'conversations', label: 'Top Conversations' },
  { id: 'samples', label: 'Flow Samples' },
];

export interface FlowDataCardProps {
  tab: FlowDataTab;
  filters: FlowFilters;
  locationSearch: string;
  clearSeq: number;
  fieldResetSeq: FlowFieldResetSeq;
  activeFilterCount: number;
  lookups: FlowEntityLookups;
  stats: FlowStats | undefined;
  statsIsError: boolean;
  statsFetching: boolean;
  conversationsPartialBadge?: string;
  samplesState: FlowSamplesState;
  onTabChange: (tab: FlowDataTab) => void;
  onPatchFilters: (patch: Partial<FlowFilters>) => void;
  onClearAll: () => void;
  onDrillConversation: (conv: FlowConversation) => void;
  onLoadMoreSamples: () => void;
  onCancelSamples: () => void;
  onRetrySamples: () => void;
}

export function FlowDataCard({
  tab,
  filters,
  locationSearch,
  clearSeq,
  fieldResetSeq,
  activeFilterCount,
  lookups,
  stats,
  statsIsError,
  statsFetching,
  conversationsPartialBadge,
  samplesState,
  onTabChange,
  onPatchFilters,
  onClearAll,
  onDrillConversation,
  onLoadMoreSamples,
  onCancelSamples,
  onRetrySamples,
}: FlowDataCardProps) {
  const tabGroupId = useId();
  const showConvPartial = tab === 'conversations' && Boolean(conversationsPartialBadge);
  const mixedDevices = !statsIsError ? (stats?.mixed_source_devices ?? []) : [];

  return (
    <div
      data-testid="flows-data-card"
      className={cn(
        'overflow-hidden rounded-xl border border-border bg-bg-card',
        showConvPartial && 'border-dashed border-sig-warn',
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4">
        <div
          role="tablist"
          aria-label="Flow views"
          className="flex items-center gap-1"
          onKeyDown={(event) => {
            const index = DATA_TABS.findIndex((t) => t.id === tab);
            if (index < 0) return;
            let next = index;
            if (event.key === 'ArrowRight') next = (index + 1) % DATA_TABS.length;
            else if (event.key === 'ArrowLeft') {
              next = (index - 1 + DATA_TABS.length) % DATA_TABS.length;
            } else if (event.key === 'Home') next = 0;
            else if (event.key === 'End') next = DATA_TABS.length - 1;
            else return;
            event.preventDefault();
            onTabChange(DATA_TABS[next]!.id);
            const strip = event.currentTarget as HTMLElement;
            const buttons = strip.querySelectorAll<HTMLButtonElement>('[role="tab"]');
            buttons[next]?.focus();
          }}
        >
          {DATA_TABS.map((t) => {
            const isActive = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                id={`${tabGroupId}-tab-${t.id}`}
                aria-selected={isActive}
                aria-controls={`${tabGroupId}-panel`}
                tabIndex={isActive ? 0 : -1}
                onClick={() => onTabChange(t.id)}
                className={cn(
                  'border-b-2 px-3 py-2.5 text-xs font-medium whitespace-nowrap transition-colors',
                  'focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid focus-visible:-outline-offset-2 focus-visible:outline-accent',
                  isActive
                    ? 'border-accent font-semibold text-accent-text'
                    : 'border-transparent text-text-faint hover:border-border-strong hover:text-text',
                )}
              >
                {t.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2 py-1.5">
          {showConvPartial && conversationsPartialBadge ? (
            <span
              title={conversationsPartialBadge}
              className="rounded border border-sig-warn/40 bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sig-warn-text"
            >
              {conversationsPartialBadge}
            </span>
          ) : null}
          <span className="text-[11px] text-text-faint">
            {tab === 'samples'
              ? 'raw flow records · newest first'
              : 'click a conversation to inspect its raw flows'}
          </span>
        </div>
      </div>

      <FlowFilterRow
        filters={filters}
        locationSearch={locationSearch}
        clearSeq={clearSeq}
        fieldResetSeq={fieldResetSeq}
        activeFilterCount={activeFilterCount}
        lookups={lookups}
        onPatchFilters={onPatchFilters}
        onClearAll={onClearAll}
      />

      {mixedDevices.length > 0 ? (
        <div
          role="status"
          className="mx-4 mt-3 rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text"
        >
          <strong>{mixedDevices.join(', ')}</strong> {mixedDevices.length === 1 ? 'is' : 'are'}{' '}
          reporting flows via both sFlow and NetFlow — byte totals may be double-counted. Prefer
          one flow protocol per device (see SUPPORT-MATRIX).
        </div>
      ) : null}

      <div
        role="tabpanel"
        id={`${tabGroupId}-panel`}
        aria-labelledby={`${tabGroupId}-tab-${tab}`}
        className="p-4"
      >
        {tab === 'conversations' ? (
          <FlowConversations
            conversations={statsIsError ? [] : (stats?.top_conversations ?? [])}
            totalBytes={stats?.total_bytes ?? 0}
            isFetching={statsFetching}
            onDrill={onDrillConversation}
          />
        ) : (
          <FlowSamples
            samplesState={samplesState}
            onLoadMore={onLoadMoreSamples}
            onCancel={onCancelSamples}
            onRetry={onRetrySamples}
          />
        )}
      </div>
    </div>
  );
}
