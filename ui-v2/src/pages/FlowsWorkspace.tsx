import { useCallback, useEffect, useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { geoStore } from '@/lib/geo';
import { activeFlowChips, panelPartials, type FlowEntityLookups } from '@/lib/flow-view';
import { FlowBandwidthCard } from '@/components/flows/flow-bandwidth-card';
import { FlowDataCard } from '@/components/flows/flow-data-card';
import { FlowDetections, useFlowDetections } from '@/components/flows/flow-detections';
import { FlowHeader } from '@/components/flows/flow-header';
import { FlowRankings } from '@/components/flows/flow-rankings';
import { FlowStatus } from '@/components/flows/flow-status';
import { FlowTiles } from '@/components/flows/flow-tiles';
import { useFlowSamples } from '@/components/flows/use-flow-samples';
import { useFlowStats } from '@/components/flows/use-flow-stats';
import { useFlowUrlState } from '@/components/flows/use-flow-url-state';

interface NamedEntity {
  id: number;
  name: string;
}

function asEntityArray(raw: unknown): NamedEntity[] {
  return Array.isArray(raw) ? (raw as NamedEntity[]) : [];
}

export function FlowsWorkspace() {
  const [urlState, patchUrl, urlActions] = useFlowUrlState();
  const { hours, tab, filters } = urlState;

  const { data: devicesRaw } = useQuery({
    queryKey: ['flow-devices'],
    queryFn: () => apiFetch<unknown>('/admin/api/devices'),
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  const { data: sitesRaw } = useQuery({
    queryKey: ['flow-sites'],
    queryFn: () => apiFetch<unknown>('/admin/api/sites'),
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  const { data: probesRaw } = useQuery({
    queryKey: ['flow-probes'],
    queryFn: () => apiFetch<unknown>('/admin/api/probes'),
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  const lookups = useMemo<FlowEntityLookups>(
    () => ({
      devices: asEntityArray(devicesRaw),
      sites: asEntityArray(sitesRaw),
      probes: asEntityArray(probesRaw),
    }),
    [devicesRaw, sitesRaw, probesRaw],
  );

  // Called once in the workspace so a second observer never restarts a cancelled report.
  const stats = useFlowStats(hours, filters);
  const detections = useFlowDetections(hours);
  const samples = useFlowSamples(hours, filters, tab === 'samples');

  const partials = useMemo(() => panelPartials(stats.displayStats), [stats.displayStats]);
  const activeFilterCount = useMemo(
    () => activeFlowChips(filters, lookups).length,
    [filters, lookups],
  );

  // Escape cancels whichever visible loads are running (stats, visible detections card
  // with rows, and visible Flow Samples tab), unless a dialog or drawer owns Escape.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      if (document.querySelector('[role="dialog"]')) return;

      if (stats.isFetching) {
        stats.cancel();
      }
      if (detections.canCancel) {
        detections.cancel();
      }
      if (
        tab === 'samples' &&
        (samples.state.status === 'loading' || samples.state.status === 'loadingMore')
      ) {
        samples.cancel();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [stats, detections, samples, tab]);

  const handleRefresh = useCallback(() => {
    stats.clearCancelled();
    samples.reload();
    geoStore.retryFailed();
  }, [stats, samples]);

  return (
    <div className="space-y-4">
      <FlowHeader
        hours={hours}
        filters={filters}
        lookups={lookups}
        stats={stats.displayStats}
        statsIsError={stats.isError}
        onHoursChange={(nextHours) => patchUrl({ hours: nextHours })}
        onClearChip={urlActions.clearChip}
        onRefresh={handleRefresh}
      />

      <FlowStatus
        hours={hours}
        filters={filters}
        statsQuery={stats.query}
        statsAttempt={stats.attempt}
        stats={stats.displayStats}
        statsFetching={stats.isFetching}
        statsCancelled={stats.isCancelled}
        statsShowError={stats.showError}
        statsErrorMessage={stats.errorMessage}
        statsProgress={stats.progress}
        onCancelStats={stats.cancel}
        onRetryStats={stats.retry}
      />

      <FlowTiles
        stats={stats.displayStats}
        isError={stats.isError}
        isFetching={stats.isFetching}
        tilePartials={partials.tiles}
      />

      <FlowBandwidthCard
        stats={stats.displayStats}
        hours={hours}
        isFetching={stats.isFetching}
        partialBadge={partials.panels.bandwidth}
        onCancel={stats.cancel}
        isCancelled={stats.isCancelled}
        isError={stats.showError}
        onRetry={stats.retry}
      />

      <FlowRankings
        stats={stats.displayStats}
        filters={filters}
        samples={samples.state.rows}
        isFetching={stats.isFetching}
        panelBadges={partials.panels}
        onToggleFilter={urlActions.toggle}
      />

      <FlowDetections hours={hours} detections={detections} />

      <FlowDataCard
        tab={tab}
        filters={filters}
        locationSearch={urlActions.search}
        clearSeq={urlActions.clearSeq}
        fieldResetSeq={urlActions.fieldResetSeq}
        activeFilterCount={activeFilterCount}
        lookups={lookups}
        stats={stats.displayStats}
        statsIsError={stats.isError}
        statsFetching={stats.isFetching}
        conversationsPartialBadge={partials.panels.conversations}
        samplesState={samples.state}
        onTabChange={(nextTab) => patchUrl({ tab: nextTab })}
        onPatchFilters={(patch) => patchUrl({ filters: patch })}
        onClearAll={urlActions.clearAll}
        onDrillConversation={urlActions.drill}
        onLoadMoreSamples={samples.loadMore}
        onCancelSamples={samples.cancel}
        onRetrySamples={samples.retry}
      />
    </div>
  );
}
