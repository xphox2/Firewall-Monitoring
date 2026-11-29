import { useMemo } from 'react';
import type { FlowFilters, FlowSample, FlowStats } from '@/lib/flows';
import {
  asnOrgIndex,
  countryName,
  rankingRows,
  type FlowPanelId,
  type FlowRankingItem,
} from '@/lib/flow-view';
import { lookupGeoEntry, useGeoLookup } from '@/lib/use-geo-lookup';
import { BarList } from '@/components/ui/bar-list';
import { Flag } from '@/components/ui/flag';
import { IpRef } from '@/components/ui/ip-ref';

export interface FlowRankingsProps {
  stats: FlowStats | undefined;
  filters: FlowFilters;
  samples: FlowSample[];
  isFetching: boolean;
  panelBadges: Partial<Record<FlowPanelId, string>>;
  onToggleFilter: (field: keyof FlowFilters, value: string) => void;
}

export function FlowRankings({
  stats,
  filters,
  samples,
  isFetching,
  panelBadges,
  onToggleFilter,
}: FlowRankingsProps) {
  const endpointIps = useMemo(() => {
    const ips: string[] = [];
    for (const r of stats?.top_sources ?? []) if (r.key) ips.push(r.key);
    for (const r of stats?.top_destinations ?? []) if (r.key) ips.push(r.key);
    return ips;
  }, [stats?.top_sources, stats?.top_destinations]);

  const geoMap = useGeoLookup(endpointIps);
  const knownAsnOrgs = useMemo(() => asnOrgIndex(samples, geoMap), [samples, geoMap]);

  const sources = useMemo(
    () => rankingRows('sources', stats?.top_sources, filters),
    [stats?.top_sources, filters],
  );
  const destinations = useMemo(
    () => rankingRows('destinations', stats?.top_destinations, filters),
    [stats?.top_destinations, filters],
  );
  const services = useMemo(
    () => rankingRows('services', stats?.top_services, filters),
    [stats?.top_services, filters],
  );
  const protocols = useMemo(
    () => rankingRows('protocols', stats?.by_protocol, filters),
    [stats?.by_protocol, filters],
  );
  const categories = useMemo(
    () => rankingRows('categories', stats?.by_category, filters),
    [stats?.by_category, filters],
  );
  const directions = useMemo(
    () => rankingRows('directions', stats?.by_direction, filters),
    [stats?.by_direction, filters],
  );
  const countries = useMemo(
    () => rankingRows('countries', stats?.top_countries, filters),
    [stats?.top_countries, filters],
  );
  const asns = useMemo(
    () => rankingRows('asns', stats?.top_asns, filters),
    [stats?.top_asns, filters],
  );

  const geoEmptyMessage = !stats
    ? 'No data'
    : stats.geo_enabled === false
      ? 'GeoIP disabled — set GEOIP_ENABLED=true'
      : `no geo data yet${stats.geo_source ? ` · ${stats.geo_source}` : ''}`;

  const handleSelect = (item: FlowRankingItem) => {
    if (!item.clickable) return;
    onToggleFilter(item.filterField, item.filterValue);
  };

  const dimmed = isFetching && Boolean(stats);

  return (
    <div
      aria-busy={dimmed || undefined}
      className="relative grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4"
    >
      {dimmed ? (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 z-10 rounded-xl bg-bg/50 transition-opacity"
        />
      ) : null}
      <BarList
        title="Top Sources"
        subtitle="click to filter"
        badge={panelBadges.sources}
        rows={sources}
        bytes
        limit={Number.POSITIVE_INFINITY}
        empty="No data"
        onSelect={handleSelect}
        isClickable={(r) => r.clickable}
        isActive={(r) => r.active}
        rowTitle={(r) => r.tooltip}
        renderLabel={(r) => <IpRef ip={r.key} geo={lookupGeoEntry(geoMap, r.key)} />}
      />

      <BarList
        title="Top Destinations"
        subtitle="click to filter"
        badge={panelBadges.destinations}
        rows={destinations}
        bytes
        limit={Number.POSITIVE_INFINITY}
        empty="No data"
        onSelect={handleSelect}
        isClickable={(r) => r.clickable}
        isActive={(r) => r.active}
        rowTitle={(r) => r.tooltip}
        renderLabel={(r) => <IpRef ip={r.key} geo={lookupGeoEntry(geoMap, r.key)} />}
      />

      <BarList
        title="Top Services"
        subtitle="by bytes · both directions"
        badge={panelBadges.services}
        rows={services}
        bytes
        limit={Number.POSITIVE_INFINITY}
        empty="No data"
        onSelect={handleSelect}
        isClickable={(r) => r.clickable}
        isActive={(r) => r.active}
        rowTitle={(r) => r.tooltip}
        renderLabel={(r) => (
          <span>
            {r.key || 'Unknown'}
            {r.port && r.key !== String(r.port) ? (
              <span className="ml-1 text-text-faint">:{r.port}</span>
            ) : null}
          </span>
        )}
      />

      <BarList
        title="Protocols"
        subtitle="by bytes · click to filter"
        badge={panelBadges.protocols}
        rows={protocols}
        bytes
        limit={Number.POSITIVE_INFINITY}
        empty="No data"
        onSelect={handleSelect}
        isClickable={(r) => r.clickable}
        isActive={(r) => r.active}
        rowTitle={(r) => r.tooltip}
        rowSrNote={(r) => r.recordsText}
      />

      <BarList
        title="By Application"
        subtitle="bytes by category"
        badge={panelBadges.categories}
        rows={categories}
        bytes
        limit={Number.POSITIVE_INFINITY}
        empty="No data"
        onSelect={handleSelect}
        isClickable={(r) => r.clickable}
        isActive={(r) => r.active}
        rowTitle={(r) => r.tooltip}
        rowSrNote={(r) => r.recordsText}
      />

      <BarList
        title="By Direction"
        subtitle="bytes by scope"
        badge={panelBadges.directions}
        rows={directions}
        bytes
        limit={Number.POSITIVE_INFINITY}
        empty="No data"
        onSelect={handleSelect}
        isClickable={(r) => r.clickable}
        isActive={(r) => r.active}
        rowTitle={(r) => r.tooltip}
        rowSrNote={(r) => r.recordsText}
      />

      <BarList
        title="Top Countries"
        subtitle="dst by bytes"
        badge={panelBadges.countries}
        rows={countries}
        bytes
        limit={Number.POSITIVE_INFINITY}
        empty={geoEmptyMessage}
        onSelect={handleSelect}
        isClickable={(r) => r.clickable}
        isActive={(r) => r.active}
        rowTitle={(r) => r.tooltip}
        renderLabel={(r) => {
          const code = r.key.toUpperCase();
          const full = countryName(code);
          return (
            <span className="inline-flex min-w-0 max-w-full items-center gap-1.5">
              <Flag code={code} className="shrink-0" />
              <span className="shrink-0">{code}</span>
              {full && full !== code ? (
                <span className="min-w-0 truncate font-sans text-text-dim">{full}</span>
              ) : null}
            </span>
          );
        }}
      />

      <BarList
        title="Top ASNs"
        subtitle="dst by bytes"
        badge={panelBadges.asns}
        rows={asns}
        bytes
        limit={Number.POSITIVE_INFINITY}
        empty={geoEmptyMessage}
        onSelect={handleSelect}
        isClickable={(r) => r.clickable}
        isActive={(r) => r.active}
        rowTitle={(r) => r.tooltip}
        renderLabel={(r) => {
          const bare = r.key.replace(/^AS/i, '').trim();
          const label = bare ? `AS${bare}` : r.key;
          const org = bare && Object.hasOwn(knownAsnOrgs, bare) ? knownAsnOrgs[bare] : undefined;
          return (
            <span className="inline-flex min-w-0 max-w-full items-center gap-1.5">
              <span className="shrink-0">{label}</span>
              {org ? <span className="min-w-0 truncate font-sans text-text-faint">· {org}</span> : null}
            </span>
          );
        }}
      />
    </div>
  );
}
