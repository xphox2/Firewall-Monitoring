import type { ChartKind, ChartSeries } from './chart';
import {
  APP_CATEGORY_LABELS,
  APP_CATEGORY_OPTIONS,
  FIREWALL_EVENT_LABELS,
  FLOW_DIRECTION_LABELS,
  FLOW_DIRECTIONS,
  FLOW_PROTOCOLS,
  FLOW_SOURCE_LABELS,
  bucketToMs,
  flowProtocolName,
  isLikelyAddress,
  type FlowConversation,
  type FlowDetection,
  type FlowFilters,
  type FlowKeyCount,
  type FlowPortCount,
  type FlowReclassStatus,
  type FlowSample,
  type FlowStats,
} from './flows';
import type { GeoInfo } from './geo';
import { formatCompactNumber } from './utils';

export interface FlowChip {
  field: keyof FlowFilters;
  key: string;
  value: string;
}

export interface FlowEntityLookups {
  sites?: Array<{ id: number; name: string }>;
  devices?: Array<{ id: number; name: string; retired_at?: string | null }>;
  probes?: Array<{ id: number; name: string }>;
}

function lookupOwn<T>(dict: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.hasOwn(dict, key) ? dict[key] : undefined;
}

const CATEGORY_IDS_BY_LABEL: Record<string, string> = Object.fromEntries(
  APP_CATEGORY_OPTIONS.map((c) => [c.label, c.value]),
);

const DIRECTION_IDS_BY_LABEL: Record<string, string> = Object.fromEntries(
  FLOW_DIRECTIONS.map((d) => [d.label, d.value]),
);

const PROTOCOL_NUMBERS_BY_NAME: Record<string, string> = Object.fromEntries(
  Object.entries(FLOW_PROTOCOLS).map(([num, name]) => [name, num]),
);

export function protocolName(p: number | string | null | undefined): string {
  return flowProtocolName(p);
}

/**
 * Reverse protocol lookup matching `admin-flows.js` `protocolNumber`:
 * maps server protocol names (`TCP`, `IPv6`, `Proto 99`) back to numeric ids.
 */
export function protocolNumber(name: string | number | null | undefined): string {
  if (name == null || name === '') return '';
  const s = String(name).trim();
  const mapped = lookupOwn(PROTOCOL_NUMBERS_BY_NAME, s);
  if (mapped !== undefined) return mapped;
  const m = /^Proto (\d+)$/.exec(s);
  if (m) {
    const n = Number(m[1]);
    return n >= 0 && n <= 255 ? String(n) : '';
  }
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    return n >= 0 && n <= 255 ? String(n) : '';
  }
  return '';
}

export function categoryId(label: string | null | undefined): string {
  if (!label) return '';
  return lookupOwn(CATEGORY_IDS_BY_LABEL, label) ?? '';
}

export function categoryLabel(id: string | number | null | undefined): string {
  if (id == null || id === '') return '';
  const s = String(id);
  return lookupOwn(APP_CATEGORY_LABELS, s) ?? s;
}

export function directionId(label: string | null | undefined): string {
  if (!label) return '';
  return lookupOwn(DIRECTION_IDS_BY_LABEL, label) ?? '';
}

export function directionLabel(id: string | number | null | undefined): string {
  if (id == null || id === '') return '';
  const s = String(id);
  return lookupOwn(FLOW_DIRECTION_LABELS, s) ?? s;
}

export function sourceLabel(id: string | number | null | undefined): string {
  if (id == null || id === '') return '';
  const s = String(id);
  return lookupOwn(FLOW_SOURCE_LABELS, s) ?? s;
}

export function eventLabel(id: string | number | null | undefined): string {
  if (id == null || id === '') return '';
  const s = String(id);
  return lookupOwn(FIREWALL_EVENT_LABELS, s) ?? s;
}

function lookupEntityName(
  items: Array<{ id: number; name: string }> | undefined,
  id: string,
  prefix: string,
): string {
  const found = items?.find((item) => String(item.id) === String(id));
  return found?.name || `${prefix}:${id}`;
}

/**
 * Builds active filter chips in v1's order (`admin-flows.js` `renderActiveChips`).
 * Tests `!== ''` so `'0'` (`sFlow`, `None`, `Unknown`, `HOPOPT`) renders a chip.
 */
export function activeFlowChips(filters: FlowFilters, lookups?: FlowEntityLookups): FlowChip[] {
  const chips: FlowChip[] = [];
  if (filters.src !== '') chips.push({ field: 'src', key: 'src', value: filters.src });
  if (filters.dst !== '') chips.push({ field: 'dst', key: 'dst', value: filters.dst });
  if (filters.dstPort !== '') chips.push({ field: 'dstPort', key: 'dport', value: filters.dstPort });
  if (filters.servicePort !== '') {
    chips.push({ field: 'servicePort', key: 'service', value: filters.servicePort });
  }
  if (filters.protocol !== '') {
    chips.push({ field: 'protocol', key: 'proto', value: protocolName(filters.protocol) });
  }
  if (filters.appCategory !== '') {
    chips.push({ field: 'appCategory', key: 'app', value: categoryLabel(filters.appCategory) });
  }
  if (filters.direction !== '') {
    chips.push({ field: 'direction', key: 'direction', value: directionLabel(filters.direction) });
  }
  if (filters.dstCountry !== '') {
    chips.push({ field: 'dstCountry', key: 'country', value: filters.dstCountry.toUpperCase() });
  }
  if (filters.dstAsn !== '') {
    chips.push({
      field: 'dstAsn',
      key: 'asn',
      value: `AS${filters.dstAsn.replace(/^AS/i, '')}`,
    });
  }
  if (filters.flowSource !== '') {
    chips.push({ field: 'flowSource', key: 'source', value: sourceLabel(filters.flowSource) });
  }
  if (filters.firewallEvent !== '') {
    chips.push({ field: 'firewallEvent', key: 'event', value: eventLabel(filters.firewallEvent) });
  }
  if (filters.siteId !== '') {
    chips.push({
      field: 'siteId',
      key: 'site',
      value: lookupEntityName(lookups?.sites, filters.siteId, 'site'),
    });
  }
  if (filters.deviceId !== '') {
    chips.push({
      field: 'deviceId',
      key: 'device',
      value: lookupEntityName(lookups?.devices, filters.deviceId, 'dev'),
    });
  }
  if (filters.probeId !== '') {
    chips.push({
      field: 'probeId',
      key: 'probe',
      value: lookupEntityName(lookups?.probes, filters.probeId, 'probe'),
    });
  }
  return chips;
}

/**
 * Toggles a single filter field against `filters`: sets it when different,
 * clears it when already active, and ignores an empty `value`.
 */
export function toggleFilter(
  filters: FlowFilters,
  field: keyof FlowFilters,
  value: string,
): FlowFilters {
  const normalized = field === 'dstCountry' ? value.trim().toUpperCase() : value.trim();
  if (normalized === '') return filters;
  const current = field === 'dstCountry' ? filters[field].toUpperCase() : filters[field];
  return {
    ...filters,
    [field]: current === normalized ? '' : normalized,
  };
}

/**
 * Conversation row drill-down: sets `src`, `dst`, and `dstPort` (omitting and
 * clearing `dstPort` when `dst_port` is 0 for portless ICMP/GRE/ESP), and switches
 * to the Flow Samples tab.
 */
export function conversationDrill(
  filters: FlowFilters,
  conv: Pick<FlowConversation, 'src_addr' | 'dst_addr' | 'dst_port'>,
): { filters: FlowFilters; tab: 'samples' } {
  return {
    filters: {
      ...filters,
      src: conv.src_addr ?? '',
      dst: conv.dst_addr ?? '',
      dstPort: conv.dst_port && conv.dst_port > 0 ? String(conv.dst_port) : '',
    },
    tab: 'samples',
  };
}

export type FlowRankingKind =
  | 'sources'
  | 'destinations'
  | 'services'
  | 'protocols'
  | 'categories'
  | 'directions'
  | 'countries'
  | 'asns';

export interface FlowRankingItem {
  key: string;
  value: number;
  port?: number;
  records?: number;
  recordsText?: string;
  filterField: keyof FlowFilters;
  filterValue: string;
  clickable: boolean;
  active: boolean;
  tooltip: string;
}

const RANKING_FIELD_MAP: Record<FlowRankingKind, keyof FlowFilters> = {
  sources: 'src',
  destinations: 'dst',
  services: 'servicePort',
  protocols: 'protocol',
  categories: 'appCategory',
  directions: 'direction',
  countries: 'dstCountry',
  asns: 'dstAsn',
};

function resolveRankingFilterValue(
  kind: FlowRankingKind,
  row: FlowKeyCount | FlowPortCount,
): string {
  const rawKey = String(row.key ?? '').trim();
  switch (kind) {
    case 'sources':
    case 'destinations':
      return rawKey !== '' && isLikelyAddress(rawKey) ? rawKey : '';
    case 'services': {
      const port = (row as FlowPortCount).port;
      return typeof port === 'number' && port >= 1 && port <= 65535 ? String(port) : '';
    }
    case 'protocols':
      return protocolNumber(rawKey);
    case 'categories':
      return categoryId(rawKey);
    case 'directions':
      return directionId(rawKey);
    case 'countries':
      return /^[A-Za-z]{2}$/.test(rawKey) ? rawKey.toUpperCase() : '';
    case 'asns': {
      const bare = rawKey.replace(/^AS/i, '').trim();
      if (!/^\d{1,10}$/.test(bare)) return '';
      const n = Number(bare);
      return n >= 1 && n <= 4294967295 ? String(n) : '';
    }
  }
}

/**
 * Maps server ranking rows without any client-side row cap (By Application can
 * return up to 14 rows; top-N cards return 10). Rows without a usable filter value
 * (port 0, unknown protocol/category/direction name) get `clickable: false`.
 */
export function rankingRows(
  kind: FlowRankingKind,
  rows: Array<FlowKeyCount | FlowPortCount> | undefined,
  filters: FlowFilters,
): FlowRankingItem[] {
  const filterField = RANKING_FIELD_MAP[kind];
  const currentFilter =
    filterField === 'dstCountry' ? filters[filterField].toUpperCase() : filters[filterField];

  return (rows ?? []).map((row) => {
    const filterValue = resolveRankingFilterValue(kind, row);
    const clickable = filterValue !== '';
    const active = clickable && currentFilter === filterValue;
    const records = typeof row.records === 'number' ? row.records : undefined;
    const recordsText =
      records !== undefined
        ? `${formatCompactNumber(records).toLowerCase()} ${
            records === 1 ? 'flow record' : 'flow records'
          }`
        : undefined;
    const port = 'port' in row && typeof row.port === 'number' ? row.port : undefined;
    const baseLabel = row.key || 'Unknown';
    const tooltip = recordsText ? `${baseLabel} · ${recordsText}` : baseLabel;

    return {
      key: row.key ?? '',
      value: Number(row.count) || 0,
      port,
      records,
      recordsText,
      filterField,
      filterValue,
      clickable,
      active,
      tooltip,
    };
  });
}

export const PANEL_NAMES: Record<string, string> = {
  totals: 'Totals',
  unique_src_addr: 'Unique sources',
  unique_dst_addr: 'Unique destinations',
  local_traffic: 'Local traffic',
  sampling: 'Sampling rate',
  protocols: 'Protocols',
  by_app_category: 'Applications',
  by_direction: 'Direction',
  top_countries: 'Top countries',
  top_asns: 'Top networks (ASN)',
  top_sources: 'Top sources',
  top_destinations: 'Top destinations',
  top_services: 'Top services',
  top_conversations: 'Top conversations',
  bytes_over_time: 'Traffic over time',
};

export type FlowPanelId =
  | 'bandwidth'
  | 'sources'
  | 'destinations'
  | 'services'
  | 'protocols'
  | 'categories'
  | 'directions'
  | 'countries'
  | 'asns'
  | 'conversations';

export type FlowTileId = 'flows' | 'bytes' | 'throughput' | 'packets' | 'fanout' | 'protocols';

const ALL_TILE_IDS: FlowTileId[] = [
  'flows',
  'bytes',
  'throughput',
  'packets',
  'fanout',
  'protocols',
];

const BLOCK_TO_PANEL: Record<string, FlowPanelId> = {
  bytes_over_time: 'bandwidth',
  top_sources: 'sources',
  top_destinations: 'destinations',
  top_services: 'services',
  protocols: 'protocols',
  by_protocol: 'protocols',
  by_app_category: 'categories',
  by_category: 'categories',
  by_direction: 'directions',
  top_countries: 'countries',
  top_asns: 'asns',
  top_conversations: 'conversations',
};

export interface FlowPanelPartials {
  /** Badge text per panel (`"partial — <reason>"` or `"partial — last hour only"`). */
  panels: Partial<Record<FlowPanelId, string>>;
  /** Tooltip per stat tile (`"Partial — <reason>"`) when that tile is partial. */
  tiles: Partial<Record<FlowTileId, string>>;
  /** Human-readable degraded block names for the page-wide banner. */
  degradedNames: string[];
}

/**
 * Mirrors v1 `PANEL_HOSTS` / `PANEL_TILES` / `markPartialPanels` (`admin-flows.js` L832–884).
 * `unique_src_addr` and `unique_dst_addr` outline only the Unique Src / Dst tile;
 * `totals`, `local_traffic`, and `sampling` outline all six stat tiles.
 */
export function panelPartials(stats: FlowStats | undefined): FlowPanelPartials {
  const panels: Partial<Record<FlowPanelId, string>> = {};
  const tiles: Partial<Record<FlowTileId, string>> = {};
  if (!stats) return { panels, tiles, degradedNames: [] };

  const degradedBlocks = stats.degraded ? (stats.degraded_blocks ?? []) : [];
  const degradedNames = degradedBlocks.map((b) => lookupOwn(PANEL_NAMES, b) ?? b);
  const blocks = [...degradedBlocks, ...(stats.partial_blocks ?? [])];
  const reasons = stats.partial_reasons ?? {};

  for (const block of blocks) {
    const reason = lookupOwn(reasons, block) || 'last hour only';
    if (block === 'unique_src_addr' || block === 'unique_dst_addr') {
      tiles.fanout = `Partial — ${reason}`;
      continue;
    }
    if (block === 'totals' || block === 'local_traffic' || block === 'sampling') {
      for (const tileId of ALL_TILE_IDS) {
        tiles[tileId] = `Partial — ${reason}`;
      }
      continue;
    }
    const panel = lookupOwn(BLOCK_TO_PANEL, block);
    if (panel) {
      panels[panel] = `partial — ${reason}`;
    }
  }

  return { panels, tiles, degradedNames };
}

const RANGE_NAMES: Record<string, string> = {
  '1': 'last hour',
  '6': 'last 6 hours',
  '12': 'last 12 hours',
  '24': 'last 24 hours',
  '168': 'last 7 days',
  '720': 'last 30 days',
  '2160': 'last 90 days',
};

export function loadingTitle(hours: number, filters: FlowFilters): string {
  const parts = ['Loading flows', lookupOwn(RANGE_NAMES, String(hours)) ?? `last ${hours} h`];
  if (filters.src) parts.push(`source ${filters.src}`);
  if (filters.dst) parts.push(`destination ${filters.dst}`);
  if (filters.dstPort !== '') parts.push(`port ${filters.dstPort}`);
  if (filters.servicePort !== '') parts.push(`service ${filters.servicePort}`);
  if (filters.dstAsn) parts.push(`AS${filters.dstAsn.replace(/^AS/i, '')}`);
  return parts.join(' · ');
}

/**
 * Port of `AdminCommon.flowReclassText` (`admin-common.js` L716–736).
 */
export function flowReclassText(v?: FlowReclassStatus | null): string {
  if (!v || Array.isArray(v) || v.phase === 'done' || !v.phase) return '';
  const pct = Math.floor(v.percent || 0);
  const eta =
    v.eta_hours && v.eta_hours > 0
      ? v.eta_hours < 1
        ? ', under an hour left'
        : `, about ${Math.ceil(v.eta_hours)} h left`
      : '';
  switch (v.phase) {
    case 'pending':
      return 'Reclassifying flow history — starting within 5 minutes. Direction and services in older history may still show the previous rule.';
    case 'paused':
      return `Reclassifying flow history — paused: ${v.paused_reason || 'waiting'} (${pct}% done).`;
    case 'waiting':
      return `Reclassifying flow history — waiting: ${v.paused_reason || 'new flows still carry the old rule'} (${pct}% done).`;
    case 'rebuilding': {
      let text = `Rebuilding ${v.rebuild_tier || 'flow'} flow summaries — ${pct}%${eta}. Long ranges may still show the previous rule until it finishes.`;
      if (v.paused_reason) text += ` Waiting: ${v.paused_reason}.`;
      if (v.failing && v.failing > 0) {
        text += ` ${v.failing} summary bucket${v.failing === 1 ? '' : 's'} failing — see the server log.`;
      }
      return text;
    }
    default:
      return `Reclassifying flow history — ${pct}%${eta}. Direction and services in older history may still show the previous rule until it finishes.`;
  }
}

/** The classic console's hint for a reclassification run with no networks listed. */
export const FLOW_RECLASS_EMPTY_LIST_HINT =
  'Add your public networks above, save, and press Reapply — the running job restarts with them.';

/**
 * Whether to show FLOW_RECLASS_EMPTY_LIST_HINT (port of `loadFlowReclassStatus`,
 * admin-main.js): a reclassification is running (not done, not the summary
 * rebuild that follows it) while the SAVED network list is empty - the run is
 * then rewriting history with the private ranges only, which is rarely what
 * the operator meant.
 */
export function flowReclassNeedsNetworks(
  v: FlowReclassStatus | null | undefined,
  savedNetworks: string,
): boolean {
  if (!v || Array.isArray(v) || !v.phase) return false;
  if (v.phase === 'done' || v.phase === 'rebuilding') return false;
  return savedNetworks.trim() === '';
}

export function samplingChipText(stats: FlowStats | undefined, isError = false): string {
  if (!stats || isError) return '--';
  const lo = Math.max(1, Math.round(stats.sampling_rate_min || 0));
  const hi = Math.max(1, Math.round(stats.sampling_rate_max || stats.avg_sampling_rate || 0));
  return hi > lo ? `1:${lo} – 1:${hi}` : `1:${hi}`;
}

let displayNamesCache: Intl.DisplayNames | null | undefined;

/**
 * Resolves an ISO country code via `Intl.DisplayNames`, catching the `RangeError`
 * thrown on malformed codes and falling back to the raw code.
 */
export function countryName(code: string | null | undefined): string {
  const raw = String(code ?? '').trim();
  if (!raw) return '';
  try {
    if (displayNamesCache === undefined) {
      displayNamesCache =
        typeof Intl !== 'undefined' && typeof Intl.DisplayNames === 'function'
          ? new Intl.DisplayNames(['en'], { type: 'region' })
          : null;
    }
    const resolved = displayNamesCache?.of(raw.toUpperCase());
    return resolved || raw;
  } catch {
    return raw;
  }
}

export type BandwidthMode = 'rate' | 'total' | 'mix';

export const BANDWIDTH_MODES: Array<{ value: BandwidthMode; label: string }> = [
  { value: 'rate', label: 'Throughput' },
  { value: 'total', label: 'Transfer' },
  { value: 'mix', label: 'Combined' },
];

export interface BandwidthChartModel {
  timestamps: number[];
  series: ChartSeries[];
  kind: ChartKind;
  emptyMessage: string;
}

/**
 * Builds the 3-mode bandwidth series (`Throughput` / `Transfer` / `Combined`)
 * from cached `FlowStats` without re-fetching, including v1's last-hour-only
 * degraded notice when `bytes_over_time` fell back on a >1h window.
 */
export function bandwidthSeries(
  stats: FlowStats | undefined,
  mode: BandwidthMode,
  hours = 24,
): BandwidthChartModel {
  if (!stats) {
    return {
      timestamps: [],
      series: [],
      kind: mode === 'total' ? 'bytes' : 'bps',
      emptyMessage: '—',
    };
  }
  if (
    stats.degraded &&
    (stats.degraded_blocks ?? []).includes('bytes_over_time') &&
    hours > 1
  ) {
    return {
      timestamps: [],
      series: [],
      kind: mode === 'total' ? 'bytes' : 'bps',
      emptyMessage: 'Only the last hour is available for this range — reload to try again',
    };
  }

  const intervalSec =
    stats.bucket_seconds && Number.isFinite(stats.bucket_seconds) && stats.bucket_seconds > 0
      ? stats.bucket_seconds
      : 3600;
  const parsed: Array<{ ts: number; bytes: number; bps: number }> = [];
  for (const pt of stats.bytes_over_time ?? []) {
    const ts = bucketToMs(pt.bucket);
    if (ts == null) continue;
    const bytes = Math.max(0, Number(pt.count) || 0);
    parsed.push({ ts, bytes, bps: (bytes * 8) / intervalSec });
  }
  parsed.sort((a, b) => a.ts - b.ts);

  if (parsed.length === 0) {
    return {
      timestamps: [],
      series: [],
      kind: mode === 'total' ? 'bytes' : 'bps',
      emptyMessage: 'No traffic in this range',
    };
  }

  const timestamps = parsed.map((p) => p.ts);
  const bpsValues = parsed.map((p) => p.bps);
  const byteValues = parsed.map((p) => p.bytes);

  if (mode === 'total') {
    return {
      timestamps,
      kind: 'bytes',
      emptyMessage: 'No traffic in this range',
      series: [
        {
          label: 'Transfer',
          color: 'var(--fwmon-series-4)',
          values: byteValues,
          draw: 'bars',
          kind: 'bytes',
        },
      ],
    };
  }

  if (mode === 'mix') {
    return {
      timestamps,
      kind: 'bps',
      emptyMessage: 'No traffic in this range',
      series: [
        {
          label: 'Throughput',
          color: 'var(--fwmon-series-1)',
          values: bpsValues,
          draw: 'line',
          kind: 'bps',
          scale: 'y',
        },
        {
          label: 'Transfer',
          color: 'var(--fwmon-series-4)',
          values: byteValues,
          draw: 'bars',
          kind: 'bytes',
          scale: 'y2',
        },
      ],
    };
  }

  return {
    timestamps,
    kind: 'bps',
    emptyMessage: 'No traffic in this range',
    series: [
      {
        label: 'Throughput',
        color: 'var(--fwmon-series-1)',
        values: bpsValues,
        draw: 'line',
        kind: 'bps',
      },
    ],
  };
}

const SEV_RANK: Record<string, number> = {
  critical: 0,
  warning: 1,
  info: 2,
};

export function sortDetections(rows: FlowDetection[]): FlowDetection[] {
  return [...rows].sort((a, b) => {
    const ra = lookupOwn(SEV_RANK, a.severity ?? '') ?? 9;
    const rb = lookupOwn(SEV_RANK, b.severity ?? '') ?? 9;
    if (ra !== rb) return ra - rb;
    const ta = Date.parse(a.detected_at ?? '') || 0;
    const tb = Date.parse(b.detected_at ?? '') || 0;
    return tb - ta;
  });
}

/**
 * Best-effort ASN -> organisation index assembled from geo-lookup entries and
 * loaded flow samples so Top ASNs can display known org names alongside `AS<n>`.
 */
export function asnOrgIndex(
  samples?: FlowSample[],
  geoByIp?: Record<string, GeoInfo | null | undefined>,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (geoByIp) {
    for (const info of Object.values(geoByIp)) {
      if (info?.asn && info.asn_org) {
        out[String(info.asn)] = info.asn_org;
      }
    }
  }
  if (samples) {
    for (const s of samples) {
      if (s.src_asn && s.src_asn_org && !Object.hasOwn(out, String(s.src_asn))) {
        out[String(s.src_asn)] = s.src_asn_org;
      }
      if (s.dst_asn && s.dst_asn_org && !Object.hasOwn(out, String(s.dst_asn))) {
        out[String(s.dst_asn)] = s.dst_asn_org;
      }
    }
  }
  return out;
}

function cleanFilenamePart(raw: string): string {
  return raw.replace(/[^a-z0-9._-]/gi, '');
}

/**
 * Mirrors v1 `filterSignature()` (`admin-flows.js` L1576–1593), always starting
 * with `recent` and sanitising every part against `[^a-z0-9._-]`.
 */
export function csvFilterSignature(filters: FlowFilters): string {
  const bits = ['recent'];
  const push = (prefix: string, raw: string) => {
    const clean = cleanFilenamePart(raw);
    if (clean !== '') bits.push(`${prefix}${clean}`);
  };
  if (filters.siteId) push('site', filters.siteId);
  if (filters.deviceId) push('dev', filters.deviceId);
  if (filters.probeId) push('probe', filters.probeId);
  if (filters.protocol !== '') push('proto', filters.protocol);
  if (filters.src) push('src-', filters.src);
  if (filters.dst) push('dst-', filters.dst);
  if (filters.dstPort !== '') push('port', filters.dstPort);
  if (filters.servicePort !== '') push('svc', filters.servicePort);
  if (filters.appCategory !== '') push('cat', filters.appCategory);
  if (filters.direction !== '') push('dir', filters.direction);
  if (filters.dstCountry) push('cc-', filters.dstCountry);
  if (filters.dstAsn) push('as', filters.dstAsn);
  if (filters.flowSource !== '') push('src', filters.flowSource);
  if (filters.firewallEvent !== '') push('evt', filters.firewallEvent);
  return bits.join('-');
}

export function csvFilename(filters: FlowFilters, now: Date = new Date()): string {
  const ts = now.toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const sig = csvFilterSignature(filters);
  return `flows-${ts}${sig ? `-${sig}` : ''}.csv`;
}
