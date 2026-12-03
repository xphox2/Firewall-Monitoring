import {
  APP_CATEGORY_OPTIONS,
  EMPTY_FLOW_FILTERS,
  FIREWALL_EVENT_OPTIONS,
  FLOW_DIRECTIONS,
  FLOW_SOURCE_OPTIONS,
  isLikelyAddress,
  isValidPort,
  type FlowFilters,
} from './flows';

export type FlowDataTab = 'conversations' | 'samples';

export interface FlowUrlState {
  hours: number;
  tab: FlowDataTab;
  filters: FlowFilters;
}

export const DEFAULT_FLOW_HOURS = 24;
export const DEFAULT_FLOW_TAB: FlowDataTab = 'conversations';
/**
 * The longest window, in hours: the server's own limit. The flows handlers
 * read `hours` with `httputil.ParseHours` — a whole number (strconv.Atoi)
 * from 1 to 8760 — and silently use 24 for anything else, so the page
 * accepts exactly that and nothing narrower.
 */
export const MAX_FLOW_HOURS = 8760;

/**
 * Every query-string key v1 (`admin-flows.js` `URL_KEYS`) reads and writes,
 * so deep links work identically across `/admin/flows` and `/admin/v2/flows`.
 */
export const FLOW_URL_KEYS = [
  'hours',
  'site_id',
  'device_id',
  'probe_id',
  'protocol',
  'src',
  'dst',
  'dport',
  'svc',
  'category',
  'direction',
  'country',
  'asn',
  'source',
  'event',
  'tab',
] as const;

export const FLOW_FILTER_URL_MAP: Array<{
  urlKey: Exclude<(typeof FLOW_URL_KEYS)[number], 'hours' | 'tab'>;
  field: keyof FlowFilters;
}> = [
  { urlKey: 'site_id', field: 'siteId' },
  { urlKey: 'device_id', field: 'deviceId' },
  { urlKey: 'probe_id', field: 'probeId' },
  { urlKey: 'protocol', field: 'protocol' },
  { urlKey: 'src', field: 'src' },
  { urlKey: 'dst', field: 'dst' },
  { urlKey: 'dport', field: 'dstPort' },
  { urlKey: 'svc', field: 'servicePort' },
  { urlKey: 'category', field: 'appCategory' },
  { urlKey: 'direction', field: 'direction' },
  { urlKey: 'country', field: 'dstCountry' },
  { urlKey: 'asn', field: 'dstAsn' },
  { urlKey: 'source', field: 'flowSource' },
  { urlKey: 'event', field: 'firewallEvent' },
];

const VALID_CATEGORY_IDS = new Set(APP_CATEGORY_OPTIONS.map((o) => o.value));
const VALID_DIRECTION_IDS = new Set(FLOW_DIRECTIONS.map((o) => o.value));
const VALID_SOURCE_IDS = new Set(FLOW_SOURCE_OPTIONS.map((o) => o.value));
const VALID_EVENT_IDS = new Set(FIREWALL_EVENT_OPTIONS.map((o) => o.value));

function parsePositiveUint32(raw: string): string {
  if (!/^\d{1,10}$/.test(raw)) return '';
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= 4294967295 ? String(n) : '';
}

function parseBoundedUint(raw: string, min: number, max: number): string {
  if (!/^\d+$/.test(raw)) return '';
  const n = Number(raw);
  return Number.isInteger(n) && n >= min && n <= max ? String(n) : '';
}

function parseOptionId(raw: string, allowed: ReadonlySet<string>): string {
  if (!/^\d+$/.test(raw)) return '';
  const canonical = String(Number(raw));
  return allowed.has(canonical) ? canonical : '';
}

/**
 * Validates and normalises a single `FlowFilters` field exactly as `parseFlowUrl`
 * does, returning `''` when the value would be ignored by the server.
 */
export function sanitizeFlowFilterField(field: keyof FlowFilters, raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim();
  if (trimmed === '') return '';
  switch (field) {
    case 'siteId':
    case 'deviceId':
    case 'probeId':
    case 'dstAsn':
      return parsePositiveUint32(trimmed);
    case 'protocol':
      return parseBoundedUint(trimmed, 0, 255);
    case 'src':
    case 'dst':
      return isLikelyAddress(trimmed) ? trimmed : '';
    case 'dstPort':
    case 'servicePort':
      return isValidPort(trimmed) ? String(Number(trimmed)) : '';
    case 'appCategory':
      return parseOptionId(trimmed, VALID_CATEGORY_IDS);
    case 'direction':
      return parseOptionId(trimmed, VALID_DIRECTION_IDS);
    case 'dstCountry': {
      const upper = trimmed.toUpperCase();
      return /^[A-Z]{2}$/.test(upper) ? upper : '';
    }
    case 'flowSource':
      return parseOptionId(trimmed, VALID_SOURCE_IDS);
    case 'firewallEvent':
      return parseOptionId(trimmed, VALID_EVENT_IDS);
  }
}

export function sanitizeFlowHours(raw: string | number | null | undefined): number {
  const text = String(raw ?? '').trim();
  // Atoi's syntax: optional sign, decimal digits. A fraction ("0.5") is not
  // a window the server can use, so it is the default here too.
  if (!/^\+?\d+$/.test(text)) return DEFAULT_FLOW_HOURS;
  const n = Number(text);
  if (!Number.isInteger(n) || n < 1 || n > MAX_FLOW_HOURS) return DEFAULT_FLOW_HOURS;
  return n;
}

export function sanitizeFlowTab(raw: string | null | undefined): FlowDataTab {
  return raw === 'samples' ? 'samples' : DEFAULT_FLOW_TAB;
}

function toSearchParams(search: string | URLSearchParams): URLSearchParams {
  if (search instanceof URLSearchParams) return new URLSearchParams(search);
  const raw = search.startsWith('?') ? search.slice(1) : search;
  return new URLSearchParams(raw);
}

/**
 * Parses a URL query string into validated `FlowUrlState`.
 * Invalid, empty, or legacy v2 tab values (`talkers`, `detections`) fall back cleanly.
 */
export function parseFlowUrl(search: string | URLSearchParams): FlowUrlState {
  const params = toSearchParams(search);
  const hours = sanitizeFlowHours(params.get('hours'));
  const tab = sanitizeFlowTab(params.get('tab'));
  const filters: FlowFilters = { ...EMPTY_FLOW_FILTERS };
  for (const { urlKey, field } of FLOW_FILTER_URL_MAP) {
    filters[field] = sanitizeFlowFilterField(field, params.get(urlKey));
  }
  return { hours, tab, filters };
}

export interface FlowUrlPatch {
  hours?: number;
  tab?: FlowDataTab;
  filters?: Partial<FlowFilters>;
}

/**
 * Applies `patch` (or a complete `FlowUrlState`) onto `currentSearch`, preserving
 * any unknown query parameters and omitting default values (`hours=24`, `tab=conversations`)
 * and empty/invalid filter fields.
 */
export function writeFlowUrl(
  currentSearch: string | URLSearchParams,
  patch: FlowUrlPatch | FlowUrlState,
): string {
  const params = toSearchParams(currentSearch);
  const base = parseFlowUrl(params);

  const nextHours = patch.hours !== undefined ? sanitizeFlowHours(patch.hours) : base.hours;
  const nextTab = patch.tab !== undefined ? sanitizeFlowTab(patch.tab) : base.tab;
  const nextFilters: FlowFilters = { ...base.filters };
  if (patch.filters) {
    for (const key of Object.keys(patch.filters) as Array<keyof FlowFilters>) {
      const val = patch.filters[key];
      if (val !== undefined) {
        nextFilters[key] = sanitizeFlowFilterField(key, val);
      }
    }
  }

  if (nextHours === DEFAULT_FLOW_HOURS) {
    params.delete('hours');
  } else {
    params.set('hours', String(nextHours));
  }

  if (nextTab === DEFAULT_FLOW_TAB) {
    params.delete('tab');
  } else {
    params.set('tab', nextTab);
  }

  for (const { urlKey, field } of FLOW_FILTER_URL_MAP) {
    const val = nextFilters[field];
    if (val === '') {
      params.delete(urlKey);
    } else {
      params.set(urlKey, val);
    }
  }

  return params.toString();
}
