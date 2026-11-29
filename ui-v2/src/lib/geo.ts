import { apiFetch } from './api';

export interface GeoInfo {
  country?: string;
  asn?: number;
  asn_org?: string;
  asn_prefix?: string;
}

const GEO_CHUNK_SIZE = 100;

function parseIPv4Octets(ip: string): [number, number, number, number] | null {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) return null;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return parts as [number, number, number, number];
}

function isNonRoutableIPv4([b0, b1, b2, b3]: [number, number, number, number]): boolean {
  if (b0 === 0 && b1 === 0 && b2 === 0 && b3 === 0) return true; // unspecified 0.0.0.0
  if (b0 === 127) return true; // loopback 127.0.0.0/8
  if (b0 === 10) return true; // private 10.0.0.0/8
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true; // private 172.16.0.0/12
  if (b0 === 192 && b1 === 168) return true; // private 192.168.0.0/16
  if (b0 === 169 && b1 === 254) return true; // link-local unicast 169.254.0.0/16
  if (b0 === 224 && b1 === 0 && b2 === 0) return true; // link-local multicast 224.0.0.0/24
  return false;
}

function parseIPv6Groups(ip: string): number[] | null {
  if (!ip.includes(':')) return null;
  // Reject zone identifiers and invalid characters.
  if (!/^[0-9a-fA-F:.]+$/.test(ip)) return null;
  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  let working = ip;
  let v4Tail: [number, number] | null = null;
  const lastColon = working.lastIndexOf(':');
  if (working.includes('.')) {
    const tail = working.slice(lastColon + 1);
    const octets = parseIPv4Octets(tail);
    if (!octets) return null;
    v4Tail = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
    working = `${working.slice(0, lastColon)}:0:0`;
  }

  const halves = working.split('::');
  const parseSide = (side: string): number[] | null => {
    if (side === '') return [];
    const tokens = side.split(':');
    const nums: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
      nums.push(parseInt(tok, 16));
    }
    return nums;
  };

  let groups: number[];
  if (halves.length === 2) {
    const left = parseSide(halves[0]!);
    const right = parseSide(halves[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const all = parseSide(halves[0]!);
    if (!all || all.length !== 8) return null;
    groups = all;
  }

  if (v4Tail) {
    groups[6] = v4Tail[0];
    groups[7] = v4Tail[1];
  }
  return groups;
}

function isNonRoutableIPv6(groups: number[]): boolean {
  const allFirst6Zero = groups.slice(0, 6).every((g) => g === 0);
  if (allFirst6Zero && groups[6] === 0 && groups[7] === 0) return true; // :: unspecified
  if (allFirst6Zero && groups[6] === 0 && groups[7] === 1) return true; // ::1 loopback
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const g6 = groups[6]!;
    const g7 = groups[7]!;
    return isNonRoutableIPv4([(g6 >> 8) & 0xff, g6 & 0xff, (g7 >> 8) & 0xff, g7 & 0xff]);
  }
  const g0 = groups[0]!;
  if ((g0 & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA private
  if ((g0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local unicast
  if ((g0 & 0xff0f) === 0xff01 || (g0 & 0xff0f) === 0xff02) return true; // interface/link-local multicast
  return false;
}

/**
 * Normalises an address or CIDR (`192.0.2.0/24` -> `192.0.2.0`) and returns `null`
 * for unparseable, private, loopback, link-local, or unspecified addresses —
 * matching `LookupGeoBatch` on the server so no pointless lookups are sent.
 */
export function normalizeLookupAddress(raw: string | null | undefined): string | null {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return null;
  const slashIdx = trimmed.indexOf('/');
  const base = (slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed).trim();
  if (!base) return null;

  const v4 = parseIPv4Octets(base);
  if (v4) {
    return isNonRoutableIPv4(v4) ? null : base;
  }

  const v6 = parseIPv6Groups(base);
  if (v6) {
    return isNonRoutableIPv6(v6) ? null : base;
  }

  return null;
}

export function normalizeLookupList(
  addresses: ReadonlyArray<string | null | undefined>,
): { unique: string[]; key: string } {
  const seen = new Set<string>();
  for (const raw of addresses) {
    const norm = normalizeLookupAddress(raw);
    if (norm) seen.add(norm);
  }
  const unique = Array.from(seen).sort();
  return { unique, key: unique.join(',') };
}

export function parseGeoLookupResponse(raw: unknown): Record<string, GeoInfo> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  return raw as Record<string, GeoInfo>;
}

export type GeoBatchFetcher = (ips: string[]) => Promise<unknown>;

export interface GeoStoreDebugSizes {
  mounted: number;
  cache: number;
  inFlight: number;
  pending: number;
  failedCooldown: number;
  listeners: number;
}

export interface GeoStore {
  subscribe: (listener: () => void) => () => void;
  getSnapshot: () => number;
  get: (rawAddress: string | null | undefined) => GeoInfo | null | undefined;
  registerSubscriber: (id: symbol, addressKey: string, uniqueAddresses: string[]) => void;
  unregisterSubscriber: (id: symbol) => void;
  retryFailed: () => void;
  getDebugSizes: () => GeoStoreDebugSizes;
}

/**
 * De-duplicated GeoIP store with microtask coalescing, 100-IP batching, negative
 * caching for omitted addresses, and failure cooldown so persistent errors never
 * trigger render loops.
 */
export function createGeoStore(
  fetchBatch: GeoBatchFetcher = (ips) =>
    apiFetch<unknown>(`/admin/api/geo/lookup?ips=${encodeURIComponent(ips.join(','))}`),
): GeoStore {
  const cache = new Map<string, GeoInfo | null>();
  const inFlight = new Set<string>();
  const pending = new Set<string>();
  const failedCooldown = new Set<string>();
  const listeners = new Set<() => void>();
  const mounted = new Map<symbol, { key: string; addresses: string[] }>();

  let version = 0;
  let flushScheduled = false;
  let lastGlobalKey = '';

  const computeGlobalKey = (): string => {
    const union = new Set<string>();
    for (const sub of mounted.values()) {
      for (const ip of sub.addresses) union.add(ip);
    }
    return Array.from(union).sort().join(',');
  };

  const notify = () => {
    version += 1;
    listeners.forEach((fn) => fn());
  };

  const scheduleFlush = () => {
    if (flushScheduled || pending.size === 0) return;
    flushScheduled = true;
    queueMicrotask(() => {
      flushScheduled = false;
      if (pending.size === 0) return;
      const all = Array.from(pending);
      pending.clear();
      for (const ip of all) inFlight.add(ip);

      for (let i = 0; i < all.length; i += GEO_CHUNK_SIZE) {
        const chunk = all.slice(i, i + GEO_CHUNK_SIZE);
        void fetchBatch(chunk)
          .then((res) => {
            const map = parseGeoLookupResponse(res);
            for (const ip of chunk) {
              inFlight.delete(ip);
              failedCooldown.delete(ip);
              const entry = Object.hasOwn(map, ip) ? map[ip] : undefined;
              cache.set(ip, entry && (entry.country || entry.asn) ? entry : null);
            }
            notify();
          })
          .catch(() => {
            for (const ip of chunk) {
              inFlight.delete(ip);
              failedCooldown.add(ip);
            }
            // Deliberately do NOT notify subscribers on failure: nothing renderable
            // changed, and notifying would risk a re-render retry loop.
          });
      }
    });
  };

  const enqueue = (addresses: string[], clearCooldown: boolean) => {
    for (const ip of addresses) {
      if (cache.has(ip) || inFlight.has(ip)) continue;
      if (clearCooldown) failedCooldown.delete(ip);
      if (failedCooldown.has(ip)) continue;
      pending.add(ip);
    }
    scheduleFlush();
  };

  return {
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getSnapshot: () => version,
    get: (rawAddress) => {
      const norm = normalizeLookupAddress(rawAddress);
      if (!norm) return null;
      return cache.get(norm);
    },
    registerSubscriber: (id, addressKey, uniqueAddresses) => {
      const wasEmpty = mounted.size === 0;
      if (wasEmpty) {
        failedCooldown.clear();
      }
      const prev = mounted.get(id);
      mounted.set(id, { key: addressKey, addresses: uniqueAddresses });
      const nextGlobalKey = computeGlobalKey();
      const setChanged =
        wasEmpty ||
        (lastGlobalKey !== '' && nextGlobalKey !== lastGlobalKey) ||
        (prev !== undefined && prev.key !== addressKey);
      lastGlobalKey = nextGlobalKey;
      enqueue(uniqueAddresses, setChanged);
    },
    unregisterSubscriber: (id) => {
      mounted.delete(id);
      lastGlobalKey = computeGlobalKey();
    },
    retryFailed: () => {
      if (failedCooldown.size === 0) return;
      failedCooldown.clear();
      for (const sub of mounted.values()) {
        enqueue(sub.addresses, false);
      }
    },
    getDebugSizes: () => ({
      mounted: mounted.size,
      cache: cache.size,
      inFlight: inFlight.size,
      pending: pending.size,
      failedCooldown: failedCooldown.size,
      listeners: listeners.size,
    }),
  };
}

export const geoStore = createGeoStore();
