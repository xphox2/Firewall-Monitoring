import { useEffect, useMemo, useRef, useSyncExternalStore } from 'react';
import { geoStore, normalizeLookupAddress, normalizeLookupList, type GeoInfo } from './geo';

/**
 * Subscribes to the shared GeoIP store for `addresses`.
 * Keyed on a stable sorted string of unique public addresses so array identity
 * changes across renders never re-trigger effects, and `getSnapshot` returns a
 * primitive version counter so renders never loop.
 */
export function useGeoLookup(
  addresses: ReadonlyArray<string | null | undefined>,
): Record<string, GeoInfo | null> {
  const subscriberIdRef = useRef<symbol | null>(null);
  if (subscriberIdRef.current === null) {
    subscriberIdRef.current = Symbol('geo-subscriber');
  }
  const subscriberId = subscriberIdRef.current;

  const { key } = useMemo(() => normalizeLookupList(addresses), [addresses]);
  // Recompute a stable array only when the canonical joined key changes.
  const stableUnique = useMemo(
    () => (key === '' ? [] : key.split(',')),
    [key],
  );

  const version = useSyncExternalStore(
    geoStore.subscribe,
    geoStore.getSnapshot,
    geoStore.getSnapshot,
  );

  useEffect(() => {
    geoStore.registerSubscriber(subscriberId, key, stableUnique);
    return () => {
      geoStore.unregisterSubscriber(subscriberId);
    };
  }, [subscriberId, key, stableUnique]);

  return useMemo(() => {
    void version;
    const out: Record<string, GeoInfo | null> = {};
    for (const ip of stableUnique) {
      const entry = geoStore.get(ip);
      if (entry !== undefined) {
        out[ip] = entry;
      }
    }
    return out;
  }, [stableUnique, version]);
}

/** Looks up a raw IP or CIDR in a `useGeoLookup` result map. */
export function lookupGeoEntry(
  map: Record<string, GeoInfo | null | undefined>,
  rawAddress: string | null | undefined,
): GeoInfo | null | undefined {
  const norm = normalizeLookupAddress(rawAddress);
  if (!norm) return null;
  return map[norm];
}
