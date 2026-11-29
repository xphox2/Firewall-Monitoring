import { useEffect, useMemo, useRef, useSyncExternalStore } from 'react';
import {
  geoStore,
  normalizeLookupAddress,
  normalizeLookupList,
  type GeoInfo,
  type GeoStore,
} from './geo';

/**
 * Effect body for `[subscriberId, key, stableUnique]`: registers the subscriber's
 * current address set with NO cleanup so `geoStore` retains the subscriber's
 * previous key across filter/range updates and detects address-set changes.
 */
export function registerGeoSubscriberEffect(
  store: Pick<GeoStore, 'registerSubscriber'>,
  subscriberId: symbol,
  key: string,
  stableUnique: string[],
): void {
  store.registerSubscriber(subscriberId, key, stableUnique);
}

/**
 * Effect body for `[subscriberId]`: unregisters the subscriber on unmount only.
 * Under React StrictMode's double effect run (`setup1 -> setup2 -> cleanup2 -> setup1 -> setup2`),
 * `registerGeoSubscriberEffect` runs again after cleanup so the subscriber ends registered.
 */
export function mountGeoSubscriberEffect(
  store: Pick<GeoStore, 'unregisterSubscriber'>,
  subscriberId: symbol,
): () => void {
  return () => {
    store.unregisterSubscriber(subscriberId);
  };
}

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
    registerGeoSubscriberEffect(geoStore, subscriberId, key, stableUnique);
  }, [subscriberId, key, stableUnique]);

  useEffect(() => mountGeoSubscriberEffect(geoStore, subscriberId), [subscriberId]);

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
  return Object.hasOwn(map, norm) ? map[norm] : undefined;
}
