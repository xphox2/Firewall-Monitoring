import { describe, expect, it, vi } from 'vitest';
import { createGeoStore, normalizeLookupAddress, normalizeLookupList } from './geo';

describe('geo address normalisation & filtering', () => {
  it('normalises CIDRs to base addresses and skips private, loopback, link-local and unspecified IPs', () => {
    expect(normalizeLookupAddress('192.0.2.10/24')).toBe('192.0.2.10');
    expect(normalizeLookupAddress('2001:db8::1/64')).toBe('2001:db8::1');
    expect(normalizeLookupAddress('8.8.8.8')).toBe('8.8.8.8');

    expect(normalizeLookupAddress('10.0.0.1')).toBeNull();
    expect(normalizeLookupAddress('172.16.5.4')).toBeNull();
    expect(normalizeLookupAddress('192.168.1.1/24')).toBeNull();
    expect(normalizeLookupAddress('127.0.0.1')).toBeNull();
    expect(normalizeLookupAddress('169.254.1.1')).toBeNull();
    expect(normalizeLookupAddress('0.0.0.0')).toBeNull();
    expect(normalizeLookupAddress('::1')).toBeNull();
    expect(normalizeLookupAddress('::')).toBeNull();
    expect(normalizeLookupAddress('fe80::1')).toBeNull();
    expect(normalizeLookupAddress('fc00::1')).toBeNull();
    expect(normalizeLookupAddress('not-an-ip')).toBeNull();
  });
});

describe('createGeoStore', () => {
  it('coalesces concurrent component registrations into microtask chunks of 100 and negatively caches omitted IPs', async () => {
    const fetchBatch = vi.fn().mockImplementation(async (ips: string[]) => {
      const out: Record<string, unknown> = {};
      if (ips.includes('8.8.8.8')) {
        out['8.8.8.8'] = {
          country: 'US',
          asn: 15169,
          asn_org: 'Google LLC',
          asn_prefix: '8.8.8.0/24',
        };
      }
      return out;
    });

    const store = createGeoStore(fetchBatch);
    const notifications = vi.fn();
    store.subscribe(notifications);

    // 105 unique public documentation IPs + private IPs + 8.8.8.8 across two subscribers in one tick.
    const batchA = ['8.8.8.8', '10.0.0.5', '192.0.2.1/24'];
    const batchB = Array.from({ length: 104 }, (_, i) => `198.51.100.${i + 1}`);

    const listA = normalizeLookupList(batchA);
    const listB = normalizeLookupList(batchB);
    const idA = Symbol('A');
    const idB = Symbol('B');
    store.registerSubscriber(idA, listA.key, listA.unique);
    store.registerSubscriber(idB, listB.key, listB.unique);

    await new Promise((r) => setTimeout(r, 0));

    // 106 unique public IPs -> 2 chunks (100 + 6).
    expect(fetchBatch).toHaveBeenCalledTimes(2);
    expect(fetchBatch.mock.calls[0]![0]).toHaveLength(100);
    expect(fetchBatch.mock.calls[1]![0]).toHaveLength(6);
    expect(store.get('8.8.8.8')?.asn_org).toBe('Google LLC');
    // Server omitted 192.0.2.1 -> negatively cached as null (not undefined).
    expect(store.get('192.0.2.1')).toBeNull();
    const snap = store.getSnapshot();
    expect(store.getSnapshot()).toBe(snap);

    // Re-registering with the same or overlapping addresses sends no extra call.
    store.registerSubscriber(Symbol('C'), listA.key, listA.unique);
    await new Promise((r) => setTimeout(r, 0));
    expect(fetchBatch).toHaveBeenCalledTimes(2);
  });

  it('puts failed lookups on cooldown (no subscriber notify, no re-render loop) and retries only on address change or retryFailed()', async () => {
    let shouldFail = true;
    const fetchBatch = vi.fn().mockImplementation(async () => {
      if (shouldFail) throw new Error('503');
      return { '203.0.113.7': { country: 'DE', asn: 64510, asn_org: 'Example DE' } };
    });

    const store = createGeoStore(fetchBatch);
    const listener = vi.fn();
    store.subscribe(listener);

    const id = Symbol('sub');
    const set1 = normalizeLookupList(['203.0.113.7']);
    store.registerSubscriber(id, set1.key, set1.unique);
    await new Promise((r) => setTimeout(r, 0));

    expect(fetchBatch).toHaveBeenCalledTimes(1);
    expect(listener).not.toHaveBeenCalled();

    // Re-rendering with the exact same address set must NOT re-call the failing endpoint.
    store.registerSubscriber(id, set1.key, set1.unique);
    store.registerSubscriber(Symbol('other'), set1.key, set1.unique);
    await new Promise((r) => setTimeout(r, 0));
    expect(fetchBatch).toHaveBeenCalledTimes(1);

    // Changing the subscriber's address set retries once for the new data.
    const set2 = normalizeLookupList(['203.0.113.7', '203.0.113.8']);
    store.registerSubscriber(id, set2.key, set2.unique);
    await new Promise((r) => setTimeout(r, 0));
    expect(fetchBatch).toHaveBeenCalledTimes(2);

    // Refresh calls retryFailed() -> clears cooldown and retries mounted subscribers.
    shouldFail = false;
    store.retryFailed();
    await new Promise((r) => setTimeout(r, 0));
    expect(fetchBatch).toHaveBeenCalledTimes(3);
    expect(listener).toHaveBeenCalledTimes(1);
    expect(store.get('203.0.113.7')?.country).toBe('DE');
  });
});
