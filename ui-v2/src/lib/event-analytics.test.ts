import { describe, expect, it } from 'vitest';
import { analyticsScopeLabel, buildAnalyticsQuery } from './event-analytics';

describe('buildAnalyticsQuery', () => {
  it('carries the window the endpoint wants', () => {
    expect(buildAnalyticsQuery({}, { hours: 24 }).get('hours')).toBe('24');
    expect(buildAnalyticsQuery({}, { days: 30 }).get('days')).toBe('30');
    // The security endpoint takes EITHER, never both (the server gives
    // `days` precedence and the sub-day windows would all read alike).
    expect(buildAnalyticsQuery({}, { hours: 24, days: 30 }).get('hours')).toBe('24');
  });

  it('scopes the request to the device and the site', () => {
    const q = buildAnalyticsQuery({ deviceId: '7', siteId: '4' }, { hours: 1 });
    expect(q.get('device_id')).toBe('7');
    expect(q.get('site_id')).toBe('4');
  });

  it('omits a filter that is not set or does not parse', () => {
    const q = buildAnalyticsQuery({ deviceId: '', siteId: 'abc' }, { hours: 1 });
    expect(q.has('device_id')).toBe(false);
    expect(q.has('site_id')).toBe(false);
  });
});

describe('analyticsScopeLabel', () => {
  const devices = [{ id: 7, name: 'FW-EDGE-01' }];
  const sites = [{ id: 4, name: 'HQ' }];

  it('names the scope the numbers were counted over', () => {
    expect(analyticsScopeLabel({}, devices, sites)).toBe('All devices · All sites');
    expect(analyticsScopeLabel({ deviceId: '7' }, devices, sites)).toBe(
      'FW-EDGE-01 · All sites',
    );
    expect(analyticsScopeLabel({ deviceId: '7', siteId: '4' }, devices, sites)).toBe(
      'FW-EDGE-01 · HQ',
    );
  });

  it('falls back to the id when the name is unknown', () => {
    expect(analyticsScopeLabel({ deviceId: '9', siteId: '8' }, devices, sites)).toBe(
      'Device #9 · Site #8',
    );
  });
});
