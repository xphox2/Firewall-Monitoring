import { describe, expect, it } from 'vitest';
import {
  EMPTY_EVENTS_URL_FILTERS,
  legacyEventsTab,
  parseEventsUrlFilters,
  writeEventsUrlFilters,
} from './events-url';

describe('parseEventsUrlFilters', () => {
  it('reads the network filters the legacy console used', () => {
    // The key names are the legacy console's (admin-events.js:35-36).
    const filters = parseEventsUrlFilters(
      '?hours=168&site_id=3&device_id=7&probe_id=2&activity=1&action=2&src_ip=10.0.0.1&dst_ip=10.0.0.2&rule_key=rule-1',
    );
    expect(filters).toEqual({
      ...EMPTY_EVENTS_URL_FILTERS,
      hours: 168,
      siteId: '3',
      deviceId: '7',
      probeId: '2',
      activity: '1',
      action: '2',
      srcIp: '10.0.0.1',
      dstIp: '10.0.0.2',
      ruleKey: 'rule-1',
    });
  });

  it('reads the security filters the legacy console used', () => {
    const filters = parseEventsUrlFilters(
      '?sec_class=2004&sec_device=7&sec_severity=8&sec_admin_user=root&sec_sig_name=Sig&sec_tunnel_name=Tun&sec_wan_name=wan1',
    );
    expect(filters.secClass).toBe('2004');
    expect(filters.secDevice).toBe('7');
    expect(filters.secSeverity).toBe('8');
    expect(filters.secAdminUser).toBe('root');
    expect(filters.secSigName).toBe('Sig');
    expect(filters.secTunnelName).toBe('Tun');
    expect(filters.secWanName).toBe('wan1');
  });

  it('drops a junk value instead of passing it on', () => {
    const filters = parseEventsUrlFilters(
      '?device_id=abc&probe_id=-4&activity=x&action=&sec_device=zz&sec_severity=99&hours=0',
    );
    expect(filters.deviceId).toBe('');
    expect(filters.probeId).toBe('');
    expect(filters.activity).toBe('');
    expect(filters.action).toBe('');
    expect(filters.secDevice).toBe('');
    expect(filters.secSeverity).toBe('');
    expect(filters.hours).toBe(24);
  });
});

describe('legacyEventsTab', () => {
  it('maps the legacy stream names onto the V2 tabs', () => {
    expect(legacyEventsTab('network')).toBe('stream');
    expect(legacyEventsTab('security')).toBe('security');
  });

  it('ignores an unknown tab', () => {
    expect(legacyEventsTab('nope')).toBe('');
    expect(legacyEventsTab(null)).toBe('');
  });
});

describe('writeEventsUrlFilters', () => {
  it('round trips the filters', () => {
    const written = writeEventsUrlFilters('', {
      hours: 168,
      deviceId: '7',
      srcIp: '10.0.0.1',
      secClass: '2004',
    });
    const parsed = parseEventsUrlFilters(written);
    expect(parsed.hours).toBe(168);
    expect(parsed.deviceId).toBe('7');
    expect(parsed.srcIp).toBe('10.0.0.1');
    expect(parsed.secClass).toBe('2004');
  });

  it('removes a filter that was cleared', () => {
    const written = writeEventsUrlFilters('?device_id=7&sec_class=2004', { deviceId: '' });
    expect(written.get('device_id')).toBeNull();
    expect(written.get('sec_class')).toBe('2004');
  });

  it('omits the default window so the URL stays clean', () => {
    const written = writeEventsUrlFilters('?hours=168', { hours: 24 });
    expect(written.get('hours')).toBeNull();
  });

  it('keeps the page parameters and every unknown key', () => {
    const written = writeEventsUrlFilters('?tab=security&something=else&device_id=7', {
      action: '2',
    });
    expect(written.get('tab')).toBe('security');
    expect(written.get('something')).toBe('else');
    expect(written.get('device_id')).toBe('7');
    expect(written.get('action')).toBe('2');
  });

  it('never writes a junk value', () => {
    const written = writeEventsUrlFilters('', { deviceId: 'abc', activity: 'x' });
    expect(written.get('device_id')).toBeNull();
    expect(written.get('activity')).toBeNull();
  });
});
