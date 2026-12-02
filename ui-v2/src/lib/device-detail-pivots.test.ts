import { describe, expect, it } from 'vitest';
import {
  deviceStatusTone,
  deviceTabBadges,
  findTunnel,
  sshLaunchUrl,
  tunnelChartGroup,
  tunnelDisplayName,
  tunnelKey,
  tunnelState,
  tunnelTypeTone,
  type DeviceTunnel,
} from './device-detail';

describe('tunnelKey / findTunnel', () => {
  const tunnels: DeviceTunnel[] = [
    { tunnel_name: 'to-branch', tunnel_group: 'to-branch' },
    { tunnel_group: 'dialup-hq', remote_ip: '192.0.2.10' },
    { phase1_name: 'p1-only' },
    { remote_ip: '198.51.100.7' },
    { remote_ip: '203.0.113.9' },
  ];

  it('prefers the name, then the group, then the phase 1', () => {
    expect(tunnelKey(tunnels[0], 0)).toBe('to-branch');
    expect(tunnelKey(tunnels[1], 1)).toBe('dialup-hq');
    expect(tunnelKey(tunnels[2], 2)).toBe('p1-only');
  });

  it('gives two tunnels with no name at all different keys', () => {
    expect(tunnelKey(tunnels[3], 3)).not.toBe(tunnelKey(tunnels[4], 4));
  });

  it('finds a tunnel with no name by its key', () => {
    // The row the table expands has to be the row the detail and the chart
    // then look up — also when the tunnel has no name.
    for (let i = 0; i < tunnels.length; i += 1) {
      expect(findTunnel(tunnels, tunnelKey(tunnels[i], i))).toBe(tunnels[i]);
    }
  });

  it('finds nothing for no key or an unknown one', () => {
    expect(findTunnel(tunnels, null)).toBeNull();
    expect(findTunnel(tunnels, 'gone')).toBeNull();
    expect(findTunnel([], 'to-branch')).toBeNull();
  });
});

describe('tunnelDisplayName', () => {
  it('shows what identifies a tunnel that has no name', () => {
    expect(tunnelDisplayName({ tunnel_name: 'to-branch' })).toBe('to-branch');
    expect(tunnelDisplayName({ tunnel_group: 'dialup-hq' })).toBe('dialup-hq');
    expect(tunnelDisplayName({ phase1_name: 'p1-only' })).toBe('p1-only');
    expect(tunnelDisplayName({ remote_ip: '192.0.2.10' })).toBe('Unnamed tunnel (192.0.2.10)');
    expect(tunnelDisplayName({})).toBe('Unnamed tunnel');
  });
});

describe('tunnelChartGroup', () => {
  it('asks the chart for the logical group first', () => {
    expect(tunnelChartGroup({ tunnel_name: 'child-0', tunnel_group: 'parent', phase1_name: 'p1' })).toBe(
      'parent',
    );
    expect(tunnelChartGroup({ tunnel_name: 'child-0', phase1_name: 'p1' })).toBe('p1');
    expect(tunnelChartGroup({ tunnel_name: 'only-name' })).toBe('only-name');
  });

  it('is empty for a row the server could not chart', () => {
    expect(tunnelChartGroup({ remote_ip: '192.0.2.10' })).toBe('');
    expect(tunnelChartGroup(null)).toBe('');
  });
});

describe('tunnelState', () => {
  it('is Online only for an active tunnel that carried traffic', () => {
    expect(tunnelState({ status: 'up', bytes_in: 10 })).toEqual({ label: 'Online', tone: 'online' });
    expect(tunnelState({ status: 'up' })).toEqual({ label: 'active', tone: 'up' });
    expect(tunnelState({ status: 'down', bytes_in: 10 })).toEqual({
      label: 'inactive',
      tone: 'inactive',
    });
  });

  it('keeps the state the device reported', () => {
    expect(tunnelState({ status: 'up', state: 'installed' })).toEqual({
      label: 'installed',
      tone: 'up',
    });
    expect(tunnelState({ status: 'down', state: 'connecting' })).toEqual({
      label: 'connecting',
      tone: 'inactive',
    });
  });

  it('claims no state for a row that claims nothing', () => {
    expect(tunnelState({ tunnel_name: 'config-only' }).label).toBe('—');
    expect(tunnelState(null).label).toBe('—');
  });
});

describe('tunnelTypeTone', () => {
  it('tells the three tunnel types apart', () => {
    expect(tunnelTypeTone('ipsec')).toBe('ipsec');
    expect(tunnelTypeTone('ipsec-dialup')).toBe('dialup');
    expect(tunnelTypeTone('sslvpn')).toBe('sslvpn');
    expect(tunnelTypeTone('wireguard')).toBe('other');
    expect(tunnelTypeTone(undefined)).toBe('other');
  });
});

describe('sshLaunchUrl', () => {
  it('builds ssh://user@host, leaving out the default port', () => {
    expect(sshLaunchUrl({ ip_address: '192.0.2.1', ssh_username: 'admin', ssh_port: 22 })).toEqual({
      url: 'ssh://admin@192.0.2.1',
      label: 'Launch SSH to admin@192.0.2.1',
    });
  });

  it('adds a non-default port', () => {
    expect(sshLaunchUrl({ ip_address: '192.0.2.1', ssh_username: 'admin', ssh_port: 2222 })?.url).toBe(
      'ssh://admin@192.0.2.1:2222',
    );
  });

  it('works without a user', () => {
    expect(sshLaunchUrl({ ip_address: 'fw.example.net' })?.url).toBe('ssh://fw.example.net');
  });

  it('encodes a user that holds URL syntax, so it cannot move the host', () => {
    const url = sshLaunchUrl({ ip_address: '192.0.2.1', ssh_username: 'a@evil.example:b' })?.url;
    expect(url).toBe('ssh://a%40evil.example%3Ab@192.0.2.1');
  });

  it('ignores a port that is not one', () => {
    expect(sshLaunchUrl({ ip_address: '192.0.2.1', ssh_port: 70000 })?.url).toBe('ssh://192.0.2.1');
    expect(sshLaunchUrl({ ip_address: '192.0.2.1', ssh_port: 0 })?.url).toBe('ssh://192.0.2.1');
  });

  it('brackets an IPv6 address, so its colons are not read as a port', () => {
    expect(sshLaunchUrl({ ip_address: '2001:db8::1', ssh_username: 'admin', ssh_port: 2222 })?.url).toBe(
      'ssh://admin@[2001:db8::1]:2222',
    );
  });

  it('has no link for a device with no address', () => {
    expect(sshLaunchUrl({ ip_address: '' })).toBeNull();
    expect(sshLaunchUrl(null)).toBeNull();
  });
});

describe('deviceStatusTone', () => {
  it('paints only a real failure red', () => {
    expect(deviceStatusTone('online')).toBe('ok');
    expect(deviceStatusTone('offline')).toBe('crit');
    expect(deviceStatusTone('warning')).toBe('warn');
    expect(deviceStatusTone('unknown')).toBe('muted');
    expect(deviceStatusTone('')).toBe('muted');
  });

  it('mutes a retired device whatever its frozen status says', () => {
    expect(deviceStatusTone('online', true)).toBe('muted');
  });
});

describe('deviceTabBadges', () => {
  it('has no badge for a device that reports nothing', () => {
    expect(deviceTabBadges({})).toEqual({});
    expect(deviceTabBadges({ tunnels: null, licences: null, ha: null, sdwan: null, alerts: null })).toEqual({});
  });

  it('counts the tunnels passing traffic against the tunnels up', () => {
    const badges = deviceTabBadges({
      tunnels: [
        { status: 'up', bytes_in: 5 },
        { status: 'up' },
        { status: 'down', bytes_in: 5 },
      ],
    });
    expect(badges.vpn?.text).toBe('1/2');
    expect(badges.vpn?.tone).toBe('ok');
  });

  it('flags an expired or missing licence', () => {
    expect(
      deviceTabBadges({ licences: [{ status: 'Expired' }, { status: 'no_license' }, { status: 'valid' }] })
        .security,
    ).toMatchObject({ text: '2 Exp', tone: 'crit' });
    expect(deviceTabBadges({ licences: [{ status: 'valid' }] }).security).toMatchObject({
      text: '1 Sub',
      tone: 'neutral',
    });
  });

  it('reports the HA sync state, in every vendor spelling', () => {
    expect(deviceTabBadges({ ha: [{ sync_status: 'synchronized' }] }).diagnostics).toMatchObject({
      text: 'HA Sync',
      tone: 'ok',
    });
    expect(deviceTabBadges({ ha: [{ sync_status: 'unsynchronized' }] }).diagnostics).toMatchObject({
      text: 'HA Warn',
      tone: 'crit',
    });
    expect(deviceTabBadges({ ha: [{ sync_status: 'not in sync' }] }).diagnostics?.text).toBe('HA Warn');
    // A state nobody can place carries no badge rather than a guess.
    expect(deviceTabBadges({ ha: [{ sync_status: 'negotiating' }] }).diagnostics).toBeUndefined();
    expect(deviceTabBadges({ ha: [{}] }).diagnostics).toBeUndefined();
  });

  it('counts dead SD-WAN members only for a device with no cluster', () => {
    const sdwan = [{ state: 'alive' }, { state: 'dead' }];
    expect(deviceTabBadges({ sdwan }).diagnostics).toMatchObject({ text: '1 Dead', tone: 'crit' });
    expect(deviceTabBadges({ sdwan: [{ state: 'alive' }] }).diagnostics?.text).toBe('1 WAN');
    expect(deviceTabBadges({ sdwan, ha: [{ sync_status: 'synchronized' }] }).diagnostics?.text).toBe(
      'HA Sync',
    );
  });

  it('counts the cores and the recent alerts', () => {
    const badges = deviceTabBadges({ processors: [{}, {}, {}, {}], alerts: [{}, {}] });
    expect(badges.resources?.text).toBe('4 Cores');
    expect(badges.lifecycle).toMatchObject({ text: '2', tone: 'crit' });
  });
});
