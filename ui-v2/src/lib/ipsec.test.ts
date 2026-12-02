import { describe, expect, it } from 'vitest';
import {
  DPD_DEFAULT,
  MSS_CLAMP_DEFAULT,
  PSK_MASK,
  buildIntent,
  canonNet,
  changeCustomCrypto,
  defaultIdentity,
  disabledPathsFrom,
  duplicateTunnelPartners,
  findingScope,
  looksLikeIPv6,
  normalisePreview,
  identityError,
  pathKey,
  pruneDisabledPaths,
  profileCrypto,
  restoreCrypto,
  switchEndDevice,
  type CustomCrypto,
  type EndForm,
  type IntentForm,
  type Profile,
} from './ipsec';

const PROFILES: Profile[] = [
  {
    name: 'modern',
    label: 'Modern',
    ike_version: 'ikev2',
    ike: { enc: 'aes256gcm16', integ: '', prf: 'prfsha384', dh: '20' },
    esp: { enc: 'aes256gcm16', integ: '', pfs: '20' },
    ike_lifetime_secs: 86400,
    child_lifetime_secs: 3600,
  },
  {
    name: 'compatible',
    label: 'Compatible',
    ike_version: 'ikev2',
    ike: { enc: 'aes256cbc', integ: 'sha256', prf: 'prfsha256', dh: '14' },
    esp: { enc: 'aes256cbc', integ: 'sha256', pfs: '14' },
    ike_lifetime_secs: 86400,
    child_lifetime_secs: 3600,
  },
];

const END: EndForm = {
  deviceId: 1,
  vendor: 'fortigate',
  peerIp: '203.0.113.9',
  dynamic: false,
  egressIface: 'port1',
  lanIfaces: ['port3'],
  localId: { type: 'fqdn', value: 'fwm-abc' },
  protectedSubnets: ['192.168.113.0/24'],
  gateway: '',
};

function form(overrides: Partial<IntentForm> = {}): IntentForm {
  return {
    mode: 'route-based',
    profile: 'modern',
    custom: {
      ike_version: 'ikev2',
      ike: { enc: 'aes256cbc', integ: 'sha256', prf: 'prfsha256', dh: '14' },
      esp: { enc: 'aes256cbc', integ: 'sha256', pfs: '14' },
    },
    profiles: PROFILES,
    psk: '',
    ends: [END, { ...END, deviceId: 2, vendor: 'opnsense', peerIp: '198.51.100.7' }],
    disabledPaths: {},
    ...overrides,
  };
}

describe('canonNet', () => {
  it('masks the host bits', () => {
    expect(canonNet('192.168.113.7/24')).toBe('192.168.113.0/24');
    expect(canonNet('10.1.2.3/16')).toBe('10.1.0.0/16');
  });

  it('handles a /32 and a /0', () => {
    expect(canonNet('203.0.113.9/32')).toBe('203.0.113.9/32');
    expect(canonNet('203.0.113.9/0')).toBe('0.0.0.0/0');
  });

  it('rejects anything that is not a dotted quad with a prefix', () => {
    // The server compares these EXACTLY and a key it does not recognise is a
    // SILENT FAIL-OPEN, so a non-empty wrong key is worse than none.
    expect(canonNet('')).toBe('');
    expect(canonNet('192.168.113.0')).toBe('');
    expect(canonNet('2001:db8::/32')).toBe('');
    expect(canonNet('192.168.113.0/33')).toBe('');
    expect(canonNet('999.1.1.1/24')).toBe('');
  });

  it('rejects a leading zero, because the server rejects it too', () => {
    // Go's IPv4 parser rejects 192.168.001.001 outright. Normalising it here
    // would produce a key the server can never match - the silent fail-open.
    expect(canonNet('192.168.001.001/24')).toBe('');
    expect(canonNet('10.0.0.01/8')).toBe('');
    // A plain zero is fine.
    expect(canonNet('10.0.0.0/8')).toBe('10.0.0.0/8');
  });
});

describe('pathKey', () => {
  it('is canonical and ordered by END, not sorted', () => {
    // A is the FIRST end. The server does not sort, so the key is not
    // symmetric: swapping the ends gives a different key.
    expect(pathKey('192.168.113.7/24', '192.168.150.0/24')).toBe(
      '192.168.113.0/24|192.168.150.0/24',
    );
    expect(pathKey('192.168.150.0/24', '192.168.113.0/24')).toBe(
      '192.168.150.0/24|192.168.113.0/24',
    );
  });

  it('is empty when either side is not canonical', () => {
    expect(pathKey('bad', '192.168.150.0/24')).toBe('');
    expect(pathKey('192.168.113.0/24', 'bad')).toBe('');
  });
});

describe('disabledPathsFrom', () => {
  it('keeps only the disabled, canonical keys', () => {
    const out = disabledPathsFrom({
      '192.168.113.0/24|192.168.150.0/24': true,
      '10.0.0.0/8|10.1.0.0/16': false,
    });
    expect(out).toEqual(['192.168.113.0/24|192.168.150.0/24']);
  });

  it('drops a key that names no network', () => {
    expect(disabledPathsFrom({ nonsense: true })).toEqual([]);
  });

  it('CANONICALISES a key that arrives with host bits', () => {
    // This is the silent fail-open: the server compares the stored key
    // EXACTLY against its own canonical form, so a key carrying host bits
    // would never match and the path would stay ENABLED.
    expect(disabledPathsFrom({ '10.0.0.1/8|192.168.150.0/24': true })).toEqual([
      '10.0.0.0/8|192.168.150.0/24',
    ]);
  });

  it('drops a key whose subnet cannot be canonicalised', () => {
    // Nothing to send, so nothing that could fail open.
    expect(disabledPathsFrom({ '2001:db8::/32|192.168.150.0/24': true })).toEqual([]);
  });
});

describe('pruneDisabledPaths', () => {
  it('drops a key that names a subnet no longer listed', () => {
    const out = pruneDisabledPaths(
      {
        '192.168.113.0/24|192.168.150.0/24': true,
        '10.9.0.0/16|10.8.0.0/16': true,
      },
      [
        { protectedSubnets: ['192.168.113.0/24'] },
        { protectedSubnets: ['192.168.150.0/24'] },
      ],
    );
    expect(out).toEqual({ '192.168.113.0/24|192.168.150.0/24': true });
  });
});

describe('findingScope', () => {
  it('reads end 0 as end A', () => {
    // `end` is a POINTER on the server: 0 is the FIRST end, and a plain
    // `if (finding.end)` would drop it, because 0 is falsy.
    expect(findingScope({ severity: 'warn', code: 'x', message: 'm', end: 0 })).toBe('A');
    expect(findingScope({ severity: 'warn', code: 'x', message: 'm', end: 1 })).toBe('B');
  });

  it('reads an absent end as tunnel-wide', () => {
    expect(findingScope({ severity: 'warn', code: 'x', message: 'm' })).toBe('tunnel');
    expect(findingScope({ severity: 'warn', code: 'x', message: 'm', end: null })).toBe('tunnel');
  });
});

describe('restoreCrypto', () => {
  it('recognises a stored preset', () => {
    const modern = profileCrypto(PROFILES[0]);
    expect(restoreCrypto(modern, PROFILES)).toEqual({ profile: 'modern', custom: false });
  });

  it('reports the preset by its own name', () => {
    // The mapping must not assume there are only two presets: a third one
    // would be silently mislabelled "modern" on an edit, and the save would
    // write the wrong crypto.
    const third: Profile = {
      name: 'legacy',
      label: 'Legacy',
      ike_version: 'ikev1',
      ike: { enc: '3des', integ: 'sha1', prf: 'prfsha1', dh: '2' },
      esp: { enc: '3des', integ: 'sha1', pfs: '2' },
      ike_lifetime_secs: 28800,
      child_lifetime_secs: 3600,
    };
    expect(restoreCrypto(profileCrypto(third), [...PROFILES, third])).toEqual({
      profile: 'legacy',
      custom: false,
    });
  });

  it('falls back to Custom when the stored crypto matches no preset', () => {
    // Showing a preset that does not match what is stored would silently
    // rewrite the crypto on save.
    expect(
      restoreCrypto(
        { ike_version: 'ikev1', ike: { enc: 'x', integ: '', prf: '', dh: '' }, esp: { enc: 'x', integ: '', pfs: '' } },
        PROFILES,
      ),
    ).toEqual({ profile: 'custom', custom: true });
  });
});

describe('defaultIdentity', () => {
  it('uses the peer IP for an ip identity', () => {
    expect(defaultIdentity('ip', 'abc', '203.0.113.9')).toEqual({ type: 'ip', value: '203.0.113.9' });
  });

  it('uses the device UUID for a name identity', () => {
    expect(defaultIdentity('fqdn', 'abc', '203.0.113.9')).toEqual({ type: 'fqdn', value: 'fwm-abc' });
  });
});

describe('identityError', () => {
  it('requires a value — the server blocks an empty one', () => {
    expect(identityError({ type: 'fqdn', value: '' })).toBeTruthy();
  });

  it('requires an address for an ip identity', () => {
    expect(identityError({ type: 'ip', value: 'not-an-ip' })).toBeTruthy();
    expect(identityError({ type: 'ip', value: '203.0.113.9' })).toBeNull();
  });

  it('accepts an IPv6 address for an ip identity', () => {
    // The legacy console accepted one (admin-ipsec.js:761-762) and the
    // server does too, so the V2 console could not author such a tunnel.
    expect(identityError({ type: 'ip', value: '2001:db8::1' })).toBeNull();
    expect(identityError({ type: 'ip', value: 'fe80::1' })).toBeNull();
    expect(identityError({ type: 'ip', value: '::' })).toBeNull();
    expect(identityError({ type: 'ip', value: '2001:0db8:0000:0000:0000:0000:0000:0001' })).toBeNull();
  });

  it('still rejects an address range and a malformed address', () => {
    expect(identityError({ type: 'ip', value: '10.0.0.1-10.0.0.5' })).toBeTruthy();
    expect(identityError({ type: 'ip', value: '2001:db8:::1' })).toBeTruthy();
    expect(identityError({ type: 'ip', value: '12345::1' })).toBeTruthy();
  });

  it('rejects an IPv4 octet above 255 — the server refuses it', () => {
    // net.ParseIP (internal/ipsec/validation.go) answers "not a valid IP
    // address" for 256.1.1.1, so the console must refuse it too.
    expect(identityError({ type: 'ip', value: '256.1.1.1' })).toBeTruthy();
    expect(identityError({ type: 'ip', value: '192.0.2.999' })).toBeTruthy();
  });

  it('rejects a leading-zero IPv4 form — the server refuses it too', () => {
    // Go has read "010.1.1.1" as an octal prefix since 1.17, so it is not an
    // address for net.ParseIP.
    expect(identityError({ type: 'ip', value: '010.1.1.1' })).toBeTruthy();
    expect(identityError({ type: 'ip', value: '192.0.2.09' })).toBeTruthy();
  });

  it('accepts the boundary values Go accepts', () => {
    expect(identityError({ type: 'ip', value: '0.0.0.0' })).toBeNull();
    expect(identityError({ type: 'ip', value: '255.255.255.255' })).toBeNull();
    expect(identityError({ type: 'ip', value: '192.0.2.1' })).toBeNull();
  });
});

describe('looksLikeIPv6', () => {
  it('tells an IPv6 address from a dotted quad', () => {
    expect(looksLikeIPv6('2001:db8::1')).toBe(true);
    expect(looksLikeIPv6('203.0.113.9')).toBe(false);
    expect(looksLikeIPv6('')).toBe(false);
  });

  it('rejects a zone identifier', () => {
    expect(looksLikeIPv6('fe80::1%eth0')).toBe(false);
  });

  // The cases below are net.ParseIP's answers (the server's validateIdentity):
  // an identity error blocks the wizard, so the two must agree.
  it.each([
    '::',
    '::1',
    '1::',
    '2001:db8::',
    '2001:DB8:0:0:0:0:0:1',
    '1:2:3:4:5:6:7::',
    '::2:3:4:5:6:7:8',
    '::ffff:192.0.2.1',
    '64:ff9b::198.51.100.7',
    '1:2:3:4:5:6:192.0.2.1',
  ])('accepts %s', (address) => {
    expect(looksLikeIPv6(address)).toBe(true);
  });

  it.each([
    ':',
    ':::',
    ':1',
    '1:',
    ':1:2:3:4:5:6:7:8',
    '1:2:3:4:5:6:7:8:',
    '1:2:3:4:5:6:7',
    '1:2:3:4:5:6:7:8:9',
    // "::" must stand for at least one group.
    '1:2:3:4:5:6:7:8::',
    '::1:2:3:4:5:6:7:8',
    '1::2::3',
    '2001:db8::g',
    '2001:db8::12345',
    '2001:db8::1/64',
    '[2001:db8::1]',
    '2001:db8::1 2001:db8::2',
    // The dotted quad is only valid as the LAST 32 bits.
    '192.0.2.1::1',
    '::ffff:192.0.2',
    '::ffff:192.0.2.256',
    '::ffff:192.0.2.01',
    '1:2:3:4:5:6:7:192.0.2.1',
  ])('rejects %s', (address) => {
    expect(looksLikeIPv6(address)).toBe(false);
  });
});

describe('duplicateTunnelPartners', () => {
  const tunnels = [
    { id: 1, name: 'fwm-t1', a_device_id: 7, b_device_id: 9 },
    { id: 2, name: 'fwm-t2', a_device_id: 7, b_device_id: 11 },
  ];

  it('finds the tunnel that already joins the same two devices', () => {
    expect(duplicateTunnelPartners(tunnels, 7, 9)).toHaveLength(1);
  });

  it('does not care which end is A and which is B', () => {
    expect(duplicateTunnelPartners(tunnels, 9, 7)).toHaveLength(1);
  });

  it('ignores the tunnel being edited', () => {
    expect(duplicateTunnelPartners(tunnels, 7, 9, 1)).toHaveLength(0);
  });

  it('finds nothing for another pair, or for an incomplete selection', () => {
    expect(duplicateTunnelPartners(tunnels, 7, 12)).toHaveLength(0);
    expect(duplicateTunnelPartners(tunnels, 0, 9)).toHaveLength(0);
    expect(duplicateTunnelPartners(tunnels, 7, 7)).toHaveLength(0);
  });
});

describe('buildIntent', () => {
  it('always sends enabled, dpd and mss_clamp', () => {
    // `enabled` omitted is FALSE, which would save the tunnel DISABLED, and
    // the other two raise spurious warnings.
    const intent = buildIntent(form());
    expect(intent.enabled).toBe(true);
    expect(intent.dpd).toEqual(DPD_DEFAULT);
    expect(intent.ends[0].mss_clamp).toBe(MSS_CLAMP_DEFAULT);
    expect(intent.ends[1].mss_clamp).toBe(MSS_CLAMP_DEFAULT);
  });

  it('takes the mode from the form, not a hardcoded default', () => {
    // OPNsense supports policy-based only, so a hardcoded "route-based"
    // would be wrong for every OPNsense pair.
    expect(buildIntent(form({ mode: 'policy-based' })).mode).toBe('policy-based');
  });

  it('uses the preset crypto for a preset', () => {
    const intent = buildIntent(form({ profile: 'compatible' }));
    expect(intent.ike_version).toBe('ikev2');
    expect(intent.ike.enc).toBe('aes256cbc');
    expect(intent.ike.integ).toBe('sha256');
  });

  it('uses the custom crypto for Custom', () => {
    const intent = buildIntent(form({ profile: 'custom' }));
    expect(intent.ike.enc).toBe('aes256cbc');
    expect(intent.ike.integ).toBe('sha256');
  });

  it('omits the PSK when it is blank, so the server generates one', () => {
    expect('psk' in buildIntent(form({ psk: '' }))).toBe(false);
  });

  it('sends the mask back unchanged on an edit', () => {
    expect(buildIntent(form({ psk: PSK_MASK })).psk).toBe(PSK_MASK);
  });

  it('never sends the derived fields', () => {
    const intent = buildIntent(form());
    expect('name' in intent).toBe(false);
    expect('vti_subnet' in intent).toBe(false);
    expect('reqid' in intent).toBe(false);
    expect((intent.ends[0] as unknown as Record<string, unknown>).inner_ip).toBeUndefined();
  });

  it('gives both ends the SAME child lifetime, whichever end is dynamic', () => {
    // A stagger (the second end doubled) put the short lifetime on whichever
    // end was listed first. On a dial-up server, which cannot initiate, the SA
    // then expired every hour and the tunnel dropped (2026-11-30).
    for (const dynamicEnd of [null, 0, 1] as const) {
      const f = form();
      if (dynamicEnd !== null) f.ends[dynamicEnd].dynamic = true;
      const intent = buildIntent(f);
      expect(intent.ends[0].child_lifetime_secs).toBe(3600);
      expect(intent.ends[1].child_lifetime_secs).toBe(3600);
    }
  });

  it('carries the disabled paths as canonical keys', () => {
    const intent = buildIntent(
      form({ disabledPaths: { '192.168.113.0/24|192.168.150.0/24': true } }),
    );
    expect(intent.disabled_paths).toEqual(['192.168.113.0/24|192.168.150.0/24']);
  });

  it('canonicalises a disabled path that carries host bits', () => {
    // The end-to-end version of the silent fail-open: the key the console
    // sends has to be the key the server computes, or the path stays
    // enabled.
    const intent = buildIntent(
      form({ disabledPaths: { '10.0.0.1/8|192.168.150.0/24': true } }),
    );
    expect(intent.disabled_paths).toEqual(['10.0.0.0/8|192.168.150.0/24']);
  });
});

const EMPTY_CUSTOM: CustomCrypto = {
  ike_version: 'ikev2',
  ike: { enc: '', integ: '', prf: '', dh: '' },
  esp: { enc: '', integ: '', pfs: '' },
};

describe('changeCustomCrypto', () => {
  // The wizard once filled in only the IKE half, so ESP and the PRF stayed
  // empty and the server blocked every Custom tunnel (encryption_unsupported).
  it('builds a complete proposal from the controls the form offers', () => {
    let c = EMPTY_CUSTOM;
    c = changeCustomCrypto(c, 'enc', 'aes256');
    c = changeCustomCrypto(c, 'integ', 'sha256');
    c = changeCustomCrypto(c, 'prf', 'prfsha256');
    c = changeCustomCrypto(c, 'dh', '14');
    c = changeCustomCrypto(c, 'pfs', true);
    expect(c.ike).toEqual({ enc: 'aes256', integ: 'sha256', prf: 'prfsha256', dh: '14' });
    expect(c.esp).toEqual({ enc: 'aes256', integ: 'sha256', pfs: '14' });
  });

  it('drops integrity for an AEAD cipher in both phases', () => {
    let c = changeCustomCrypto(EMPTY_CUSTOM, 'integ', 'sha256');
    c = changeCustomCrypto(c, 'enc', 'aes256gcm16');
    expect(c.ike.integ).toBe('');
    expect(c.esp.integ).toBe('');
    expect(c.esp.enc).toBe('aes256gcm16');
  });

  it('keeps PFS on the DH group as the group changes, and off when off', () => {
    let c = changeCustomCrypto(EMPTY_CUSTOM, 'dh', '19');
    c = changeCustomCrypto(c, 'pfs', true);
    c = changeCustomCrypto(c, 'dh', '20');
    expect(c.esp.pfs).toBe('20');
    c = changeCustomCrypto(c, 'pfs', false);
    c = changeCustomCrypto(c, 'dh', '21');
    expect(c.esp.pfs).toBe('');
  });

  it('leaves a stored ESP alone until the cipher is touched', () => {
    // An edited Custom tunnel whose ESP differs from its IKE keeps it.
    const stored: CustomCrypto = {
      ike_version: 'ikev2',
      ike: { enc: 'aes256', integ: 'sha256', prf: 'prfsha256', dh: '14' },
      esp: { enc: 'aes128', integ: 'sha1', pfs: '' },
    };
    const c = changeCustomCrypto(stored, 'prf', 'prfsha384');
    expect(c.esp).toEqual(stored.esp);
    expect(stored.ike.prf).toBe('prfsha256');
  });
});

describe('switchEndDevice', () => {
  it('clears the previous device\'s facts so the new device\'s hints refill them', () => {
    const next = switchEndDevice(END, 2);
    expect(next.deviceId).toBe(2);
    expect(next.peerIp).toBe('');
    expect(next.egressIface).toBe('');
    expect(next.lanIfaces).toEqual([]);
    expect(next.protectedSubnets).toEqual([]);
    // The identity's TYPE is the operator's choice and survives; its value
    // was derived from the old device's UUID and does not.
    expect(next.localId).toEqual({ type: 'fqdn', value: '' });
  });

  it('is a no-op when the same device is picked again', () => {
    expect(switchEndDevice(END, END.deviceId)).toBe(END);
  });
});

describe('normalisePreview', () => {
  // A Go nil slice arrives as null. A blocked intent sent `ends: null` and a
  // clean one `validation: null`; the wizard's `.length` reads crashed the
  // workspace ("Cannot read properties of null (reading 'length')").
  it('turns null lists into empty arrays', () => {
    const res = normalisePreview({
      ends: null,
      validation: null,
      psk_autogen: true,
      provisional: true,
    });
    expect(res.ends).toEqual([]);
    expect(res.validation).toEqual([]);
    expect(res.psk_autogen).toBe(true);
  });

  it('fills a rendered end whose auto_objects is null', () => {
    const res = normalisePreview({
      ends: [{ end: 0, vendor: 'fortigate', preview: 'x', auto_objects: null, steps: 2 }],
      validation: [],
      psk_autogen: false,
      provisional: false,
    });
    expect(res.ends[0].auto_objects).toEqual([]);
    expect(res.ends[0].steps).toBe(2);
  });

  it('leaves populated lists alone', () => {
    const finding = { severity: 'warn', code: 'c', message: 'm' };
    const res = normalisePreview({
      ends: [{ end: 1, vendor: 'opnsense', preview: 'y', auto_objects: ['a'], steps: 1 }],
      validation: [finding],
      psk_autogen: false,
      provisional: false,
    });
    expect(res.ends[0].auto_objects).toEqual(['a']);
    expect(res.validation).toEqual([finding]);
  });
});
