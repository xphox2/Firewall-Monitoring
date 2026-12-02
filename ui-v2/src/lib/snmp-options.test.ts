import { describe, expect, it } from 'vitest';
import {
  DEFAULT_SNMP_V3_AUTH_PROTOCOL,
  DEFAULT_SNMP_V3_PRIV_PROTOCOL,
  SNMP_VERSIONS,
  SNMP_V3_AUTH_PROTOCOLS,
  SNMP_V3_PRIV_PROTOCOLS,
  authProtocolOptions,
  describeSnmpV3,
  effectiveSnmpV3,
  isSnmpV3,
  privProtocolOptions,
} from './snmp-options';
// The Go helpers that decide which protocols the collector speaks, read as
// text. The `?raw` import keeps the test typed without pulling @types/node
// into the console's dependency tree.
import configGo from '../../../internal/config/config.go?raw';

/**
 * The Go helpers that decide which protocols the collector speaks.
 *
 * internal/config/config.go — SNMPConfig.V3AuthProto (~:995-1013) and
 * V3PrivProto (~:1015-1027).
 */
function goProtocols(fn: string): string[] {
  const start = configGo.indexOf(`func (s *SNMPConfig) ${fn}()`);
  if (start < 0) throw new Error(`config.go: ${fn} not found`);
  // Stop at the next function so the sibling helper's cases are not read.
  const rest = configGo.slice(start);
  const end = rest.indexOf('\nfunc ');
  const body = end > 0 ? rest.slice(0, end) : rest;
  const names = [...body.matchAll(/case "([A-Za-z0-9]+)":/g)].map((m) => m[1]);
  if (names.length === 0) throw new Error(`config.go: no protocol names extracted from ${fn}`);
  return names.sort();
}

describe('SNMP_V3_AUTH_PROTOCOLS', () => {
  it('offers exactly the protocols the collector accepts', () => {
    const offered = SNMP_V3_AUTH_PROTOCOLS.map((o) => o.value).filter(Boolean).sort();
    expect(offered).toEqual(goProtocols('V3AuthProto'));
  });

  it('labels the empty option as the collector default, not as "None"', () => {
    // The collector reads an empty auth protocol as SHA-1 and takes the
    // security level from the passwords, so "None" would be a false label.
    expect(SNMP_V3_AUTH_PROTOCOLS[0].value).toBe('');
    expect(SNMP_V3_AUTH_PROTOCOLS[0].label).toBe('Default (SHA-1)');
    expect(SNMP_V3_AUTH_PROTOCOLS.map((o) => o.label)).not.toContain('None');
  });

  it('offers the SHA-2 family the form was missing', () => {
    const values = SNMP_V3_AUTH_PROTOCOLS.map((o) => o.value);
    for (const proto of ['SHA224', 'SHA384', 'SHA512']) {
      expect(values).toContain(proto);
    }
  });
});

describe('SNMP_V3_PRIV_PROTOCOLS', () => {
  it('offers exactly the protocols the collector accepts', () => {
    const offered = SNMP_V3_PRIV_PROTOCOLS.map((o) => o.value).filter(Boolean).sort();
    expect(offered).toEqual(goProtocols('V3PrivProto'));
  });

  it('labels the empty option as the collector default, not as "None"', () => {
    expect(SNMP_V3_PRIV_PROTOCOLS[0].value).toBe('');
    expect(SNMP_V3_PRIV_PROTOCOLS[0].label).toBe('Default (AES-128)');
    expect(SNMP_V3_PRIV_PROTOCOLS.map((o) => o.label)).not.toContain('None');
  });

  it('offers AES-192, which the form was missing', () => {
    expect(SNMP_V3_PRIV_PROTOCOLS.map((o) => o.value)).toContain('AES192');
  });
});

describe('SNMP_VERSIONS', () => {
  it('offers the three versions the server accepts', () => {
    // handlers_devices.go — prepareDeviceUpdates validates snmp_version
    // against exactly these three.
    expect(SNMP_VERSIONS.map((v) => v.value).sort()).toEqual(['1', '2c', '3']);
  });
});

describe('defaults', () => {
  it('defaults to the protocols the collector falls back to', () => {
    // internal/snmp/snmp.go falls back to SHA / AES when the stored value is
    // empty, so the form has to SHOW those — a select that displays SHA
    // while the state holds nothing is the mismatch the form must not have.
    expect(DEFAULT_SNMP_V3_AUTH_PROTOCOL).toBe('SHA');
    expect(DEFAULT_SNMP_V3_PRIV_PROTOCOL).toBe('AES');
  });
});

describe('isSnmpV3', () => {
  it('recognises both spellings of SNMPv3', () => {
    expect(isSnmpV3('3')).toBe(true);
    expect(isSnmpV3('v3')).toBe(true);
    expect(isSnmpV3('2c')).toBe(false);
    expect(isSnmpV3(undefined)).toBe(false);
  });
});

describe('authProtocolOptions', () => {
  it('keeps a stored protocol the list does not offer', () => {
    const options = authProtocolOptions('SHA3');
    expect(options.map((o) => o.value)).toContain('SHA3');
  });

  it('offers a stored lower-case spelling under its own value', () => {
    // The select's value is the stored string; without a matching option it
    // would display "None" for a device that really uses SHA-256.
    const options = authProtocolOptions('sha256');
    expect(options.find((o) => o.value === 'sha256')?.label).toBe('SHA-256');
  });

  it('does not duplicate a stored protocol the list already offers', () => {
    const options = authProtocolOptions('SHA256');
    expect(options.filter((o) => o.value === 'SHA256')).toHaveLength(1);
  });
});

describe('privProtocolOptions', () => {
  it('keeps a stored protocol the list does not offer', () => {
    const options = privProtocolOptions('AES192');
    expect(options.filter((o) => o.value === 'AES192')).toHaveLength(1);
  });

  it('does not duplicate a stored protocol the list already offers', () => {
    const options = privProtocolOptions('AES');
    expect(options.filter((o) => o.value === 'AES')).toHaveLength(1);
  });
});

describe('effectiveSnmpV3', () => {
  // The collector's rule: the level follows the PASSWORDS, and an empty
  // protocol name means SHA-1 / AES-128.
  it('is authPriv when both passwords are held, with the defaults for empty names', () => {
    expect(
      effectiveSnmpV3({ authType: '', privType: '', hasAuthPass: true, hasPrivPass: true }),
    ).toEqual({ level: 'authPriv', authType: 'SHA', privType: 'AES', problem: undefined });
  });

  it('keeps the chosen protocols, uppercased as the Go code matches them', () => {
    const got = effectiveSnmpV3({
      authType: 'sha256',
      privType: 'AES256',
      hasAuthPass: true,
      hasPrivPass: true,
    });
    expect(got.authType).toBe('SHA256');
    expect(got.privType).toBe('AES256');
  });

  it('is authNoPriv with only an auth password, and sends no privacy protocol', () => {
    expect(
      effectiveSnmpV3({ authType: 'SHA512', privType: 'AES', hasAuthPass: true, hasPrivPass: false }),
    ).toEqual({ level: 'authNoPriv', authType: 'SHA512', privType: '' });
  });

  it('is noAuthNoPriv with no password, whatever the protocol selects say', () => {
    expect(
      effectiveSnmpV3({ authType: 'SHA', privType: 'AES', hasAuthPass: false, hasPrivPass: false }),
    ).toEqual({ level: 'noAuthNoPriv', authType: '', privType: '' });
  });

  it('reads a name the collector does not know as the default, like an empty one', () => {
    const got = effectiveSnmpV3({
      authType: 'sha-256',
      privType: 'aes-gcm',
      hasAuthPass: true,
      hasPrivPass: true,
    });
    expect(got.authType).toBe('SHA');
    expect(got.privType).toBe('AES');
  });

  it('flags a privacy password with no auth password', () => {
    const got = effectiveSnmpV3({ hasAuthPass: false, hasPrivPass: true });
    expect(got.problem).toMatch(/auth password/);
  });

  it('never resolves an empty protocol next to a password', () => {
    // The server's test reads an empty protocol as "no auth": the resolved
    // settings must name one whenever the level uses it.
    for (const hasPrivPass of [true, false]) {
      const got = effectiveSnmpV3({ authType: '', privType: '', hasAuthPass: true, hasPrivPass });
      expect(got.authType).not.toBe('');
      if (hasPrivPass) expect(got.privType).not.toBe('');
    }
  });
});

describe('describeSnmpV3', () => {
  it('names the level and the protocols in force', () => {
    expect(
      describeSnmpV3(effectiveSnmpV3({ hasAuthPass: true, hasPrivPass: true })),
    ).toContain('authPriv: SHA-1 authentication and AES-128 privacy');
    expect(
      describeSnmpV3(effectiveSnmpV3({ authType: 'MD5', hasAuthPass: true, hasPrivPass: false })),
    ).toContain('authNoPriv: MD5 authentication');
    expect(
      describeSnmpV3(effectiveSnmpV3({ hasAuthPass: false, hasPrivPass: false })),
    ).toContain('noAuthNoPriv');
  });
});
