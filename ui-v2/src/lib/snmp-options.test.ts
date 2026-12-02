import { describe, expect, it } from 'vitest';
import {
  DEFAULT_SNMP_V3_AUTH_PROTOCOL,
  DEFAULT_SNMP_V3_PRIV_PROTOCOL,
  SNMP_VERSIONS,
  SNMP_V3_AUTH_PROTOCOLS,
  SNMP_V3_PRIV_PROTOCOLS,
  authProtocolOptions,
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

  it('offers None, which the collector reads as no authentication', () => {
    expect(SNMP_V3_AUTH_PROTOCOLS[0].value).toBe('');
    expect(SNMP_V3_AUTH_PROTOCOLS[0].label).toBe('None');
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

  it('offers None, which the collector reads as no privacy', () => {
    expect(SNMP_V3_PRIV_PROTOCOLS[0].value).toBe('');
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
