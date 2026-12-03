import { describe, expect, it } from 'vitest';
import {
  DEVICE_VENDORS,
  DEFAULT_VENDOR,
  apiSetupHint,
  apiVendor,
  isSupportedVendor,
  vendorLabel,
  wanSpeedOptions,
} from './device-vendors';
// The Go allow-list, read as text. The `?raw` import keeps the test typed
// without pulling @types/node into the console's dependency tree.
import handlersGo from '../../../internal/api/handlers/handlers.go?raw';

/**
 * The Go allow-list.
 *
 * internal/api/handlers/handlers.go — `validVendors` (~:399-414). The
 * console's vendor select must offer EXACTLY this set: a vendor the form
 * offers but the server rejects fails the save with "invalid vendor", and a
 * vendor the server accepts but the form does not offer cannot be selected
 * at all.
 */
function goVendors(): string[] {
  const block = handlersGo.match(/var validVendors = map\[string\]bool\{([\s\S]*?)\n\}/);
  if (!block) throw new Error('handlers.go: validVendors map literal not found');
  const names = [...block[1].matchAll(/^\s*"([a-z_]+)":\s*true,/gm)].map((m) => m[1]);
  if (names.length === 0) throw new Error('handlers.go: no vendor names extracted');
  return names.sort();
}

describe('DEVICE_VENDORS', () => {
  it('offers exactly the vendors the server accepts', () => {
    const offered = DEVICE_VENDORS.map((v) => v.value).sort();
    expect(offered).toEqual(goVendors());
  });

  it('does not offer the vendors the server rejects', () => {
    // These three were in the V2 select and every one of them is a 400 on
    // save (handlers.go — isValidVendor).
    for (const rejected of ['vyos', 'juniper_srx', 'checkpoint']) {
      expect(DEVICE_VENDORS.map((v) => v.value)).not.toContain(rejected);
      expect(isSupportedVendor(rejected)).toBe(false);
    }
  });

  it('offers the accepted vendors the form was missing', () => {
    for (const accepted of ['firewalla', 'unifi', 'meraki']) {
      expect(DEVICE_VENDORS.map((v) => v.value)).toContain(accepted);
      expect(isSupportedVendor(accepted)).toBe(true);
    }
  });

  it('has no duplicate values', () => {
    const values = DEVICE_VENDORS.map((v) => v.value);
    expect(new Set(values).size).toBe(values.length);
  });
});

describe('isSupportedVendor', () => {
  it('rejects an empty or missing vendor', () => {
    expect(isSupportedVendor('')).toBe(false);
    expect(isSupportedVendor(null)).toBe(false);
    expect(isSupportedVendor(undefined)).toBe(false);
  });
});

describe('vendorLabel', () => {
  it('falls back to the raw value for an unknown vendor', () => {
    expect(vendorLabel('fortigate')).toMatch(/FortiGate/i);
    expect(vendorLabel('something-else')).toBe('something-else');
  });

  it('names the default vendor', () => {
    expect(vendorLabel(DEFAULT_VENDOR)).toMatch(/Generic/i);
    expect(vendorLabel(null)).toBe('Generic');
  });
});

describe('apiVendor / apiSetupHint', () => {
  it('offers the REST API only for the vendors the collector drives', () => {
    expect(apiVendor('fortigate')).toBe(true);
    expect(apiVendor('opnsense')).toBe(true);
    expect(apiVendor('paloalto')).toBe(false);
    expect(apiVendor(undefined)).toBe(false);
  });

  it('says where the credential is made', () => {
    expect(apiSetupHint('fortigate')).toMatch(/REST API Admin/);
    expect(apiSetupHint('opnsense')).toMatch(/key and secret/);
  });
});

describe('wanSpeedOptions', () => {
  it('lists the WAN speeds with auto-detect last', () => {
    const options = wanSpeedOptions(1000);
    expect(options[0]).toEqual({ value: '10', label: '10 Mbps' });
    expect(options.at(-1)).toEqual({ value: '0', label: 'Auto-detect' });
    expect(options).toHaveLength(10);
  });

  it('keeps a stored speed that is not in the list', () => {
    expect(wanSpeedOptions(300)[0]).toEqual({ value: '300', label: '300 Mbps' });
    expect(wanSpeedOptions(0)).toHaveLength(10);
  });
});
