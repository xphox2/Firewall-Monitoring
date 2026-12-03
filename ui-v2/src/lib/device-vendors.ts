/**
 * The device vendors the SERVER accepts.
 *
 * The API validates the vendor against an allow-list and answers 400 for
 * anything outside it:
 *
 *   internal/api/handlers/handlers.go — `validVendors` / `isValidVendor`
 *   (~:399-418).
 *
 * The console's vendor select must therefore offer EXACTLY this set. Two
 * failure modes, both seen in the wild:
 *
 *  - a vendor the form offers but the server rejects (VyOS, Juniper SRX,
 *    Check Point) fails the save with "invalid vendor";
 *  - a vendor the server accepts but the form does not offer (Firewalla,
 *    UniFi, Meraki) cannot be selected at all, so the device cannot be
 *    created.
 *
 * The list is pinned to the Go map by `device-vendors.test.ts`, which reads
 * `handlers.go` and fails when the two drift apart.
 */

export interface DeviceVendorOption {
  /** The value sent to the API (`vendor` column). */
  value: string;
  /** The label the operator reads. */
  label: string;
}

/**
 * The vendor profiles, in the order the V1 console offered them
 * (web/admin/admin.html, `device-vendor` select).
 */
export const DEVICE_VENDORS: readonly DeviceVendorOption[] = [
  { value: 'generic', label: 'Generic / Auto-Detect (RFC1213)' },
  { value: 'fortigate', label: 'Fortinet FortiGate' },
  { value: 'paloalto', label: 'Palo Alto PAN-OS' },
  { value: 'cisco_asa', label: 'Cisco ASA / Firepower' },
  { value: 'sonicwall', label: 'SonicWall' },
  { value: 'firewalla', label: 'Firewalla' },
  { value: 'pfsense', label: 'pfSense' },
  { value: 'opnsense', label: 'OPNsense' },
  { value: 'unifi', label: 'UniFi' },
  { value: 'meraki', label: 'Meraki' },
] as const;

/** The vendor a device gets when none is chosen. */
export const DEFAULT_VENDOR = 'generic';

/** Whether the server would accept this vendor. */
export function isSupportedVendor(vendor: string | null | undefined): boolean {
  if (!vendor) return false;
  return DEVICE_VENDORS.some((v) => v.value === vendor);
}

/** The label for a vendor, falling back to the raw value. */
export function vendorLabel(vendor: string | null | undefined): string {
  if (!vendor) return 'Generic';
  return DEVICE_VENDORS.find((v) => v.value === vendor)?.label ?? vendor;
}

/**
 * Whether the vendor has a REST API driver (configuration backup and IPSec
 * provisioning). The collector speaks to FortiGate (Bearer token) and
 * OPNsense (HTTP basic key:secret) only; a token on any other device would
 * be stored and never used.
 */
export function apiVendor(vendor: string | null | undefined): boolean {
  return vendor === 'fortigate' || vendor === 'opnsense';
}

/** Where on the device the API credential is made (V1's setup hints). */
export function apiSetupHint(vendor: string | null | undefined): string {
  if (vendor === 'fortigate') {
    return 'FortiGate: System → Administrators → Create New → REST API Admin. Paste the generated token; scope its trusthost to the collector.';
  }
  if (vendor === 'opnsense') {
    return 'OPNsense: System → Access → Users → edit a user → add an API key. Paste the key and secret it generates.';
  }
  return 'This vendor has no REST API driver, so the stored token is not used. Clear it, or switch the vendor to FortiGate or OPNsense.';
}

/** The WAN speed a new device starts with (the column's default). */
export const DEFAULT_WAN_SPEED_MBPS = 1000;

const WAN_SPEEDS: readonly { value: number; label: string }[] = [
  { value: 10, label: '10 Mbps' },
  { value: 50, label: '50 Mbps' },
  { value: 100, label: '100 Mbps' },
  { value: 250, label: '250 Mbps' },
  { value: 500, label: '500 Mbps' },
  { value: 1000, label: '1 Gbps' },
  { value: 2500, label: '2.5 Gbps' },
  { value: 5000, label: '5 Gbps' },
  { value: 10000, label: '10 Gbps' },
  { value: 0, label: 'Auto-detect' },
];

/**
 * The WAN speed choices (V1's list). A stored speed that is not one of them
 * is offered too, so opening and saving a device never changes it.
 */
export function wanSpeedOptions(current: number | null | undefined): { value: string; label: string }[] {
  const options = WAN_SPEEDS.map((o) => ({ value: String(o.value), label: o.label }));
  if (typeof current === 'number' && Number.isFinite(current) && !WAN_SPEEDS.some((o) => o.value === current)) {
    options.unshift({ value: String(current), label: `${current} Mbps` });
  }
  return options;
}
