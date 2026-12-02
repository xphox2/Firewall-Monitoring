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
