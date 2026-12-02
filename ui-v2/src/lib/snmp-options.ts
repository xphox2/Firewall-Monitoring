/**
 * The SNMP settings the SERVER accepts.
 *
 * The device editor's SNMP tab is a form over the server's own contract, so
 * the lists here are pinned to the Go code that validates them:
 *
 *   - `snmp_version` must be '1', '2c' or '3'
 *     (internal/api/handlers/handlers_devices.go — the snmp_version check in
 *     prepareDeviceUpdates, ~:325-330);
 *   - the SNMPv3 auth protocol is matched UPPERCASE against
 *     MD5 / SHA / SHA224 / SHA256 / SHA384 / SHA512
 *     (internal/config/config.go — SNMPConfig.V3AuthProto, ~:995-1013);
 *   - the privacy protocol is matched UPPERCASE against
 *     DES / AES / AES192 / AES256
 *     (internal/config/config.go — SNMPConfig.V3PrivProto, ~:1015-1027).
 *
 * An EMPTY protocol means "no auth" / "no privacy": both Go helpers fall
 * through to gosnmp.NoAuth / gosnmp.NoPriv for anything they do not
 * recognise, and the security level the collector actually uses is derived
 * from which PASSWORDS are set, not from the protocol names
 * (internal/config/config.go — SNMPConfig.V3MsgFlags, ~:983-994).
 *
 * `snmp-options.test.ts` reads `internal/config/config.go` and fails when
 * the protocol lists drift apart from the Go helpers; the version list is
 * pinned by an explicit assertion in the same test.
 */

export interface SnmpOption {
  /** The value sent to the API. */
  value: string;
  /** The label the operator reads. */
  label: string;
}

/** The SNMP protocol versions the server accepts. */
export const SNMP_VERSIONS: readonly SnmpOption[] = [
  { value: '1', label: 'SNMP v1' },
  { value: '2c', label: 'SNMP v2c' },
  { value: '3', label: 'SNMP v3' },
] as const;

/** The SNMPv3 authentication protocols the collector accepts. */
export const SNMP_V3_AUTH_PROTOCOLS: readonly SnmpOption[] = [
  { value: '', label: 'None' },
  { value: 'MD5', label: 'MD5' },
  { value: 'SHA', label: 'SHA-1' },
  { value: 'SHA224', label: 'SHA-224' },
  { value: 'SHA256', label: 'SHA-256' },
  { value: 'SHA384', label: 'SHA-384' },
  { value: 'SHA512', label: 'SHA-512' },
] as const;

/** The SNMPv3 privacy protocols the collector accepts. */
export const SNMP_V3_PRIV_PROTOCOLS: readonly SnmpOption[] = [
  { value: '', label: 'None' },
  { value: 'DES', label: 'DES' },
  { value: 'AES', label: 'AES-128' },
  { value: 'AES192', label: 'AES-192' },
  { value: 'AES256', label: 'AES-256' },
] as const;

/** The version the editor starts a NEW device on. */
export const DEFAULT_SNMP_VERSION = '2c';

/**
 * The auth protocol the editor starts a NEW device on.
 *
 * SHA-1 with AES-128 is what the collector falls back to for an empty or
 * unknown protocol (the collector repository's internal/snmp/snmp.go —
 * v3AuthProto / v3PrivProto), so it is also what the form has to SHOW — a select that displays SHA while the state holds nothing is
 * the mismatch the form must not have.
 */
export const DEFAULT_SNMP_V3_AUTH_PROTOCOL = 'SHA';

/** The privacy protocol the editor starts a NEW device on. */
export const DEFAULT_SNMP_V3_PRIV_PROTOCOL = 'AES';

/** Whether the version is SNMPv3 (the form's branch point). */
export function isSnmpV3(version: string | null | undefined): boolean {
  return version === '3' || version === 'v3';
}

/**
 * The auth protocol the form should DISPLAY for a stored value.
 *
 * An existing device may hold a protocol the list no longer offers (the
 * value was written before the list grew). The stored value wins, and it is
 * added to the list, so an edit never silently rewrites the protocol.
 */
export function authProtocolOptions(stored: string | null | undefined): SnmpOption[] {
  // The option keeps the stored spelling (the server matches case-blind, so
  // "sha256" is valid): the select's value is the stored string, and an
  // option under a different spelling would leave the select showing "None".
  const value = stored ?? '';
  if (!value || SNMP_V3_AUTH_PROTOCOLS.some((o) => o.value === value)) {
    return [...SNMP_V3_AUTH_PROTOCOLS];
  }
  const known = SNMP_V3_AUTH_PROTOCOLS.find((o) => o.value === value.toUpperCase());
  return [...SNMP_V3_AUTH_PROTOCOLS, { value, label: known ? known.label : value }];
}

/** The privacy protocol the form should DISPLAY for a stored value. */
export function privProtocolOptions(stored: string | null | undefined): SnmpOption[] {
  // The option keeps the stored spelling (the server matches case-blind, so
  // "sha256" is valid): the select's value is the stored string, and an
  // option under a different spelling would leave the select showing "None".
  const value = stored ?? '';
  if (!value || SNMP_V3_PRIV_PROTOCOLS.some((o) => o.value === value)) {
    return [...SNMP_V3_PRIV_PROTOCOLS];
  }
  const known = SNMP_V3_PRIV_PROTOCOLS.find((o) => o.value === value.toUpperCase());
  return [...SNMP_V3_PRIV_PROTOCOLS, { value, label: known ? known.label : value }];
}
