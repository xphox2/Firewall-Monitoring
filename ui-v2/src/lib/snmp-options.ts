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
 * An EMPTY protocol is NOT "no authentication" on a monitored device. Two
 * programs read the stored value, and they read it differently:
 *
 *   - the COLLECTOR, which is what polls every device, takes the security
 *     level from which PASSWORDS are set (a privacy password = authPriv, only
 *     an auth password = authNoPriv, neither = noAuthNoPriv) and falls back
 *     to SHA-1 / AES-128 for an empty or unknown protocol name (the collector
 *     repository's internal/snmp/snmp.go — v3MsgFlags, v3AuthProto,
 *     v3PrivProto);
 *   - the SERVER's Test Connection treats an empty protocol as "no auth" /
 *     "no privacy" and needs BOTH the name and the password to enable a
 *     level (internal/config/config.go — SNMPConfig.V3MsgFlags, V3AuthProto,
 *     V3PrivProto).
 *
 * So a device saved with an empty protocol and a password is polled with
 * SHA-1 / AES-128, while the same form tested as noAuthNoPriv and failed.
 * The empty option is therefore labelled for what the collector does with
 * it ("Default (SHA-1)"), and the test is sent what the collector would use
 * (effectiveSnmpV3 below), so the test and the saved device agree. To poll
 * with NO authentication, leave the passwords empty.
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
  { value: '', label: 'Default (SHA-1)' },
  { value: 'MD5', label: 'MD5' },
  { value: 'SHA', label: 'SHA-1' },
  { value: 'SHA224', label: 'SHA-224' },
  { value: 'SHA256', label: 'SHA-256' },
  { value: 'SHA384', label: 'SHA-384' },
  { value: 'SHA512', label: 'SHA-512' },
] as const;

/** The SNMPv3 privacy protocols the collector accepts. */
export const SNMP_V3_PRIV_PROTOCOLS: readonly SnmpOption[] = [
  { value: '', label: 'Default (AES-128)' },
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
  // option under a different spelling would leave the select showing the
  // empty option.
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
  // option under a different spelling would leave the select showing the
  // empty option.
  const value = stored ?? '';
  if (!value || SNMP_V3_PRIV_PROTOCOLS.some((o) => o.value === value)) {
    return [...SNMP_V3_PRIV_PROTOCOLS];
  }
  const known = SNMP_V3_PRIV_PROTOCOLS.find((o) => o.value === value.toUpperCase());
  return [...SNMP_V3_PRIV_PROTOCOLS, { value, label: known ? known.label : value }];
}

/** The SNMPv3 security level a set of credentials results in. */
export type SnmpV3Level = 'noAuthNoPriv' | 'authNoPriv' | 'authPriv';

/** What the collector will really use for a device's SNMPv3 settings. */
export interface EffectiveSnmpV3 {
  level: SnmpV3Level;
  /** The auth protocol in force ('' when the level has no authentication). */
  authType: string;
  /** The privacy protocol in force ('' when the level has no privacy). */
  privType: string;
  /**
   * A combination no SNMPv3 agent accepts: a privacy password with no auth
   * password (there is no "noAuthPriv" level).
   */
  problem?: string;
}

/**
 * The SNMPv3 settings the COLLECTOR derives from a device.
 *
 * `hasAuthPass` / `hasPrivPass` say whether the device WILL hold the
 * password after the save (a stored one counts, even while it is masked).
 * The rule is the collector's own (internal/snmp/snmp.go in the collector
 * repository): the level follows the passwords, and an empty protocol name
 * means SHA-1 / AES-128.
 */
export function effectiveSnmpV3(input: {
  authType?: string | null;
  privType?: string | null;
  hasAuthPass: boolean;
  hasPrivPass: boolean;
}): EffectiveSnmpV3 {
  // A name the collector does not know falls back exactly like an empty one
  // (its switch has a default branch), so it must not be passed on: the
  // server's test would count it as "a protocol is set" and then dial with
  // no protocol at all.
  const known = (list: readonly SnmpOption[], value: string | null | undefined, fallback: string) => {
    const upper = (value || '').toUpperCase();
    return upper !== '' && list.some((o) => o.value === upper) ? upper : fallback;
  };
  const authType = known(SNMP_V3_AUTH_PROTOCOLS, input.authType, DEFAULT_SNMP_V3_AUTH_PROTOCOL);
  const privType = known(SNMP_V3_PRIV_PROTOCOLS, input.privType, DEFAULT_SNMP_V3_PRIV_PROTOCOL);
  if (input.hasPrivPass) {
    return {
      level: 'authPriv',
      authType,
      privType,
      problem: input.hasAuthPass
        ? undefined
        : 'A privacy password needs an auth password as well: SNMPv3 has no privacy without authentication.',
    };
  }
  if (input.hasAuthPass) return { level: 'authNoPriv', authType, privType: '' };
  return { level: 'noAuthNoPriv', authType: '', privType: '' };
}

/** One sentence that says what the collector will do, for the form. */
export function describeSnmpV3(effective: EffectiveSnmpV3): string {
  const label = (list: readonly SnmpOption[], value: string) =>
    list.find((o) => o.value === value)?.label ?? value;
  switch (effective.level) {
    case 'authPriv':
      return `The collector will poll with authPriv: ${label(SNMP_V3_AUTH_PROTOCOLS, effective.authType)} authentication and ${label(SNMP_V3_PRIV_PROTOCOLS, effective.privType)} privacy.`;
    case 'authNoPriv':
      return `The collector will poll with authNoPriv: ${label(SNMP_V3_AUTH_PROTOCOLS, effective.authType)} authentication and no privacy (no privacy password is set).`;
    default:
      return 'The collector will poll with noAuthNoPriv: no auth password is set, so the protocols are not used.';
  }
}
