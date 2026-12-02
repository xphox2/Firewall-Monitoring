/**
 * The IPSec tunnel intent: the canonical shape the server stores, renders and
 * validates.
 *
 * `internal/ipsec/intent.go` is the ONE canonical description of a tunnel. It
 * renders to both ends, so the field names here are the server's, not
 * invented ones.
 *
 * DERIVED FIELDS. The server assigns these and the console must NOT send
 * them: `id` (forced to 0 on create), `name` (`fwm-t<ID>`), `vti_subnet`
 * and `inner_ip` (allocated from the VTI subnet), and `reqid` (the tunnel id).
 * Sending them is at best ignored and at worst a validation failure.
 */

export interface IkeProposal {
  enc: string;
  integ: string;
  prf: string;
  dh: string;
}

export interface EspProposal {
  enc: string;
  integ: string;
  pfs: string;
}

export interface LocalId {
  type: string;
  value: string;
}

export interface EndpointSpec {
  device_id: number;
  vendor: string;
  peer_ip: string;
  egress_iface: string;
  gateway: string;
  /** The legacy single-interface field. The server normalises `lan_ifaces` into it. */
  lan_iface?: string;
  lan_ifaces: string[];
  local_id: LocalId;
  dynamic: boolean;
  protected_subnets: string[];
  child_lifetime_secs: number;
  mss_clamp: number;
}

export interface TunnelIntent {
  id?: number;
  enabled: boolean;
  ike_version: string;
  mode: string;
  ike: IkeProposal;
  esp: EspProposal;
  ike_lifetime_secs: number;
  dpd: { delay_secs: number; timeout_secs: number };
  psk?: string;
  disabled_paths: string[];
  ends: [EndpointSpec, EndpointSpec];
}

/** The mask the server uses for a stored PSK. */
export const PSK_MASK = '********';

/** V1's hardcoded values. Omitting them raises spurious warnings. */
export const DPD_DEFAULT = { delay_secs: 30, timeout_secs: 0 };
export const MSS_CLAMP_DEFAULT = 1350;

/** The identity types the server accepts. */
export const ID_TYPES = ['ip', 'fqdn', 'keyid'] as const;

/** The crypto presets the server ships. `custom` is a client-side concept. */
export type ProfileName = 'modern' | 'compatible' | 'custom';

export interface Profile {
  name: string;
  label: string;
  ike_version: string;
  ike: IkeProposal;
  esp: EspProposal;
  ike_lifetime_secs: number;
  child_lifetime_secs: number;
}

export interface CapabilityDescriptor {
  vendor: string;
  ike_versions: string[];
  modes: string[];
  encryption: string[];
  integrity: string[];
  prf: string[];
  dh_groups: string[];
  pfs: boolean;
  mss_clamp: boolean;
  id_types: string[];
  uses_lan_iface: boolean;
  auto_objects: string[];
}

export interface CapabilitiesResponse {
  a: CapabilityDescriptor;
  b: CapabilityDescriptor;
  /** The INTERSECTION of the two vendors' capabilities. */
  allowed: CapabilityDescriptor;
  profiles: Profile[];
}

export interface Finding {
  severity: string;
  code: string;
  message: string;
  /** Which end. ABSENT means the finding is about the tunnel as a whole. */
  end?: number | null;
  subject?: string;
}

export interface EndPreview {
  end: number;
  vendor: string;
  /** The rendered native configuration, redacted. */
  preview: string;
  auto_objects: string[];
  /** A COUNT of the apply steps, not the steps themselves. */
  steps: number;
}

export interface PreviewResponse {
  ends: EndPreview[];
  validation: Finding[];
  psk_autogen: boolean;
  provisional: boolean;
}

/** The preview as the server may send it: an older server sends an empty list as null. */
export type PreviewResponseWire = Omit<PreviewResponse, 'ends' | 'validation'> & {
  ends?: Array<Omit<EndPreview, 'auto_objects'> & { auto_objects?: string[] | null }> | null;
  validation?: Finding[] | null;
};

/**
 * Fill the preview's lists with [] where the server sent null or nothing.
 *
 * A Go nil slice marshals to null. The server sent `ends: null` for a blocked
 * intent and `validation: null` for a clean one, and the wizard's `.length`
 * reads took the whole workspace down. The server now always sends arrays;
 * this keeps an older server (or the next nil slice) from doing it again.
 */
export function normalisePreview(res: PreviewResponseWire): PreviewResponse {
  return {
    ...res,
    ends: (res.ends ?? []).map((e) => ({ ...e, auto_objects: e.auto_objects ?? [] })),
    validation: res.validation ?? [],
  };
}

export interface DeviceIface {
  name: string;
  type_name?: string;
  status?: string;
  is_lan?: boolean;
  addresses: Array<{ ip: string; cidr?: string; public?: boolean }>;
}

export interface IpsecHints {
  wan_ip?: string;
  interfaces: DeviceIface[];
  suggested_egress?: string;
  suggested_lan?: string;
  suggested_peer_ip?: string;
  lan_subnets: string[];
}

/**
 * Canonicalise a CIDR the way the server does.
 *
 * The server canonicalises with `net.ParseCIDR` -> `net.IPNet.String()` and
 * compares the stored keys EXACTLY against that. A key it does not recognise
 * is a **silent fail-open**: the path stays enabled even though the operator
 * turned it off, and the server raises only a `disabled_path_unknown` WARNING.
 *
 * So the client's form has to be byte-identical to the server's for every
 * input the UI accepts. Two consequences:
 *
 * - IPv4 only. Go's canonical form for IPv6 is a different algorithm, and a
 *   half-right IPv6 compressor would be worse than none: a path that cannot
 *   be canonicalised is left ENABLED, visibly, rather than "disabled" in a
 *   way that does nothing. `pathKey` returns '' for it and the caller skips
 *   the toggle.
 * - Leading zeros are REJECTED, not normalised. Go's IPv4 parser rejects
 *   `192.168.001.001` outright, so accepting it here would produce a key the
 *   server can never match.
 */
export function canonNet(cidr: string): string {
  const m = /^\s*(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})\s*$/.exec(String(cidr ?? ''));
  if (!m) return '';
  const parts = m[1].split('.');
  // A leading zero (other than "0" itself) is not a valid IPv4 octet.
  if (parts.some((p) => p.length > 1 && p.startsWith('0'))) return '';
  const octets = parts.map((part) => Number(part));
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return '';
  const bits = Number(m[2]);
  if (bits < 0 || bits > 32) return '';
  const base =
    ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const net = (base & mask) >>> 0;
  return `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${bits}`;
}

/**
 * The key for one path between the two ends.
 *
 * A is the first end, B the second. The order is FIXED (the server does not
 * sort them), so the key is not symmetric.
 *
 * Returns '' when either side cannot be canonicalised. The caller must SKIP
 * that path rather than emit a raw key: a raw key is a silent fail-open.
 */
export function pathKey(aNet: string, bNet: string): string {
  const ca = canonNet(aNet);
  const cb = canonNet(bNet);
  return ca && cb ? `${ca}|${cb}` : '';
}

/**
 * The disabled-path keys, from a map of key -> disabled.
 *
 * The keys are canonicalised here as well as at the point they are built, so
 * a key that reached this function by any other route still cannot be a
 * non-canonical one.
 */
export function disabledPathsFrom(disabled: Record<string, boolean>): string[] {
  const out = new Set<string>();
  for (const [key, off] of Object.entries(disabled)) {
    if (!off) continue;
    const parts = key.split('|');
    if (parts.length !== 2) continue;
    const canonical = pathKey(parts[0], parts[1]);
    if (canonical) out.add(canonical);
  }
  return Array.from(out).sort();
}

/**
 * Drop the disabled-path keys that name a subnet no longer listed.
 *
 * An operator who edits a subnet has not asked to keep a rule about a
 * network they removed, and a stale key would be invisible — nothing on
 * screen would explain it.
 */
export function pruneDisabledPaths(
  disabled: Record<string, boolean>,
  ends: Array<{ protectedSubnets: string[] }>,
): Record<string, boolean> {
  const live = new Set<string>();
  const [a, b] = ends;
  for (const aNet of a?.protectedSubnets ?? []) {
    for (const bNet of b?.protectedSubnets ?? []) {
      const key = pathKey(aNet, bNet);
      if (key) live.add(key);
    }
  }
  const out: Record<string, boolean> = {};
  for (const [key, off] of Object.entries(disabled)) {
    if (off && live.has(key)) out[key] = true;
  }
  return out;
}

/**
 * The crypto a preset carries.
 *
 * The IKE version comes WITH the preset — it is not a separate choice, and
 * the two presets differ. The Custom profile is the only place the operator
 * picks an IKE version, and only the presets the vendor pair supports are
 * offered.
 */
export function profileCrypto(profile: Profile): {
  ike_version: string;
  ike: IkeProposal;
  esp: EspProposal;
  ike_lifetime_secs: number;
  child_lifetime_secs: number;
} {
  return {
    ike_version: profile.ike_version,
    ike: { ...profile.ike },
    esp: { ...profile.esp },
    ike_lifetime_secs: profile.ike_lifetime_secs,
    child_lifetime_secs: profile.child_lifetime_secs,
  };
}

/**
 * Work out whether a stored intent came from a preset or from Custom.
 *
 * The intent stores the RESOLVED crypto, not the profile's name, so the edit
 * path has to infer it by matching. When nothing matches, the operator was
 * on Custom and the form has to present it as such — showing a preset that
 * does not match what is stored would silently rewrite the crypto on save.
 */
export function restoreCrypto(
  intent: Pick<TunnelIntent, 'ike' | 'esp' | 'ike_version'>,
  profiles: Profile[],
): { profile: ProfileName; custom: boolean } {
  for (const profile of profiles) {
    if (
      profile.ike_version === intent.ike_version &&
      profile.ike.enc === intent.ike.enc &&
      profile.ike.integ === intent.ike.integ &&
      profile.ike.prf === intent.ike.prf &&
      profile.ike.dh === intent.ike.dh &&
      profile.esp.enc === intent.esp.enc &&
      profile.esp.integ === intent.esp.integ &&
      profile.esp.pfs === intent.esp.pfs
    ) {
      return { profile: profile.name as ProfileName, custom: false };
    }
  }
  return { profile: 'custom', custom: true };
}

/**
 * The default local identity.
 *
 * The server has NO default: an empty identity is a BLOCKING finding
 * (`id_missing`), so the console has to supply one. V1 used `fwm-<uuid>`
 * for an fqdn and the peer IP for an ip.
 */
export function defaultIdentity(
  type: string,
  deviceUuid: string | undefined,
  peerIp: string,
): LocalId {
  if (type === 'ip') return { type, value: peerIp };
  if (type === 'keyid') return { type, value: deviceUuid ? `fwm-${deviceUuid}` : '' };
  return { type: 'fqdn', value: deviceUuid ? `fwm-${deviceUuid}` : '' };
}

/**
 * Whether a character is a hexadecimal digit.
 *
 * Written out rather than tested with a regular expression: this file's
 * regex-literal count is PINNED by the guardrail
 * (test/guardrails/ts_comment_stripper_test.go reads it through the comment
 * scanner), so a new literal here would break the pin.
 */
function isHexDigit(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 97 && code <= 102) || // a-f
    (code >= 65 && code <= 70) // A-F
  );
}

/** Whether a string is 1-3 decimal digits with no leading zero, at most 255. */
function isIPv4Octet(part: string): boolean {
  if (part.length < 1 || part.length > 3) return false;
  if (part.length > 1 && part[0] === '0') return false;
  for (const ch of part) {
    const code = ch.charCodeAt(0);
    if (code < 48 || code > 57) return false;
  }
  return Number(part) <= 255;
}

/**
 * Whether a value is an IPv6 address.
 *
 * The legacy console accepted an IPv6 address for an `ip`-type IKE identity
 * (admin-ipsec.js:761-762 - `isIPv4(val) || looksIPv6(val)`), and the server
 * does too (internal/ipsec/validation.go validateIdentity, net.ParseIP). The
 * V2 console accepted a dotted quad only, so a tunnel with an IPv6 identity
 * could not be authored from it at all.
 *
 * An identity error blocks the wizard, so this must not refuse what the
 * server takes. It follows net.ParseIP:
 *   - eight groups of 1-4 hex digits, or fewer with ONE "::" (which must
 *     stand for at least one group, so at most seven are written out);
 *   - the last 32 bits may be a dotted quad ("::ffff:192.0.2.1");
 *   - no zone identifier ("fe80::1%eth0"), no stray leading/trailing ":".
 */
export function looksLikeIPv6(value: string): boolean {
  const text = String(value ?? '').trim();
  if (!text.includes(':')) return false;
  if (text.includes('%')) return false;
  const halves = text.split('::');
  if (halves.length > 2) return false;
  const compressed = halves.length === 2;
  let groups = 0;
  for (const [h, half] of halves.entries()) {
    if (half === '') continue;
    const parts = half.split(':');
    for (const [p, part] of parts.entries()) {
      const last = h === halves.length - 1 && p === parts.length - 1;
      if (last && part.includes('.')) {
        const octets = part.split('.');
        if (octets.length !== 4 || !octets.every(isIPv4Octet)) return false;
        groups += 2;
        continue;
      }
      if (part === '' || part.length > 4) return false;
      for (const ch of part) {
        if (!isHexDigit(ch)) return false;
      }
      groups += 1;
    }
  }
  return compressed ? groups <= 7 : groups === 8;
}

/**
 * Whether a value is an IPv4 address, the way Go's net.ParseIP reads one.
 *
 * The server validates an ip identity with `net.ParseIP`
 * (internal/ipsec/validation.go, validateIdentity), and Go refuses two
 * forms a naive dotted-quad test accepts: an octet above 255
 * ("256.1.1.1") and a LEADING ZERO ("010.1.1.1" — Go has read it as an
 * octal prefix since 1.17). A value the console accepted and the server
 * refused cost the operator a round trip and a blocking finding.
 */
export function isIPv4Address(value: string): boolean {
  const parts = value.split('.');
  return parts.length === 4 && parts.every(isIPv4Octet);
}

/**
 * The longest IKE identity. The value is mirrored into FortiGate `localid`
 * and `peerid`, both capped at 63 characters, whatever the identity type.
 */
export const IDENTITY_MAX_LENGTH = 63;

function isAsciiAlphanumeric(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) // a-z
  );
}

/**
 * Whether every character is one the server interpolates safely.
 *
 * `strict` is the FQDN-identity set [A-Za-z0-9._-] (the server's
 * fqdnCharsOK); otherwise ':' is allowed too (its SafeToken, which every
 * identity must pass whatever its type).
 */
function identityCharsOK(value: string, strict: boolean): boolean {
  for (const ch of value) {
    if (isAsciiAlphanumeric(ch.charCodeAt(0))) continue;
    if (ch === '.' || ch === '_' || ch === '-') continue;
    if (ch === ':' && !strict) continue;
    return false;
  }
  return true;
}

/** Whether a value is an IPv4 or IPv6 address the server's net.ParseIP accepts. */
function isIPAddress(value: string): boolean {
  return value.includes(':') ? looksLikeIPv6(value) : isIPv4Address(value);
}

/**
 * Whether a value is an "ip-ip" address range.
 *
 * strongSwan parses one as an address range, which cannot be an IKE identity.
 * It is split on the FIRST '-' (as the server's isIPRange does), so a
 * hostname like "my-fw.example.com" is not mistaken for one.
 */
function isIPAddressRange(value: string): boolean {
  const dash = value.indexOf('-');
  if (dash <= 0 || dash >= value.length - 1) return false;
  return isIPAddress(value.slice(0, dash)) && isIPAddress(value.slice(dash + 1));
}

/**
 * The client's own check of an identity, mirroring the server's
 * (internal/ipsec/validation.go: the id_missing / unsafe_value blocks and
 * validateIdentity). Every rule here is a BLOCKING finding there, so catching
 * it on the field saves a round trip - and nothing here refuses a value the
 * server would accept.
 *
 *   - required (id_missing);
 *   - at most 63 characters, any type (id_too_long);
 *   - ip: a valid IPv4 or IPv6 address (id_ip_invalid);
 *   - fqdn: not an IP address (id_fqdn_is_ip), not an address range
 *     (id_fqdn_is_range), and only [A-Za-z0-9._-] (id_fqdn_charset / unsafe_value);
 *   - keyid: only [A-Za-z0-9._:-] (unsafe_value).
 */
export function identityError(identity: LocalId): string | null {
  const value = String(identity?.value ?? '');
  if (!value.trim()) return 'The local identity is required.';
  // The server checks the value exactly as sent - it does not trim - so a
  // space anywhere, even a trailing one, fails there (unsafe_value, or
  // id_ip_invalid for an ip identity). Checked on the raw value for that.
  if (/\s/.test(value)) return 'An identity cannot contain spaces.';
  if (value.length > IDENTITY_MAX_LENGTH) {
    return `Maximum ${IDENTITY_MAX_LENGTH} characters (FortiGate limit).`;
  }
  // A dotted quad is an IPv4 address only if every octet is one the
  // server would accept; anything else with no colon is not an address.
  const dottedQuad = /^\d+\.\d+\.\d+\.\d+$/.test(value);
  const isAddress = dottedQuad ? isIPv4Address(value) : looksLikeIPv6(value);
  if (identity.type === 'ip') {
    return isAddress ? null : 'An ip identity must be a valid IPv4 or IPv6 address.';
  }
  if (identity.type === 'fqdn') {
    if (isAddress) {
      return 'An FQDN identity cannot be an IP address — switch the identity type to ip.';
    }
    if (isIPAddressRange(value)) return 'An IP address range is not a valid IKE identity.';
    if (!identityCharsOK(value, true)) {
      return 'Only letters, digits, dots, hyphens and underscores are allowed (no ":", "@" or other symbols).';
    }
    return null;
  }
  if (!identityCharsOK(value, false)) {
    return 'Only letters, digits, dots, hyphens, underscores and colons are allowed.';
  }
  return null;
}

/** One tunnel intent's endpoints, as the list endpoint promotes them. */
export interface IpsecTunnelEndpoints {
  id: number;
  name?: string;
  a_device_id?: number;
  b_device_id?: number;
}

/**
 * The tunnels that ALREADY join the same two devices.
 *
 * A/B is an authoring choice: the same pair picked the other way round is
 * the same pair, so the comparison is on the SORTED ids.
 *
 * A second tunnel between the same pair is allowed - the legacy console says
 * so ("A second one is allowed, but check this is not a duplicate") - so this
 * is a WARNING, never a block.
 */
export function duplicateTunnelPartners(
  tunnels: IpsecTunnelEndpoints[] | undefined | null,
  aDeviceId: number,
  bDeviceId: number,
  editingId?: number | null,
): IpsecTunnelEndpoints[] {
  if (!aDeviceId || !bDeviceId || aDeviceId === bDeviceId) return [];
  const key = (x: number, y: number) =>
    [x, y]
      .sort((p, q) => p - q)
      .join('|');
  const wanted = key(aDeviceId, bDeviceId);
  return (tunnels ?? []).filter((tunnel) => {
    if (editingId && tunnel.id === editingId) return false;
    const a = tunnel.a_device_id ?? 0;
    const b = tunnel.b_device_id ?? 0;
    if (!a || !b) return false;
    return key(a, b) === wanted;
  });
}

/**
 * Which end a finding is about.
 *
 * `end` is a POINTER on the server: it is ABSENT for a tunnel-wide finding
 * and 0 for the FIRST end. A plain `if (finding.end)` would drop end A
 * entirely, because 0 is falsy in JavaScript.
 */
export function findingScope(finding: Finding): 'A' | 'B' | 'tunnel' {
  if (finding.end === null || finding.end === undefined) return 'tunnel';
  return finding.end === 0 ? 'A' : 'B';
}

/** What the operator has filled in for one end. */
export interface EndForm {
  deviceId: number;
  vendor: string;
  peerIp: string;
  dynamic: boolean;
  egressIface: string;
  lanIfaces: string[];
  localId: LocalId;
  protectedSubnets: string[];
  gateway: string;
}

/**
 * An end after the operator picks a DIFFERENT device.
 *
 * The device-derived facts are refilled from the new device's hints only
 * when they are empty, so a switch once kept the previous device's peer IP,
 * interfaces, protected subnets and its `fwm-<uuid>` identity - a tunnel
 * aimed at one firewall with another's addresses. They are cleared here, on
 * the CHANGE, so the hints refill them; loading a stored tunnel never goes
 * through this path, so an edit keeps what was saved.
 */
export function switchEndDevice(end: EndForm, deviceId: number): EndForm {
  if (deviceId === end.deviceId) return end;
  return {
    ...end,
    deviceId,
    peerIp: '',
    egressIface: '',
    lanIfaces: [],
    protectedSubnets: [],
    gateway: '',
    localId: { type: end.localId?.type ?? 'fqdn', value: '' },
  };
}

/** What the operator has filled in for the tunnel. */
export interface IntentForm {
  mode: string;
  profile: ProfileName;
  /** The Custom crypto. Only used when `profile` is 'custom'. */
  custom: {
    ike_version: string;
    ike: IkeProposal;
    esp: EspProposal;
  };
  /** The presets the server offers, for the preset path. */
  profiles: Profile[];
  /** The pre-shared key. Blank means "the server generates one" on create. */
  psk: string;
  ends: [EndForm, EndForm];
  /** The disabled-path map, keyed by the canonical "aCIDR|bCIDR". */
  disabledPaths: Record<string, boolean>;
}

/** The Custom crypto the operator fills in. */
export type CustomCrypto = IntentForm['custom'];

/** One control of the Custom crypto form. */
export type CustomControl = 'ike_version' | 'enc' | 'integ' | 'prf' | 'dh' | 'pfs';

/** GCM is AEAD: it authenticates itself and carries no separate integrity. */
export function isAeadCipher(enc: string): boolean {
  return /gcm/i.test(enc);
}

/**
 * The Custom crypto after the operator changes ONE control.
 *
 * The wizard once filled in only the IKE half, so `esp` and `ike.prf` stayed
 * empty, the server answered `encryption_unsupported` / `prf_unsupported`,
 * and a Custom tunnel could never be created. The rules are V1's:
 *
 * - ESP follows the IKE cipher and integrity (the same proposal both phases);
 * - an AEAD (GCM) cipher carries no separate integrity, in either phase;
 * - PFS, when on, uses the IKE DH group, and follows it when the group changes.
 *
 * ESP is updated when a control CHANGES, not rebuilt on every save: an edited
 * Custom tunnel whose stored ESP differs from its IKE keeps that ESP until the
 * operator touches the cipher.
 */
export function changeCustomCrypto(
  custom: CustomCrypto,
  control: CustomControl,
  value: string | boolean,
): CustomCrypto {
  const next: CustomCrypto = {
    ike_version: custom.ike_version,
    ike: { ...custom.ike },
    esp: { ...custom.esp },
  };
  const v = typeof value === 'string' ? value : '';
  switch (control) {
    case 'ike_version':
      next.ike_version = v;
      break;
    case 'enc':
      next.ike.enc = v;
      next.esp.enc = v;
      // A non-AEAD cipher needs integrity: carry the IKE one into ESP.
      next.esp.integ = next.ike.integ;
      break;
    case 'integ':
      next.ike.integ = v;
      next.esp.integ = v;
      break;
    case 'prf':
      next.ike.prf = v;
      break;
    case 'dh':
      next.ike.dh = v;
      if (next.esp.pfs) next.esp.pfs = v;
      break;
    case 'pfs':
      next.esp.pfs = value === true ? next.ike.dh : '';
      break;
  }
  if (isAeadCipher(next.ike.enc)) next.ike.integ = '';
  if (isAeadCipher(next.esp.enc)) next.esp.integ = '';
  return next;
}

/**
 * Assemble the intent the server stores.
 *
 * Two things are easy to get wrong and both are load-bearing:
 *
 * - `enabled`, `dpd` and `mss_clamp` are always sent. V1 hardcoded them, and
 *   omitting any of them raises a spurious warning (`dpd_off`, `mss_unset`)
 *   — and `enabled` omitted is FALSE, which would save the tunnel DISABLED.
 * - `mode` comes from the vendors' intersection, never a hardcoded default.
 *   OPNsense supports policy-based only, so a hardcoded "route-based" would
 *   be wrong for every OPNsense pair.
 */
export function buildIntent(form: IntentForm): TunnelIntent {
  const profile =
    form.profile === 'custom'
      ? null
      : form.profiles.find((p) => p.name === form.profile) ?? null;

  const crypto = profile
    ? profileCrypto(profile)
    : {
        ike_version: form.custom.ike_version,
        ike: { ...form.custom.ike },
        esp: { ...form.custom.esp },
        ike_lifetime_secs: 86400,
        child_lifetime_secs: 3600,
      };

  // Both ends get the SAME child lifetime. An earlier stagger (the second end
  // doubled) put the short lifetime on whichever end was listed first — a
  // dial-up server, which cannot initiate, then expired the SA every hour. The
  // server equalises them too (NormalizeLifetimes).
  const baseChild = crypto.child_lifetime_secs;
  const ends: [EndpointSpec, EndpointSpec] = [
    {
      device_id: form.ends[0].deviceId,
      vendor: form.ends[0].vendor,
      peer_ip: form.ends[0].peerIp,
      egress_iface: form.ends[0].egressIface,
      gateway: form.ends[0].gateway,
      lan_ifaces: form.ends[0].lanIfaces,
      local_id: { ...form.ends[0].localId },
      dynamic: form.ends[0].dynamic,
      protected_subnets: form.ends[0].protectedSubnets,
      child_lifetime_secs: baseChild,
      mss_clamp: MSS_CLAMP_DEFAULT,
    },
    {
      device_id: form.ends[1].deviceId,
      vendor: form.ends[1].vendor,
      peer_ip: form.ends[1].peerIp,
      egress_iface: form.ends[1].egressIface,
      gateway: form.ends[1].gateway,
      lan_ifaces: form.ends[1].lanIfaces,
      local_id: { ...form.ends[1].localId },
      dynamic: form.ends[1].dynamic,
      protected_subnets: form.ends[1].protectedSubnets,
      child_lifetime_secs: baseChild,
      mss_clamp: MSS_CLAMP_DEFAULT,
    },
  ];

  return {
    enabled: true,
    ike_version: crypto.ike_version,
    mode: form.mode,
    ike: crypto.ike,
    esp: crypto.esp,
    ike_lifetime_secs: crypto.ike_lifetime_secs,
    dpd: { ...DPD_DEFAULT },
    // A blank PSK on create means "generate one"; on edit the mask means
    // "unchanged". The server decides which, from the same token.
    ...(form.psk ? { psk: form.psk } : {}),
    disabled_paths: disabledPathsFrom(form.disabledPaths),
    ends,
  };
}

