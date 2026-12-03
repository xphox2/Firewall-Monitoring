/**
 * The IPSec wizard's derived facts: what the tunnel will carry, which inside
 * ports the protected subnets live on, and the defaults the device's own
 * addressing implies.
 *
 * Everything here is display and prefill logic. The intent the server stores
 * is assembled in `lib/ipsec.ts` (`buildIntent`) and nowhere else.
 */

import {
  IDENTITY_MAX_LENGTH,
  canonNet,
  findingScope,
  isIPv4Address,
  pathKey,
  type DeviceIface,
  type Finding,
  type IpsecHints,
} from './ipsec';

// ---------------------------------------------------------------------------
// IPv4 arithmetic
// ---------------------------------------------------------------------------

interface Net4 {
  net: number;
  mask: number;
  bits: number;
}

/**
 * An IPv4 CIDR as numbers, or null. IPv6 returns null on purpose: a subnet
 * that cannot be compared simply does not auto-tick anything, which leaves
 * the operator the manual control they already have instead of a guess.
 */
function parseCidr4(cidr: string | null | undefined): Net4 | null {
  const canonical = canonNet(String(cidr ?? ''));
  if (!canonical) return null;
  const [address, prefix] = canonical.split('/');
  const octets = address.split('.').map(Number);
  const bits = Number(prefix);
  const net = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { net, mask, bits };
}

/**
 * Overlap in EITHER direction, as the server's containment test does: the
 * port may hold the wider network or the narrower one.
 */
function overlaps(x: Net4, y: Net4): boolean {
  const mask = x.bits < y.bits ? x.mask : y.mask;
  return ((x.net & mask) >>> 0) === ((y.net & mask) >>> 0);
}

/**
 * Whether an address is one a peer across the internet cannot reach:
 * RFC 1918, CGNAT (100.64.0.0/10), loopback or link-local. It mirrors the
 * server's isPrivate for IPv4, which is what decides `peer_unroutable`.
 */
export function isPrivateIPv4(value: string | null | undefined): boolean {
  const text = String(value ?? '').trim();
  if (!isIPv4Address(text)) return false;
  const [a, b] = text.split('.').map(Number);
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a === 127 ||
    (a === 169 && b === 254)
  );
}

// ---------------------------------------------------------------------------
// Inside ports
// ---------------------------------------------------------------------------

/**
 * The LAN interfaces whose own addressing overlaps the protected subnets.
 *
 * A FortiGate policy names its inside interface, so the port has to be right:
 * a missed one is quiet - the tunnel comes up and the traffic for that port is
 * dropped. The wizard already knows every interface's networks and the
 * protected subnets, so it does the matching instead of the operator.
 */
export function lanCarriers(
  interfaces: DeviceIface[] | null | undefined,
  protectedSubnets: string[] | null | undefined,
): string[] {
  const wanted = (protectedSubnets ?? []).map(parseCidr4).filter((n): n is Net4 => n !== null);
  if (wanted.length === 0) return [];
  const carriers: string[] = [];
  for (const iface of interfaces ?? []) {
    if (!iface.is_lan) continue;
    const carries = (iface.addresses ?? []).some((address) => {
      const net = parseCidr4(address.cidr);
      return net !== null && wanted.some((subnet) => overlaps(net, subnet));
    });
    if (carries) carriers.push(iface.name);
  }
  return carriers;
}

/**
 * The inside ports after the protected subnets changed.
 *
 * ADD only, never untick: a port can carry traffic for a subnet routed
 * downstream of it, which no address table shows. And a port the operator
 * unticked by hand stays unticked - the list must not fight them by ticking
 * it again on the next keystroke.
 */
export function autoTickLan(
  current: string[],
  interfaces: DeviceIface[] | null | undefined,
  protectedSubnets: string[] | null | undefined,
  unticked: ReadonlySet<string>,
): string[] {
  const next = [...current];
  for (const name of lanCarriers(interfaces, protectedSubnets)) {
    if (!next.includes(name) && !unticked.has(name)) next.push(name);
  }
  return next.length === current.length ? current : next;
}

/** "port2 · ethernet · up — 192.0.2.0/24": what makes a port checkable by eye. */
export function ifaceDetail(iface: DeviceIface): string {
  const bits = [iface.type_name, iface.status].filter(Boolean).join(' · ');
  const nets = (iface.addresses ?? []).map((address) => address.cidr).filter(Boolean);
  return [bits, nets.length > 0 ? `— ${nets.join(', ')}` : ''].filter(Boolean).join(' ');
}

// ---------------------------------------------------------------------------
// The device's addresses
// ---------------------------------------------------------------------------

export interface AddressOption {
  ip: string;
  label: string;
}

/**
 * The addresses a device could be reached on: every detected interface
 * address (labelled WAN for a public one, LAN for a private one), then the
 * management address when no interface reports it.
 */
export function addressOptions(hints: IpsecHints | null | undefined): AddressOption[] {
  const seen = new Set<string>();
  const out: AddressOption[] = [];
  for (const iface of hints?.interfaces ?? []) {
    for (const address of iface.addresses ?? []) {
      if (!address.ip || seen.has(address.ip)) continue;
      seen.add(address.ip);
      out.push({
        ip: address.ip,
        label: `${iface.name} (${address.public ? 'WAN' : 'LAN'})`,
      });
    }
  }
  if (hints?.wan_ip && !seen.has(hints.wan_ip)) {
    out.push({ ip: hints.wan_ip, label: 'management IP' });
  }
  return out;
}

/**
 * The address an egress interface implies for the peer IP: its public
 * address if it has one, else its first. Null when the interface is unknown
 * or carries no address - then the peer IP is left alone.
 */
export function egressPeerAddress(
  hints: IpsecHints | null | undefined,
  egressIface: string,
): string | null {
  const iface = (hints?.interfaces ?? []).find((candidate) => candidate.name === egressIface);
  const addresses = iface?.addresses ?? [];
  if (addresses.length === 0) return null;
  return (addresses.find((address) => address.public) ?? addresses[0]).ip || null;
}

/**
 * The hints to fall back on when the device's could not be read: the
 * management address stays on offer as the peer IP, and every interface field
 * stays hand-editable.
 */
export function fallbackHints(managementIp: string | null | undefined): IpsecHints {
  const ip = String(managementIp ?? '').trim();
  return { interfaces: [], lan_subnets: [], wan_ip: ip, suggested_peer_ip: ip };
}

// ---------------------------------------------------------------------------
// The default identity for a device with no UUID
// ---------------------------------------------------------------------------

/**
 * A device name as an FQDN identity: lower-cased, every run outside
 * [a-z0-9._-] collapsed to "-", the ends trimmed, capped at the identity
 * limit. A name that is IP-shaped (or empties out) cannot be used - an FQDN
 * identity that is an address is a blocking finding - so a fixed, valid
 * fallback is returned instead.
 */
export function sanitizeFqdnIdentity(name: string | null | undefined, fallback: string): string {
  const cleaned = String(name ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[._-]+/, '')
    .replace(/[._-]+$/, '')
    .slice(0, IDENTITY_MAX_LENGTH);
  const dash = cleaned.indexOf('-');
  const isRange =
    dash > 0 && isIPv4Address(cleaned.slice(0, dash)) && isIPv4Address(cleaned.slice(dash + 1));
  if (!cleaned || isIPv4Address(cleaned) || isRange) return fallback;
  return cleaned;
}

// ---------------------------------------------------------------------------
// What the tunnel will carry
// ---------------------------------------------------------------------------

export interface TrafficLane {
  a: string;
  b: string;
  /** False when the path is switched off. Always true in route-based mode. */
  enabled: boolean;
  /** The canonical path key, or '' when the pair cannot be keyed (not IPv4). */
  key: string;
}

export interface TrafficMatrix {
  /** Route-based: one 0.0.0.0/0 child, steered by static routes. */
  routed: boolean;
  lanes: TrafficLane[];
  /** How many child SAs (phase 2) each device will hold. */
  childCount: number;
  /** The networks each end installs routes TO (route-based only). */
  aRoutes: string[];
  bRoutes: string[];
}

/**
 * What the two devices will actually hold.
 *
 * It is mode-aware or it lies: policy-based fans out one phase 2 per
 * (A network × B network) pair that is still enabled; route-based negotiates
 * a SINGLE 0.0.0.0/0 child and steers with one static route per remote
 * network, so there is nothing per-path to switch off. The Paths screen and
 * the Verify table are both drawn from this, so they cannot disagree about
 * how many children exist.
 */
export function trafficMatrix(
  aNets: string[],
  bNets: string[],
  mode: string,
  disabledPaths: Record<string, boolean>,
): TrafficMatrix {
  if (mode === 'route-based') {
    return {
      routed: true,
      lanes: aNets.flatMap((a) => bNets.map((b) => ({ a, b, enabled: true, key: pathKey(a, b) }))),
      childCount: aNets.length > 0 && bNets.length > 0 ? 1 : 0,
      aRoutes: [...bNets],
      bRoutes: [...aNets],
    };
  }
  const lanes: TrafficLane[] = [];
  let enabled = 0;
  for (const a of aNets) {
    for (const b of bNets) {
      const key = pathKey(a, b);
      // A pair with no key cannot be switched off (the server could not
      // match it), so it is carried.
      const on = !(key && disabledPaths[key]);
      if (on) enabled += 1;
      lanes.push({ a, b, enabled: on, key });
    }
  }
  return { routed: false, lanes, childCount: enabled, aRoutes: [], bRoutes: [] };
}

/** The lanes grouped by their site-A network, in the order they were listed. */
export function groupLanes(lanes: TrafficLane[]): Array<{ a: string; lanes: TrafficLane[]; on: number }> {
  const groups = new Map<string, TrafficLane[]>();
  for (const lane of lanes) {
    const group = groups.get(lane.a);
    if (group) group.push(lane);
    else groups.set(lane.a, [lane]);
  }
  return [...groups.entries()].map(([a, members]) => ({
    a,
    lanes: members,
    on: members.filter((lane) => lane.enabled).length,
  }));
}

/**
 * The disabled-path map after a whole site-A network is toggled: a group
 * that is fully on is switched off; anything else is switched ON, so a partly
 * disabled group resolves toward carrying traffic rather than dropping it.
 */
export function toggleLaneGroup(
  disabledPaths: Record<string, boolean>,
  lanes: TrafficLane[],
): Record<string, boolean> {
  const keyed = lanes.filter((lane) => lane.key);
  const allOn = keyed.length > 0 && keyed.every((lane) => lane.enabled);
  const next = { ...disabledPaths };
  for (const lane of keyed) {
    if (allOn) next[lane.key] = true;
    else delete next[lane.key];
  }
  return next;
}

/**
 * The findings that name a subnet, keyed "<end>:<subnet>" (end 0 = A).
 *
 * The server puts the subnet a finding is about in `subject`, which is what
 * lets a finding be shown ON the path it affects instead of only in a list.
 */
export function laneFlags(findings: Finding[] | null | undefined): Record<string, Finding> {
  const out: Record<string, Finding> = {};
  for (const finding of findings ?? []) {
    if (finding.severity !== 'block' && finding.severity !== 'warn') continue;
    if (!finding.subject || findingScope(finding) === 'tunnel') continue;
    const key = `${finding.end}:${finding.subject}`;
    // A blocking finding outranks a warning on the same subnet.
    if (!out[key] || finding.severity === 'block') out[key] = finding;
  }
  return out;
}

/** The finding on one lane: about its A network on end A, or its B network on end B. */
export function laneFlagFor(
  flags: Record<string, Finding>,
  lane: Pick<TrafficLane, 'a' | 'b'>,
): Finding | null {
  return flags[`0:${lane.a}`] ?? flags[`1:${lane.b}`] ?? null;
}

/**
 * The cipher suites both ends support, for the "Both ends support: …" note.
 * Empty lists are left out; an empty result means the capabilities have not
 * loaded (or the pair shares nothing, which the server reports itself).
 */
export function capabilitySummary(allowed: {
  ike_versions?: string[] | null;
  modes?: string[] | null;
  encryption?: string[] | null;
  dh_groups?: string[] | null;
} | null | undefined): string {
  if (!allowed) return '';
  const parts = [
    (allowed.ike_versions ?? []).join(' / '),
    (allowed.modes ?? []).join(' / '),
    (allowed.encryption ?? []).join(', '),
    (allowed.dh_groups ?? []).length > 0 ? `DH ${(allowed.dh_groups ?? []).join(', ')}` : '',
  ].filter(Boolean);
  return parts.join(' · ');
}

// ---------------------------------------------------------------------------
// Findings on the field they are about
// ---------------------------------------------------------------------------

/** The fields of one end a finding can be shown on. */
export type EndSlot = 'peer' | 'egress' | 'inside' | 'id' | 'subnets' | 'gateway';

/**
 * The field each finding code is about, as the classic wizard's ANCHOR map
 * had it (cmd/api/static/js/admin-ipsec.js), from the codes the server emits
 * (internal/ipsec/validation.go). Two end-scoped subnet codes the server
 * gained since are added. A code that is not here stays in the end's (or the
 * tunnel's) own list - a finding is never lost.
 */
const FINDING_SLOT: Record<string, EndSlot | 'psk'> = {
  lan_missing: 'inside',
  lan_subnet_mismatch: 'inside',
  egress_missing: 'egress',
  peer_ip_invalid: 'peer',
  peer_unroutable: 'peer',
  peer_private: 'peer',
  id_missing: 'id',
  id_too_long: 'id',
  id_fqdn_is_ip: 'id',
  id_fqdn_is_range: 'id',
  id_fqdn_charset: 'id',
  id_ip_invalid: 'id',
  subnet_invalid: 'subnets',
  too_many_subnets: 'subnets',
  selectors_missing: 'subnets',
  default_route_over_vti: 'subnets',
  self_lockout: 'subnets',
  subnet_duplicate_within_end: 'subnets',
  subnet_all_paths_disabled: 'subnets',
  gateway_invalid: 'gateway',
  psk_invalid: 'psk',
};

/**
 * The field a finding belongs on, or null when it has none.
 *
 * `reserved_token` is raised for the PSK (tunnel-wide) AND for an identity
 * (one end): the same code on two fields, told apart by whether the finding
 * names an end. Every other end field needs an end; the PSK is the tunnel's.
 */
export function findingSlot(finding: Finding): EndSlot | 'psk' | null {
  const onEnd = findingScope(finding) !== 'tunnel';
  if (finding.code === 'reserved_token') return onEnd ? 'id' : 'psk';
  const slot = FINDING_SLOT[finding.code];
  if (!slot) return null;
  if (slot === 'psk') return 'psk';
  return onEnd ? slot : null;
}

export interface EndFindings {
  /** The findings shown on one field. */
  fields: Partial<Record<EndSlot, Finding[]>>;
  /** The findings about this end that belong to no one field. */
  other: Finding[];
}

export interface AnchoredFindings {
  ends: [EndFindings, EndFindings];
  /** Shown on the pre-shared key field. */
  psk: Finding[];
  /** Tunnel-wide findings that belong to no field (crypto, mode, overlap). */
  tunnel: Finding[];
}

/** Every blocking or warning finding, on the field it is about. */
export function anchorFindings(findings: Finding[] | null | undefined): AnchoredFindings {
  const out: AnchoredFindings = {
    ends: [
      { fields: {}, other: [] },
      { fields: {}, other: [] },
    ],
    psk: [],
    tunnel: [],
  };
  for (const finding of findings ?? []) {
    if (finding.severity !== 'block' && finding.severity !== 'warn') continue;
    const scope = findingScope(finding);
    const slot = findingSlot(finding);
    if (slot === 'psk') {
      out.psk.push(finding);
      continue;
    }
    if (scope === 'tunnel') {
      out.tunnel.push(finding);
      continue;
    }
    const end = out.ends[scope === 'A' ? 0 : 1];
    if (slot) (end.fields[slot] ??= []).push(finding);
    else end.other.push(finding);
  }
  return out;
}

/** The worst severity in a list: a block outranks a warning. */
export function worstSeverity(
  findings: Array<Pick<Finding, 'severity'>> | null | undefined,
): 'block' | 'warn' | null {
  let worst: 'block' | 'warn' | null = null;
  for (const finding of findings ?? []) {
    if (finding.severity === 'block') return 'block';
    if (finding.severity === 'warn') worst = 'warn';
  }
  return worst;
}

/** A tab's badge: how many findings it holds and whether one of them blocks. */
export interface PhaseBadge {
  count: number;
  tone: 'block' | 'warn';
}

/**
 * The Design tab's badge: every blocking or warning finding, since each is
 * shown on that tab (on its field, on its end, or on the tunnel card).
 */
export function designBadge(findings: Finding[] | null | undefined): PhaseBadge | null {
  const shown = (findings ?? []).filter((f) => f.severity === 'block' || f.severity === 'warn');
  const tone = worstSeverity(shown);
  return tone ? { count: shown.length, tone } : null;
}

/**
 * The Paths tab's badge: the paths a finding is drawn on. Route-based draws
 * no per-path rows, so it gets none - a badge there would send the operator
 * to a screen with nothing on it. A blocking path badge is red, not amber:
 * `default_route_over_vti` blocks, and the Design tab shows it red.
 */
export function pathsBadge(matrix: TrafficMatrix, flags: Record<string, Finding>): PhaseBadge | null {
  if (matrix.routed) return null;
  const flagged = matrix.lanes
    .map((lane) => laneFlagFor(flags, lane))
    .filter((flag): flag is Finding => flag !== null);
  const tone = worstSeverity(flagged);
  return tone ? { count: flagged.length, tone } : null;
}

// ---------------------------------------------------------------------------
// A list of the device's own values, or a value of the operator's
// ---------------------------------------------------------------------------

/** The select value of the "Custom…" entry. */
export const CUSTOM_CHOICE = '__custom__';

/**
 * Which entry of a "detected values + Custom…" select shows a value.
 *
 * - a value the device reported is selected as itself;
 * - any other value - a stored one the device no longer reports, a NAT
 *   address, an interface not yet polled - shows as "Custom…" with the value
 *   in the text field, so it is kept, never dropped or replaced;
 * - nothing chosen shows "— select —", or "Custom…" straight away when the
 *   device reported nothing to choose from;
 * - `customOpen` is the operator's own pick of "Custom…": it holds even when
 *   the typed text happens to match a listed value, so the field does not
 *   jump away while it is being typed in.
 */
export function selectChoice(
  value: string,
  options: readonly string[],
  customOpen: boolean,
): string {
  if (customOpen) return CUSTOM_CHOICE;
  if (value === '') return options.length === 0 ? CUSTOM_CHOICE : '';
  return options.includes(value) ? value : CUSTOM_CHOICE;
}

// ---------------------------------------------------------------------------
// The link diagram
// ---------------------------------------------------------------------------

export interface LinkNodeModel {
  vendor: string;
  name: string;
  /** The peer address, or what stands in for it. */
  address: string;
  /** "out via wan1", "behind NAT · dials out". */
  meta: string[];
}

/**
 * One end's card on the wizard's link diagram (V1's `nodeHtml`): the vendor,
 * the device, the address it is reached on and how it leaves.
 */
export function linkNode(
  end: { peerIp: string; egressIface: string; dynamic: boolean; vendor?: string },
  device: { name?: string; vendor?: string } | null | undefined,
): LinkNodeModel {
  const meta: string[] = [];
  const egress = end.egressIface.trim();
  if (egress) meta.push(`out via ${egress}`);
  if (end.dynamic) meta.push('behind NAT · dials out');
  const address = end.peerIp.trim();
  return {
    vendor: device?.vendor || end.vendor || 'unknown vendor',
    name: device?.name || 'unnamed device',
    address: address || (end.dynamic ? 'no fixed address' : '—'),
    meta,
  };
}

/** The label over the link: "ikev2 · route-based". */
export function linkSpanLabel(ikeVersion: string | null | undefined, mode: string): string {
  return `${ikeVersion || 'ikev2'} · ${mode === 'route-based' ? 'route-based' : 'policy-based'}`;
}

/** A phase badge in words, for a screen reader and the tooltip. */
export function phaseBadgeLabel(badge: PhaseBadge, noun: string): string {
  const plural = badge.count === 1 ? noun : `${noun}s`;
  return `${badge.count} ${plural}, ${badge.tone === 'block' ? 'at least one blocking' : 'warnings only'}`;
}
