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
