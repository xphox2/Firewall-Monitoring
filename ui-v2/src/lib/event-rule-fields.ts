/**
 * The event-rule builder's field suggestions, vendors and preview limits.
 *
 * The field hints are PER SOURCE, exactly as V1 had them (the seven datalists
 * in web/admin/admin.html:3641-3668): a syslog rule matches the vendor's own
 * field names (FortiGate/OPNsense call the addresses `srcip`/`dstip`, not
 * `src_ip`/`dst_ip`), while a state rule matches `interface_name` /
 * `tunnel_name` and a trap rule matches `trap_type`. One generic list gave
 * operators field names that never matched anything.
 */

/** The syslog fields V1 offered, plus the canonical `event.*` names. */
export const SYSLOG_FIELD_HINTS = [
  'subtype',
  'level',
  'logid',
  'logdesc',
  'action',
  'srcintf',
  'dstintf',
  'srcip',
  'dstip',
  'srcport',
  'dstport',
  'user',
  'service',
  'severity',
  'facility',
  'app_name',
  'message',
  // The canonical fields every vendor's normalizer fills (internal/normalize):
  // the same names for a FortiGate deny and a pf block.
  'event.class',
  'event.activity',
  'event.action',
  'event.src_ip',
  'event.dst_ip',
  'event.src_port',
  'event.dst_port',
  'event.proto',
  'event.rule_key',
  'event.rule_name',
  'event.ruleset',
  'event.user',
  'event.app',
  'event.sig_id',
  'event.sig_name',
  'event.severity',
  'event.admin_user',
  'event.tunnel_name',
  'event.config_path',
  'event.url_host',
  'event.dns_qname',
];

export const STATE_FIELD_HINTS = [
  'event_type',
  'interface_name',
  'tunnel_name',
  'admin_status',
  'vendor',
  'device_id',
];

export const METRIC_FIELD_HINTS = ['event_type', 'metric', 'vendor', 'device_id'];

export const SPIKE_FIELD_HINTS = ['event_type', 'interface_name', 'vendor', 'device_id'];

export const TRAP_FIELD_HINTS = ['trap_type', 'vendor', 'source_ip', 'severity'];

export const FLOW_SECURITY_FIELD_HINTS = [
  'source_ip',
  'detector',
  'severity',
  'event_type',
  'device_id',
  'site_id',
  'dst_ip',
  'dst_port',
  'protocol',
];

export const DEVICE_FIELD_HINTS = [
  'event_type',
  'device_id',
  'site_id',
  'severity',
  'interface_name',
  'probe_id',
  'probe_name',
  'method',
  'changed_by',
  'impact',
  'fingerprint',
  'detail',
];

/** The hints for a source, falling back to the syslog list. */
export function fieldHintsForSource(source: string): string[] {
  switch (source) {
    case 'state':
      return STATE_FIELD_HINTS;
    case 'metric':
      return METRIC_FIELD_HINTS;
    case 'spike':
      return SPIKE_FIELD_HINTS;
    case 'trap':
      return TRAP_FIELD_HINTS;
    case 'flow_security':
      return FLOW_SECURITY_FIELD_HINTS;
    case 'device':
      return DEVICE_FIELD_HINTS;
    default:
      return SYSLOG_FIELD_HINTS;
  }
}

/**
 * The vendor scope options.
 *
 * The set is the server's `validVendors` allow-list
 * (internal/api/handlers/handlers.go) — a vendor outside it is a 400 on save,
 * so firewalla, unifi and meraki belong here even though V2 never offered
 * them.
 */
export const VENDOR_OPTIONS: Array<[string, string]> = [
  ['', 'Any vendor'],
  ['fortigate', 'FortiGate'],
  ['opnsense', 'OPNsense'],
  ['pfsense', 'pfSense'],
  ['paloalto', 'Palo Alto'],
  ['cisco_asa', 'Cisco ASA'],
  ['sonicwall', 'SonicWall'],
  ['firewalla', 'Firewalla'],
  ['unifi', 'UniFi'],
  ['meraki', 'Meraki'],
  ['generic', 'Generic'],
];

/**
 * The sources that match LIVE events, not stored logs.
 *
 * The tester scans stored syslog (POST /admin/api/event-rules/test reads the
 * recent syslog table), so previewing a state/metric/spike/trap/sFlow/device
 * rule reports a count of messages the rule would never have been evaluated
 * against — a misleading number. V1 hid the preview for these sources and
 * said why.
 */
export const LIVE_ONLY_SOURCES = [
  'state',
  'metric',
  'spike',
  'trap',
  'flow_security',
  'device',
];

export function isLiveOnlySource(source: string): boolean {
  return LIVE_ONLY_SOURCES.includes(source);
}

/** Why there is nothing to preview for a source, or null when there is. */
export function previewUnavailableNote(source: string): string | null {
  switch (source) {
    case 'state':
      return 'State rules match live device up/down events, not stored logs, so there is nothing to preview here. Scope the rule with conditions on event_type (interface_down / vpn_tunnel_down), interface_name, tunnel_name, or vendor.';
    case 'metric':
      return 'Metric rules evaluate live device telemetry, not stored logs, so there is nothing to preview here. Scope the rule with conditions on event_type (cpu_high / memory_high / disk_high / sessions_high), metric, or vendor.';
    case 'spike':
      return 'Spike rules evaluate live interface throughput vs a seasonal baseline, not stored logs, so there is nothing to preview here. Scope the rule with conditions on event_type (traffic_spike), interface_name, or vendor.';
    case 'trap':
      return 'Trap rules match live SNMP traps (any trap type), not stored logs, so there is nothing to preview here. Scope the rule with conditions on trap_type (e.g. HA_MEMBER_DOWN, LINK_DOWN, or any vendor trap type), vendor, or source_ip.';
    case 'flow_security':
      return 'sFlow detection rules match live detections — security (port scans, threat-intel hits, exfil, C2, DDoS), policy (cleartext, denied_then_allowed, unexpected_egress) and operational (capacity, sampling_backoff) — not stored logs, so there is nothing to preview here. Scope with conditions on source_ip (the subject: attacker, or victim for DDoS/deny-storm victims), detector, event_type (security_event / policy_event / operational_event), dst_ip / dst_port / protocol, or severity.';
    case 'device':
      return 'Device health rules match live device/probe events (offline, stale telemetry, interface errors, config changes, SSH host-key changes, probe data lag/truncation), not stored logs, so there is nothing to preview here. Scope with conditions on event_type (device_offline, telemetry_stale, interface_errors, config_change, ssh_host_key_changed, probe_data_lag, probe_data_truncated), interface_name, probe_id, method / changed_by (config changes), or fingerprint.';
    default:
      return null;
  }
}

/**
 * How many messages the preview scans.
 *
 * The server clamps the limit to [1, 5000] and only reads the last 24 h
 * (database.RecentSyslogForTest), so asking for the cap is what V1 did.
 */
export const RULE_PREVIEW_LIMIT = 5000;

/** How many sample matches the preview shows. */
export const RULE_PREVIEW_SAMPLE_LIMIT = 20;
