package models

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// AlertType is the typed enum of alert categories raised by the AlertManager.
// It is a named string so a typo in a switch arm or assignment is a compile
// error. Wire/DB encoding is identical to a plain string (JSON + GORM scan the
// underlying value), so persisted rows and API payloads are unchanged.
type AlertType string

const (
	AlertTypeCPUHigh    AlertType = "CPU_HIGH"
	AlertTypeMemoryHigh AlertType = "MEMORY_HIGH"
	AlertTypeDiskHigh   AlertType = "DISK_HIGH"
	// SERVER_DISK_HIGH is the fwmon server's OWN volume, not a monitored
	// device's. DISK_HIGH is keyed on a device id and can never cover it.
	AlertTypeServerDiskHigh AlertType = "SERVER_DISK_HIGH"
	// AlertTypeFlowSummaryStalled: a tier of the flow summary (the pre-aggregate
	// behind the Flows page's long windows) has had no successful pass for the
	// configured time. Raised by the server about itself, one per tier.
	AlertTypeFlowSummaryStalled AlertType = "FLOW_SUMMARY_STALLED"
	AlertTypeSessionsHigh       AlertType = "SESSIONS_HIGH"
	AlertTypeDeviceOffline      AlertType = "DEVICE_OFFLINE"
	AlertTypeInterfaceDown      AlertType = "INTERFACE_DOWN"
	AlertTypeInterfaceErrors    AlertType = "INTERFACE_ERRORS"
	AlertTypeVPNTunnelDown      AlertType = "VPN_TUNNEL_DOWN"
	AlertTypeConfigChange       AlertType = "CONFIG_CHANGE"
	AlertTypeSSHHostKeyChanged  AlertType = "SSH_HOST_KEY_CHANGED"
	AlertTypeTrafficSpike       AlertType = "TRAFFIC_SPIKE"
	AlertTypeProbeDataLag       AlertType = "PROBE_DATA_LAG"
	AlertTypeProbeDataTruncated AlertType = "PROBE_DATA_TRUNCATED"
	// AlertTypeTelemetryStale (v0.11.101): a device the collector still reaches
	// (ping keeps last_polled fresh, so no DEVICE_OFFLINE) whose polled
	// SNMP/SSH telemetry stopped arriving — the degraded-collection state that
	// went silent once the freshness gate learned to skip stale rows.
	AlertTypeTelemetryStale  AlertType = "TELEMETRY_STALE"
	AlertTypeLinkDown        AlertType = "LINK_DOWN" // generic SNMP linkDown trap
	AlertTypeHAHeartbeatFail AlertType = "HA_HEARTBEAT_FAIL"
	AlertTypeHAMemberDown    AlertType = "HA_MEMBER_DOWN"
	AlertTypeHAMemberUp      AlertType = "HA_MEMBER_UP"
	AlertTypeHAStateChange   AlertType = "HA_STATE_CHANGE"
	AlertTypeHASwitch        AlertType = "HA_SWITCH"
	AlertTypeSyslogEmergency AlertType = "SYSLOG_EMERGENCY"
	AlertTypeSyslogCritical  AlertType = "SYSLOG_CRITICAL"
	AlertTypeSyslogAlert     AlertType = "SYSLOG_ALERT"
	AlertTypeSFlowAgentDrops AlertType = "SFLOW_AGENT_DROPS"
	// sFlow detection-engine alert types (internal/detect, migration v13). The
	// AlertType is always "SFLOW_" + the uppercased detector name; these consts
	// document the set and back defaultSeverityForType / policy rules.
	AlertTypeSFlowCleartext        AlertType = "SFLOW_CLEARTEXT"
	AlertTypeSFlowUnexpectedEgress AlertType = "SFLOW_UNEXPECTED_EGRESS"
	AlertTypeSFlowSamplingBackoff  AlertType = "SFLOW_SAMPLING_BACKOFF"
	AlertTypeSFlowCapacity         AlertType = "SFLOW_CAPACITY"
	// AlertTypeSFlowSecurity is the CONSOLIDATED security sFlow alert (v0.11.39):
	// the security detectors (port_scan, threat_intel, data_exfil, super_spreader,
	// c2_beacon) collapse per-source into this single type so one event is one
	// alert. Tunable in alert policies like any other type.
	AlertTypeSFlowSecurity AlertType = "SFLOW_SECURITY"
	// AlertTypeSFlowSecurityDigest is the cross-source STORM rollup (v0.11.46):
	// when a detector flags >= the storm threshold distinct sources in one cycle
	// (botnet scan / known-bad ASN) they collapse into ONE digest per (site,
	// detector) instead of N per-source alerts.
	AlertTypeSFlowSecurityDigest AlertType = "SFLOW_SECURITY_DIGEST"
	// Tranche 4 Phase 1 (v0.11.103): victim-keyed DDoS detections route down
	// the per-detection alert path (not the per-source SFLOW_SECURITY
	// consolidation — their subject is the VICTIM, not an offending source);
	// SFLOW_SAMPLING_RATE_CHANGE guards the pre-multiplied-bytes contract.
	AlertTypeSFlowDDoSVolumetric     AlertType = "SFLOW_DDOS_VOLUMETRIC"
	AlertTypeSFlowDDoSPrefix         AlertType = "SFLOW_DDOS_PREFIX"
	AlertTypeSFlowSamplingRateChange AlertType = "SFLOW_SAMPLING_RATE_CHANGE"
	// Tranche 4 Phase 2 (v0.11.107): deny detectors sourced from FortiGate
	// syslog action="deny" logs (projected into denied_events), NOT NetFlow —
	// FortiOS never exports blocked sessions via NetFlow. The SFLOW_ prefix is a
	// detect-engine namespace label (defaultCooldownForType keys off it), not a
	// transport claim. deny_storm (src-keyed) folds into SFLOW_SECURITY;
	// SFLOW_DENY_STORM_VICTIM (victim-keyed) and SFLOW_DENIED_THEN_ALLOWED
	// (policy) emit their own type. SFLOW_DENY_STORM is documented here for
	// completeness but is never emitted independently.
	AlertTypeSFlowDenyStorm         AlertType = "SFLOW_DENY_STORM"
	AlertTypeSFlowDenyStormVictim   AlertType = "SFLOW_DENY_STORM_VICTIM"
	AlertTypeSFlowDeniedThenAllowed AlertType = "SFLOW_DENIED_THEN_ALLOWED"
	AlertTypeTestAlert              AlertType = "TEST_ALERT"
	// Default alert types emitted by custom EventRules (migration v35). A rule
	// may override alert_type to any value; these are the defaults so an operator
	// rule that doesn't reuse an existing type still folds/filters coherently.
	// The legacy-replacement seed rules instead emit the ORIGINAL SYSLOG_* types
	// so existing per-type policy config keeps applying (see EnsureDefaultRules).
	AlertTypeLogRuleMatch  AlertType = "LOG_RULE_MATCH"
	AlertTypeFlowRuleMatch AlertType = "FLOW_RULE_MATCH"
)

// The raw archive's alerts (archive plan PR 8; internal/archive/status),
// device-less like SERVER_DISK_HIGH: a stream's verified archive lags, a chunk
// is parked in needs_attention, a closed month stays unsealed, the retention
// gate holds raw rows past their window while the database volume grows, or
// the next chunk's export has waited for hours (an open writer), or the
// retention gate cannot read the archive's stream switches.
const (
	AlertTypeArchiveLag            AlertType = "ARCHIVE_LAG"
	AlertTypeArchiveNeedsAttention AlertType = "ARCHIVE_NEEDS_ATTENTION"
	AlertTypeArchiveSealOverdue    AlertType = "ARCHIVE_SEAL_OVERDUE"
	AlertTypeRetentionHeld         AlertType = "RETENTION_HELD"
	AlertTypeArchiveUnsettledLong  AlertType = "ARCHIVE_UNSETTLED_LONG"
	AlertTypeArchiveGateUnreadable AlertType = "ARCHIVE_GATE_UNREADABLE"
)

// Severity is the typed enum of alert severities. Underlying values match the
// historical strings ("info" | "warning" | "critical"); arbitrary strings
// remain representable via conversion so no value is lost on scan.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// CommandType is the typed enum of IRC bot command kinds.
type CommandType string

const (
	CommandTypeStatic CommandType = "static"
	CommandTypeStatus CommandType = "status"
	CommandTypeStats  CommandType = "stats"
	CommandTypeCustom CommandType = "custom"
	CommandTypeHelp   CommandType = "help"
)

type SystemStatus struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	Timestamp    time.Time `json:"timestamp" gorm:"index:idx_sysstatus_device_ts,priority:2"`
	DeviceID     uint      `json:"device_id" gorm:"index;index:idx_sysstatus_device_ts,priority:1"`
	Hostname     string    `json:"hostname"`
	Version      string    `json:"version"`
	CPUUsage     float64   `json:"cpu_usage"`
	MemoryUsage  float64   `json:"memory_usage"`
	MemoryTotal  uint64    `json:"memory_total"`
	DiskUsage    float64   `json:"disk_usage"`
	DiskTotal    uint64    `json:"disk_total"`
	SessionCount int       `json:"session_count"`
	Uptime       uint64    `json:"uptime"`
	// Extended session/memory/signature telemetry
	SessionRate1  int    `json:"session_rate_1"`
	SessionRate10 int    `json:"session_rate_10"`
	SessionRate30 int    `json:"session_rate_30"`
	SessionRate60 int    `json:"session_rate_60"`
	SessionCount6 int    `json:"session_count_6"`
	LowMemUsage   int    `json:"low_mem_usage"`
	LowMemCap     int    `json:"low_mem_cap"`
	AVVersion     string `json:"av_version"`
	IPSVersion    string `json:"ips_version" gorm:"column:ip_s_version"` // AUDIT-281: pin the existing GORM-mangled column name (prod already created it); do NOT rename.
	SSLVPNUsers   int    `json:"sslvpn_users"`
	SSLVPNTunnels int    `json:"sslvpn_tunnels"`
	// Network throughput (kbps) from SSH performance status
	NetworkInKbps  float64 `json:"network_in_kbps"`
	NetworkOutKbps float64 `json:"network_out_kbps"`
	// CPU breakdown from SSH performance status
	CPUUser    float64 `json:"cpu_user"`
	CPUSystem  float64 `json:"cpu_system"`
	CPUNice    float64 `json:"cpu_nice"`
	CPUIdle    float64 `json:"cpu_idle"`
	CPUIowait  float64 `json:"cpu_iowait"`
	CPUIrq     float64 `json:"cpu_irq"`
	CPUSoftirq float64 `json:"cpu_softirq"`
	// Memory breakdown
	MemoryFree     uint64 `json:"memory_free"`
	MemoryFreeable uint64 `json:"memory_freeable"`
	// Source identifies which collector writer produced this row (AUDIT AL-M2):
	// SystemStatusSourceSNMP for a full SNMP poll (authoritative session count) vs
	// SystemStatusSourceSSHPerf for the FortiGate SSH `diagnose sys performance`
	// freshness row. Empty = legacy/unknown (pre-Source collector). Used so a
	// session_count of 0 is trusted as "idle" only from an SNMP row, never from a
	// supplementary/partial one. Empty column added by migration v52.
	Source string `json:"source" gorm:"column:source;size:16"`
}

// system_status writer sources (AUDIT AL-M2). Stamped by the collector per writer.
const (
	SystemStatusSourceSNMP    = "snmp"     // full SNMP poll — authoritative session count
	SystemStatusSourceSSHPerf = "ssh-perf" // FortiGate SSH diagnose sys performance freshness row
)

type InterfaceStats struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	Timestamp   time.Time `json:"timestamp" gorm:"index:idx_iface_device_ts,priority:2;index:idx_iface_device_idx_ts,priority:3"`
	DeviceID    uint      `json:"device_id" gorm:"index;index:idx_iface_device_ts,priority:1;index:idx_iface_device_idx_ts,priority:1"`
	Name        string    `json:"name"`
	Index       int       `json:"index" gorm:"index:idx_iface_device_idx_ts,priority:2"`
	Type        int       `json:"type"`
	Speed       uint64    `json:"speed"`
	Status      string    `json:"status"`
	InBytes     uint64    `json:"in_bytes"`
	InPackets   uint64    `json:"in_packets"`
	InErrors    uint64    `json:"in_errors"`
	InDiscards  uint64    `json:"in_discards"`
	OutBytes    uint64    `json:"out_bytes"`
	OutPackets  uint64    `json:"out_packets"`
	OutErrors   uint64    `json:"out_errors"`
	OutDiscards uint64    `json:"out_discards"`
	AdminStatus string    `json:"admin_status"`
	Description string    `json:"description"`
	Alias       string    `json:"alias"`
	MTU         int       `json:"mtu"`
	MACAddress  string    `json:"mac_address"`
	TypeName    string    `json:"type_name"`
	HighSpeed   uint64    `json:"high_speed"`
	VLANID      int       `json:"vlan_id"`
}

type VPNStatus struct {
	ID            uint      `json:"id" gorm:"primaryKey"`
	Timestamp     time.Time `json:"timestamp" gorm:"index;index:idx_vpn_device_ts,priority:2"`
	DeviceID      uint      `json:"device_id" gorm:"index;index:idx_vpn_device_ts,priority:1"`
	TunnelName    string    `json:"tunnel_name"`
	TunnelType    string    `json:"tunnel_type"`
	RemoteIP      string    `json:"remote_ip"`
	Status        string    `json:"status"`
	BytesIn       uint64    `json:"bytes_in"`
	BytesOut      uint64    `json:"bytes_out"`
	PacketsIn     uint64    `json:"packets_in"`
	PacketsOut    uint64    `json:"packets_out"`
	State         string    `json:"state"`
	Phase1Name    string    `json:"phase1_name"`
	LocalSubnet   string    `json:"local_subnet"`
	RemoteSubnet  string    `json:"remote_subnet"`
	TunnelUptime  uint64    `json:"tunnel_uptime"`
	InterfaceName string    `json:"interface_name"`
	Mode          string    `json:"mode"`
	// Source names the collector writer that produced the row: "snmp" (the
	// ~60s poll) or "ssh_config" (the FortiGate config read). Empty for rows
	// from collectors before relay schema v7 and for server-side writers
	// (OPNsense telemetry). Only a sourced row can be dropped by a VPN
	// inventory, which lists exactly one writer's tunnels (migration v85).
	Source string `json:"source" gorm:"size:16;not null;default:''"`
	// LastUpAt — most recent timestamp at which this tunnel reported
	// `status='up'` for this device. Computed (not stored) by
	// GetLatestVPNStatuses (v0.10.217, bundle D4) by scanning historical
	// rows. Nil when no historical 'up' is known. Lets the UI render
	// "last seen up 2h ago" for tunnels currently down.
	LastUpAt *time.Time `json:"last_up_at,omitempty" gorm:"-"`
	// TunnelGroup is the LOGICAL tunnel this row belongs to — computed, never
	// stored. One tunnel is reported as several rows by several writers with
	// unrelated names: a FortiGate's SSH row carries the provisioned name but no
	// counters, while its SNMP sibling carries the counters under a synthesized
	// "dialup-<peer-ip>" name with an EMPTY phase1_name. Grouping on any single
	// existing field therefore cannot unite them, which is why the UI drew one
	// chart per row — including permanently blank ones.
	//
	// Populated by GetLatestVPNStatuses from the provisioned-tunnel record
	// (name match, else subnet match), falling back to Phase1Name then
	// TunnelName so every row always has a group.
	//
	// It is a human-meaningful LABEL, not a globally unique key: consumers must
	// group by (DeviceID, TunnelGroup). That is required regardless, because the
	// two ENDS of one tunnel report the same traffic from their own side — a
	// chart summing across devices would double every byte.
	TunnelGroup string `json:"tunnel_group,omitempty" gorm:"-"`
	// RemoteDeviceID — resolved peer device id when GetLatestVPNStatuses
	// is able to match this tunnel to a peer's VPN snapshot by RemoteIP
	// (v0.10.218, bundle G3). Lets the frontend link the remote_ip cell
	// to the peer's /admin/devices/:id page when known. Nil when no peer
	// match exists (typical for tunnels to non-monitored remote sites).
	RemoteDeviceID *uint `json:"remote_device_id,omitempty" gorm:"-"`
	// SubnetsInferred says at least one of LocalSubnet/RemoteSubnet was copied
	// from a PEER device's row rather than reported by this one. Computed, never
	// stored.
	//
	// Two cross-fills populate empty selectors from the other end
	// (GetLatestVPNStatuses and GetConnectionDetail) so that a device which
	// reports no selectors — an SNMP-restricted FortiGate, an ADVPN hub — still
	// renders a usable row. That is a reasonable display aid and a terrible
	// basis for agreement: a row filled FROM a peer will always "match" that
	// same peer, so any "both ends agree" signal computed over cross-filled rows
	// asserts mutual observation when only one device observed anything.
	//
	// One flag rather than one per side is deliberate. Both cross-fills touch
	// only the field that is empty, so a row can legitimately carry one reported
	// and one borrowed selector — but an agreement test needs BOTH fields, so
	// either one being borrowed already makes the comparison circular. Per-side
	// provenance would buy nothing a consumer could act on.
	SubnetsInferred bool `json:"subnets_inferred,omitempty" gorm:"-"`
	// StatusInferred says Status was NOT observed on this row: it is a
	// provisioned dial-up phase1's config row that took the "up" of a fresh
	// connected dial-up instance of the same tunnel on the same device
	// (database.attachDialupInstanceState). Computed, never stored.
	//
	// The status itself is meant to be shown — that is the fix for the gray
	// config row beside the green instance. What it must NOT do is turn the
	// row's 0/0 counters into an observation: a config row counts nothing, so
	// a counter cell keyed on "an up row reporting zero is a real zero" would
	// print "0 B" for a tunnel whose traffic lives on the instance row.
	StatusInferred bool `json:"status_inferred,omitempty" gorm:"-"`
}

type HAStatus struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	Timestamp      time.Time `json:"timestamp" gorm:"index:idx_ha_device_ts,priority:2"`
	DeviceID       uint      `json:"device_id" gorm:"index;index:idx_ha_device_ts,priority:1"`
	SystemMode     string    `json:"system_mode"`
	GroupID        int       `json:"group_id"`
	GroupName      string    `json:"group_name"`
	MemberIndex    int       `json:"member_index"`
	MemberSerial   string    `json:"member_serial"`
	MemberHostname string    `json:"member_hostname"`
	CPUUsage       float64   `json:"cpu_usage"`
	MemoryUsage    float64   `json:"memory_usage"`
	NetworkUsage   int       `json:"network_usage"`
	SessionCount   int       `json:"session_count"`
	PacketCount    uint64    `json:"packet_count"`
	ByteCount      uint64    `json:"byte_count"`
	SyncStatus     string    `json:"sync_status"`
	MasterSerial   string    `json:"master_serial"`
}

type SecurityStats struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	Timestamp      time.Time `json:"timestamp" gorm:"index:idx_secstats_device_ts,priority:2"`
	DeviceID       uint      `json:"device_id" gorm:"index;index:idx_secstats_device_ts,priority:1"`
	AVDetected     uint64    `json:"av_detected"`
	AVBlocked      uint64    `json:"av_blocked"`
	AVHTTPDetected uint64    `json:"av_http_detected"`
	AVHTTPBlocked  uint64    `json:"av_http_blocked"`
	AVSMTPDetected uint64    `json:"av_smtp_detected"`
	AVSMTPBlocked  uint64    `json:"av_smtp_blocked"`
	IPSDetected    uint64    `json:"ips_detected"`
	IPSBlocked     uint64    `json:"ips_blocked"`
	IPSCritical    uint64    `json:"ips_critical"`
	IPSHigh        uint64    `json:"ips_high"`
	IPSMedium      uint64    `json:"ips_medium"`
	IPSLow         uint64    `json:"ips_low"`
	IPSInfo        uint64    `json:"ips_info"`
	WFHTTPBlocked  uint64    `json:"wf_http_blocked"`
	WFHTTPSBlocked uint64    `json:"wf_https_blocked" gorm:"column:wf_http_s_blocked"` // AUDIT-281: pin the existing GORM-mangled column name (prod already created it); do NOT rename.
	WFURLBlocked   uint64    `json:"wf_url_blocked"`
}

type SDWANHealth struct {
	ID         uint      `json:"id" gorm:"primaryKey"`
	Timestamp  time.Time `json:"timestamp" gorm:"index:idx_sdwan_device_ts,priority:2"`
	DeviceID   uint      `json:"device_id" gorm:"index;index:idx_sdwan_device_ts,priority:1"`
	Name       string    `json:"name"`
	Interface  string    `json:"interface"`
	State      string    `json:"state"`
	Latency    float64   `json:"latency"`
	PacketLoss float64   `json:"packet_loss"`
	PacketSend uint64    `json:"packet_send"`
	PacketRecv uint64    `json:"packet_recv"`
}

type LicenseInfo struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	Timestamp   time.Time `json:"timestamp" gorm:"index:idx_license_device_ts,priority:2"`
	DeviceID    uint      `json:"device_id" gorm:"index;index:idx_license_device_ts,priority:1"`
	Description string    `json:"description"`
	ExpiryDate  string    `json:"expiry_date"`
	Status      string    `json:"status"`
	Details     string    `json:"details"`
}

type HardwareSensor struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp" gorm:"index:idx_hwsensor_device_ts,priority:2"`
	DeviceID  uint      `json:"device_id" gorm:"index;index:idx_hwsensor_device_ts,priority:1"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Value     float64   `json:"value"`
	Status    string    `json:"status"`
	Unit      string    `json:"unit"`
}

type ProcessorStats struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp" gorm:"index:idx_proc_device_ts,priority:2"`
	DeviceID  uint      `json:"device_id" gorm:"index;index:idx_proc_device_ts,priority:1"`
	Index     int       `json:"index"`
	Usage     float64   `json:"usage"`
}

func (ProcessorStats) TableName() string { return "processor_stats" }

// DiskUsage is a per-filesystem usage snapshot (SNMP hrStorageTable). One row
// per mount per poll; the whole set shares a timestamp so latestSnapshotQuery
// returns them together.
type DiskUsage struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	Timestamp   time.Time `json:"timestamp" gorm:"index:idx_disk_device_ts,priority:2"`
	DeviceID    uint      `json:"device_id" gorm:"index;index:idx_disk_device_ts,priority:1"`
	Mount       string    `json:"mount"`
	TotalBytes  uint64    `json:"total_bytes"`
	UsedBytes   uint64    `json:"used_bytes"`
	UsedPercent float64   `json:"used_percent"`
}

func (DiskUsage) TableName() string { return "disk_usage" }

// LoadAverage is a single system load-average snapshot (UCD laLoad): one row per
// poll carrying the 1/5/15-minute figures.
type LoadAverage struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp" gorm:"index:idx_load_device_ts,priority:2"`
	DeviceID  uint      `json:"device_id" gorm:"index;index:idx_load_device_ts,priority:1"`
	Load1     float64   `json:"load1"`
	Load5     float64   `json:"load5"`
	Load15    float64   `json:"load15"`
}

func (LoadAverage) TableName() string { return "load_average" }

type TrapEvent struct {
	ID uint `json:"id" gorm:"primaryKey"`
	// Standalone index as well as the composite: idx_trap_device_ts leads on
	// device_id, so it cannot serve a fleet-wide `MAX(timestamp)` or a bare
	// time-window scan. SyslogMessage, FlowSample and PingResult all declare one;
	// trap_events was the outlier. See migration v57.
	Timestamp time.Time `json:"timestamp" gorm:"index;index:idx_trap_device_ts,priority:2"`
	DeviceID  uint      `json:"device_id" gorm:"index;index:idx_trap_device_ts,priority:1"`
	ProbeID   uint      `json:"probe_id" gorm:"index"`
	SourceIP  string    `json:"source_ip"`
	TrapOID   string    `json:"trap_oid" gorm:"column:trap_o_id"` // AUDIT-281: pin the existing GORM-mangled column name (prod already created it); do NOT rename.
	TrapType  string    `json:"trap_type"`
	Severity  string    `json:"severity" gorm:"index:idx_trap_severity"`
	Message   string    `json:"message"`
	Processed bool      `json:"processed"`
}

type Alert struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp" gorm:"index:idx_alert_device_ts,priority:2;index:idx_alert_unack,priority:3"`
	DeviceID  uint      `json:"device_id" gorm:"index;index:idx_alert_device_ts,priority:1"`
	// SiteID scopes an alert to a site WITHOUT a single device (v0.11.57): the
	// SFLOW_SECURITY_DIGEST storm rollup collapses many sources across a site and
	// carries DeviceID 0, so the transient SiteName can't be resolved via
	// DeviceID→site. Persisted here at creation so the alerts list/detail can name
	// the site. NULL for device-scoped alerts (their site comes from the device).
	// Migration v36.
	SiteID  *uint `json:"site_id,omitempty" gorm:"index"`
	ProbeID *uint `json:"probe_id" gorm:"index"`
	// IncidentID groups this alert under an open incident (F12): alerts fired
	// for a device while its DEVICE_OFFLINE incident is open attach here and
	// their individual notifications are muted — the incident is the story.
	IncidentID      *uint      `json:"incident_id" gorm:"index"`
	AlertType       AlertType  `json:"alert_type"`
	Severity        Severity   `json:"severity"`
	Message         string     `json:"message"`
	MetricName      string     `json:"metric_name"`
	Threshold       float64    `json:"threshold"`
	CurrentValue    float64    `json:"current_value"`
	Notified        bool       `json:"notified"`
	Acknowledged    bool       `json:"acknowledged" gorm:"index:idx_alert_ack;index:idx_alert_unack,priority:1"`
	AcknowledgedAt  *time.Time `json:"acknowledged_at"`
	ResolvedAt      *time.Time `json:"resolved_at"`
	Notes           string     `json:"notes"`
	PolicyID        *uint      `json:"policy_id" gorm:"index"`
	EscalationCount int        `json:"escalation_count" gorm:"default:0"`
	Suppressed      bool       `json:"suppressed" gorm:"default:false;index:idx_alert_unack,priority:2"`
	// Snooze controls (v0.10.218, bundle G2). An alert can be snoozed
	// for a duration without being acknowledged — distinct from
	// `Acknowledged` because snoozing is "ack temporarily, surface
	// again once the snooze expires". Implemented as a future
	// timestamp; alerts where SnoozedUntil > now are filtered out of
	// the default alerts list. SnoozedBy + SnoozedReason are audit-
	// only and never displayed to non-admin viewers.
	SnoozedUntil  *time.Time `json:"snoozed_until,omitempty" gorm:"index"`
	SnoozedBy     string     `json:"snoozed_by,omitempty"`
	SnoozedReason string     `json:"snoozed_reason,omitempty"`

	// SourceAddr is the attacking source IP for SFLOW_SECURITY alerts (persisted,
	// set at creation/escalation from the winner detection), so the "silence
	// source" action and the UI/notifications don't depend on a fragile detection
	// JOIN. NULL for non-flow alerts and for digests (many sources). Migration v33.
	SourceAddr string `json:"source_addr,omitempty" gorm:"column:source_addr;size:45"`

	// Transient (non-persisted) presentation fields, populated at read/notify
	// time so alerts identify themselves clearly (device NAME + site) and link to
	// a detail view. DeviceName/SiteName are resolved from DeviceID; DetailURL is
	// <PUBLIC_BASE_URL>/admin/v2/alerts?alert=<id> (empty when no base URL is configured).
	// EventKey is the consolidation key (e.g. "sflow_<src>") used by the
	// PagerDuty/Opsgenie dedup so a multi-detector event opens ONE incident.
	DeviceName string `json:"device_name,omitempty" gorm:"-"`
	SiteName   string `json:"site_name,omitempty" gorm:"-"`
	DetailURL  string `json:"detail_url,omitempty" gorm:"-"`
	EventKey   string `json:"-" gorm:"-"`
}

type AlertPolicy struct {
	ID            uint   `json:"id" gorm:"primaryKey"`
	Name          string `json:"name" gorm:"uniqueIndex;not null"`
	Description   string `json:"description"`
	IsDefault     bool   `json:"is_default" gorm:"default:false;index"`
	NotifyEmail   bool   `json:"notify_email" gorm:"default:false"`
	NotifySlack   bool   `json:"notify_slack" gorm:"default:false"`
	NotifyDiscord bool   `json:"notify_discord" gorm:"default:false"`
	NotifyWebhook bool   `json:"notify_webhook" gorm:"default:false"`
	// Incident channels (T2-5): credentials are global (settings/env);
	// these flags route a policy's alerts to them.
	NotifyPagerDuty   bool   `json:"notify_pagerduty" gorm:"default:false"`
	NotifyOpsgenie    bool   `json:"notify_opsgenie" gorm:"default:false"`
	NotifyTeams       bool   `json:"notify_teams" gorm:"default:false"`
	EmailRecipients   string `json:"email_recipients"`
	SlackWebhookURL   string `json:"slack_webhook_url"`
	DiscordWebhookURL string `json:"discord_webhook_url"`
	WebhookURL        string `json:"webhook_url"`
	CooldownMinutes   int    `json:"cooldown_minutes" gorm:"default:5"`
	EscalationEnabled bool   `json:"escalation_enabled" gorm:"default:false"`
	EscalationMinutes int    `json:"escalation_minutes" gorm:"default:30"`
	EscalationRepeat  int    `json:"escalation_repeat" gorm:"default:3"`
	// EscalationSteps (F19) is a JSON array of per-tier steps:
	// [{"after_minutes":5,"channels":["slack"],"recipients":"a@b"}, …].
	// Non-empty REPLACES the thin Minutes/Repeat model: step i fires once when
	// an alert stays unacknowledged past its after_minutes, to exactly its
	// channels/recipients. Empty = legacy behavior (existing policies
	// untouched). Validated on save via alerts.ParseEscalationSteps.
	EscalationSteps string      `json:"escalation_steps"`
	CreatedAt       time.Time   `json:"created_at"`
	UpdatedAt       time.Time   `json:"updated_at"`
	Rules           []AlertRule `json:"rules,omitempty" gorm:"foreignKey:PolicyID"`
}

func (AlertPolicy) TableName() string { return "alert_policies" }

type AlertRule struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	PolicyID  uint      `json:"policy_id" gorm:"uniqueIndex:idx_policy_alert_type,priority:1;not null"`
	AlertType AlertType `json:"alert_type" gorm:"uniqueIndex:idx_policy_alert_type,priority:2;not null"`
	Enabled   bool      `json:"enabled" gorm:"default:true"`
	Severity  Severity  `json:"severity"`
	Threshold float64   `json:"threshold"`
	// ClearThreshold is the recovery band (F14 hysteresis): once fired, the
	// alert only auto-resolves when the value drops BELOW this (must be lower
	// than Threshold to widen the band). 0 = disabled — recovery at Threshold,
	// exactly the pre-hysteresis behavior. Kills fire/recover flapping when a
	// metric hovers at the boundary.
	ClearThreshold float64 `json:"clear_threshold"`
	// Mode selects the firing model (F17): "static" (default; empty = static)
	// fires at Threshold; "zscore" fires when the value exceeds the device's
	// own trailing-24h baseline by ZScoreK standard deviations (generalizes
	// the traffic-spike detector to CPU/mem/disk/sessions). In zscore mode a
	// non-zero Threshold acts as a FLOOR — the value must beat both — so a
	// flat baseline can't make trivial values alert.
	Mode string `json:"mode" gorm:"default:static"`
	// ZScoreK is the deviation multiplier for zscore mode (0 = default 3.0).
	ZScoreK float64 `json:"zscore_k"`
	// StormSources is the per-policy cross-source digest threshold override for
	// the SFLOW_SECURITY_DIGEST rule (v0.11.46). NULLABLE *int on purpose (unlike
	// CooldownMinutes' plain int) because the semantics differ: nil = inherit the
	// global setting; a non-nil 0 = DISABLE the digest for this policy. A >0 guard
	// (as CooldownMinutes uses) would wrongly make 0 mean inherit.
	StormSources    *int      `json:"storm_sources" gorm:"column:storm_sources"`
	NotifyEmail     *bool     `json:"notify_email"`
	NotifySlack     *bool     `json:"notify_slack"`
	NotifyDiscord   *bool     `json:"notify_discord"`
	NotifyWebhook   *bool     `json:"notify_webhook"`
	CooldownMinutes *int      `json:"cooldown_minutes"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (AlertRule) TableName() string { return "alert_rules" }

// EventRule is a user-defined, vendor-aware alert/suppress rule that matches
// against extracted event fields (migration v35). Unlike AlertRule (per-policy,
// per-AlertType metric config), an EventRule matches structured content —
// FortiGate subtype/level/logid/action/…, or sFlow detection fields — so the
// NOC can alert on "this message but not that one" at the same severity, or
// suppress known noise. Evaluated by internal/alerts (the rule engine).
type EventRule struct {
	ID          uint   `json:"id" gorm:"primaryKey"`
	Name        string `json:"name" gorm:"not null"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled" gorm:"default:true;index"`
	// Priority orders evaluation (lower first); ties break by ID. First matching
	// suppress rule drops the event; first matching alert rule fires and stops.
	Priority int `json:"priority" gorm:"default:100;index"`
	// Source scopes the rule to an event stream: "syslog", "flow", "any", or a
	// telemetry source — "state" (interface/VPN/device up-down), and later
	// "metric"/"spike"/"trap". For telemetry sources the match expression scopes/
	// suppresses only (event_type, interface_name, tunnel_name, vendor …); the
	// per-source stateful evaluator decides firing + dampening.
	Source string `json:"source" gorm:"default:syslog;index"`
	// VendorScope limits a rule to one device vendor ("" = any). Lets FortiGate
	// field rules coexist with future OPNsense/pfSense rules.
	VendorScope string `json:"vendor_scope"`
	DeviceID    *uint  `json:"device_id" gorm:"index"`
	SiteID      *uint  `json:"site_id" gorm:"index"`
	// ProfileID is the owning EventRuleProfile (v48). 0 is a pinned sentinel for
	// the Default profile — loaders and the compiler map 0 → Default, which keeps
	// rows written by a pre-v48 binary during a rolling restart in the Default
	// layer instead of silently dropping them. Deliberately uint (not *uint) and
	// without a DB NOT NULL so SQLite never needs a table rebuild. DeviceID/
	// SiteID/VendorScope above narrow WITHIN a profile; ProfileID decides which
	// layer of the Default > Site > Device chain the rule evaluates in.
	ProfileID uint `json:"profile_id" gorm:"index;not null;default:0"`
	// MatchJSON is the serialized condition tree (AND/OR of field/op/value
	// predicates). Compiled + prefilter-derived once on cache load.
	MatchJSON string `json:"match_json" gorm:"type:text"`
	// Action is "alert" (fire) or "suppress" (mute, short-circuit lower rules).
	Action string `json:"action" gorm:"default:alert"`
	// AlertType is the type emitted on an alert action (default LOG_RULE_MATCH /
	// FLOW_RULE_MATCH). Seed rules set this to an existing SYSLOG_* type for
	// back-compat with per-type policy config.
	AlertType AlertType `json:"alert_type"`
	Severity  Severity  `json:"severity"`
	// GroupBy names a field whose value enters the dedup/cooldown key
	// (rule_<id>_<groupval>), e.g. "srcip" to rate-limit per source. "" = per-rule.
	GroupBy         string `json:"group_by"`
	CooldownMinutes *int   `json:"cooldown_minutes"`
	// PolicyID routes notifications (nil = the device's resolved policy).
	PolicyID *uint `json:"policy_id"`
	// DampenJSON holds per-source dampening params (validated per Source), so new
	// source types add params with no schema change. state:
	// {"refire_mode":"episode","min_up_seconds":3600,"daily_cap":1}; metric:
	// {"mode":"static|zscore","threshold":90,"clear_threshold":80,"zscore_k":3}.
	DampenJSON string `json:"dampen_json" gorm:"type:text"`
	// SeedVersion marks the generation a shipped default was introduced in (0 =
	// operator-created). EnsureDefaultRules seeds a generation only while the
	// last-applied marker is below it, and skips any name that already exists —
	// so a deleted/edited seed is not resurrected on restart or a version bump.
	SeedVersion int        `json:"seed_version"`
	HitCount    int64      `json:"hit_count"`
	LastHitAt   *time.Time `json:"last_hit_at"`
	// ExpiresAt makes a rule TEMPORARY (v44): once past, the rule stops matching
	// (checked at match time, not just cache refresh) and is pruned by cleanup.
	// nil = permanent. Powers "suppress this source for 24h" as a temp suppress
	// rule — the unified replacement for the old Silence-Source table.
	ExpiresAt *time.Time `json:"expires_at" gorm:"index"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

func (EventRule) TableName() string { return "event_rules" }

// EventRuleProfile is a named bundle of per-alert-type toggles + EventRules
// (v48), assignable to sites and devices via Device/SiteAlertConfig.
// EventProfileID. Resolution walks Device > Site > Default: the Default
// profile (IsDefault=true, undeletable) always anchors the chain, so a device
// with no assignment anywhere is governed entirely by Default.
type EventRuleProfile struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	Name        string    `json:"name" gorm:"uniqueIndex;not null"`
	Description string    `json:"description"`
	IsDefault   bool      `json:"is_default" gorm:"default:false;index"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (EventRuleProfile) TableName() string { return "event_rule_profiles" }

// EventRuleProfileToggle is one explicit per-alert-type on/off row inside a
// profile. The matrix is SPARSE: absence of a row means Inherit — the chain
// falls through to the next layer and finally to an implicit ON. That absence
// semantics is what auto-enables newly added alert types everywhere, so never
// write "inherit" rows; delete them instead. AlertType values are validated
// against models.AllAlertTypes().
type EventRuleProfileToggle struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	ProfileID uint      `json:"profile_id" gorm:"uniqueIndex:idx_profile_alert_type,priority:1;not null"`
	AlertType AlertType `json:"alert_type" gorm:"uniqueIndex:idx_profile_alert_type,priority:2;not null"`
	Enabled   bool      `json:"enabled" gorm:"not null"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (EventRuleProfileToggle) TableName() string { return "event_rule_profile_toggles" }

// Incident (F12) groups the alert storm around a device outage: opened when
// DEVICE_OFFLINE fires, it absorbs every subsequent alert for that device
// (their notifications are muted — see AlertManager.dispatchFired) and closes
// with ONE summary notification when the device recovers.
type Incident struct {
	ID         uint       `json:"id" gorm:"primaryKey"`
	DeviceID   uint       `json:"device_id" gorm:"index"`
	StartedAt  time.Time  `json:"started_at"`
	ResolvedAt *time.Time `json:"resolved_at" gorm:"index"`
	Severity   Severity   `json:"severity"`
	Title      string     `json:"title"`
	AlertCount int        `json:"alert_count"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

func (Incident) TableName() string { return "incidents" }

// DevicePurgeJob is one permanent-deletion job for a RETIRED device
// (v0.11.243). The API worker (primary instance only) claims a pending row,
// empties every device-keyed table in batches, then deletes the device row.
//
// Status lifecycle: pending → running → done | failed | cancelled, with the
// transient `cancelling` set by the cancel endpoint on a running job (the
// worker observes it between batches and finishes as `cancelled`). UpdatedAt
// is the worker's heartbeat — it is touched on every batch — so a `running`
// row whose updated_at is older than the requeue window belongs to a dead
// process and is put back to `pending`. Every predicate the worker runs is
// idempotent, so a re-run after a cancel/failure resumes from whatever rows
// remain. Terminal rows are an audit trail kept 30 days (CleanupOldData).
type DevicePurgeJob struct {
	ID uint `json:"id" gorm:"primaryKey"`
	// DeviceID is the row being purged. DeviceUUID/DeviceName are copied at
	// enqueue so the job stays readable after the device row is gone.
	DeviceID    uint   `json:"device_id" gorm:"index;not null"`
	DeviceUUID  string `json:"device_uuid" gorm:"size:36"`
	DeviceName  string `json:"device_name"`
	RequestedBy string `json:"requested_by"`
	Status      string `json:"status" gorm:"default:pending;index"`
	// Progress, updated per batch by the worker.
	CurrentTable string     `json:"current_table"`
	RowsDeleted  int64      `json:"rows_deleted"`
	TablesDone   int        `json:"tables_done"`
	TablesTotal  int        `json:"tables_total"`
	Error        string     `json:"error" gorm:"type:text"`
	StartedAt    *time.Time `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// TableName pins the table name so the migration and the worker's raw SQL
// share one literal.
func (DevicePurgeJob) TableName() string { return "device_purge_jobs" }

// NormalizeBackfillJob is the one-time, throttled backfill of the normalized
// event tables (net_events / sec_events, plus the fw_rules and
// device_field_observed catalogs) from the syslog_messages already stored
// before the normalizing ingest started (Phase 1, S-5; v0.11.297, migration
// v73). The poller's NormalizeBackfillWorker claims a pending row and walks
// the raw rows oldest-first in keyset-paged batches; every batch's typed rows
// and the cursor advance commit in ONE transaction, so a crash resumes from
// the last committed batch without a duplicate or a gap.
//
// Status lifecycle: pending → running ⇄ paused (outside Window) → done |
// failed | cancelled, with the transient `cancelling` set by the cancel
// endpoint on a running / paused job (the worker observes it between batches
// and finishes as `cancelled`). A cancelled or failed job keeps its cursor
// and can be resumed (→ pending). UpdatedAt is the worker's heartbeat, as for
// DevicePurgeJob. At most one job is non-terminal at a time.
type NormalizeBackfillJob struct {
	ID          uint   `json:"id" gorm:"primaryKey"`
	RequestedBy string `json:"requested_by"`
	Status      string `json:"status" gorm:"default:pending;index"`
	// Since / Until bound the raw rows' message timestamp: [Since, Until).
	// Until is the normalize_ingest_started_at watermark, so the backfill and
	// the live ingest never cover the same raw rows.
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	// DeviceID restricts the backfill to one device; nil = every device.
	DeviceID *uint `json:"device_id"`
	// Window is the optional local-time run window "HH:MM-HH:MM" (e.g.
	// 22:00-06:00); outside it the job pauses. Empty = run any time.
	Window string `json:"window"`
	// RateRowsPerSec is the raw-row scan rate the worker holds (default 2000).
	RateRowsPerSec int `json:"rate_rows_per_sec"`
	// RunnerID is the owner token of the worker run that claimed the job
	// (empty while pending): every progress write is guarded on it, so a
	// runner whose job was requeued and claimed by another cannot commit.
	RunnerID string `json:"runner_id"`
	// Progress. CurrentPartition is the syslog_messages leaf being walked;
	// CursorTs / CursorID is the last raw row of that leaf whose batch
	// committed (nil cursor = nothing committed yet).
	CurrentPartition string     `json:"current_partition"`
	CursorTs         *time.Time `json:"cursor_ts"`
	CursorID         int64      `json:"cursor_id"`
	RowsScanned      int64      `json:"rows_scanned"`
	// RowsWritten counts net_events + sec_events rows committed; RowsSkipped
	// the raw rows that already had a normalized row (the live ingest's, or an
	// earlier run's) and were not written again; RowsUnparsed the rows no
	// mapper could turn into an Event (nothing is stored for those).
	RowsWritten  int64 `json:"rows_written"`
	RowsSkipped  int64 `json:"rows_skipped"`
	RowsUnparsed int64 `json:"rows_unparsed"`
	// SourceTable (migration v78): the raw rows come from an archive restore's
	// staging table (restore_<n>_syslog_messages) instead of syslog_messages;
	// empty = syslog_messages. Such a job has no ingest-watermark bound and no
	// 30-day limit (the rows are history), and skips the rows of a device that
	// no longer exists. RestoreJobID names the restore. Replace: rewrite the
	// net_events / sec_events rows a raw row already has (delete + insert in
	// the batch transaction) instead of skipping it — re-parsing a day after a
	// parser fix. RowsReplaced counts the raw rows whose earlier normalized
	// rows were deleted; RowsOutOfRetention the network-class rows older than
	// the oldest net_events leaf (nothing written; sec_events take theirs).
	SourceTable        string `json:"source_table,omitempty" gorm:"size:64;not null;default:''"`
	RestoreJobID       *uint  `json:"restore_job_id,omitempty"`
	Replace            bool   `json:"replace" gorm:"column:replace_existing;not null;default:false"`
	RowsReplaced       int64  `json:"rows_replaced"`
	RowsOutOfRetention int64  `json:"rows_out_of_retention"`
	// RowsKept (replace mode): raw rows that had normalized rows but whose
	// re-parse writes nothing (unparsed, or out of the target table's
	// retention): their earlier rows are KEPT, not deleted.
	RowsKept   int64      `json:"rows_kept"`
	Error      string     `json:"error" gorm:"type:text"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// TableName pins the table name so the migration and the worker's raw SQL
// share one literal.
func (NormalizeBackfillJob) TableName() string { return "normalize_backfill_jobs" }

type DeviceAlertConfig struct {
	ID       uint  `json:"id" gorm:"primaryKey"`
	DeviceID uint  `json:"device_id" gorm:"uniqueIndex;not null"`
	PolicyID *uint `json:"policy_id" gorm:"index"`
	// EventProfileID assigns an EventRuleProfile to this device (v48).
	// nil = inherit (site profile, then Default) — the same pointer semantics
	// as PolicyID above.
	EventProfileID   *uint     `json:"event_profile_id" gorm:"index"`
	CPUThreshold     float64   `json:"cpu_threshold"`
	MemoryThreshold  float64   `json:"memory_threshold"`
	DiskThreshold    float64   `json:"disk_threshold"`
	SessionThreshold int       `json:"session_threshold"`
	CooldownMinutes  int       `json:"cooldown_minutes"`
	AlertsEnabled    bool      `json:"alerts_enabled" gorm:"default:true"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

func (DeviceAlertConfig) TableName() string { return "device_alert_configs" }

type SiteAlertConfig struct {
	ID       uint  `json:"id" gorm:"primaryKey"`
	SiteID   uint  `json:"site_id" gorm:"uniqueIndex;not null"`
	PolicyID *uint `json:"policy_id" gorm:"index"`
	// EventProfileID assigns an EventRuleProfile to this site (v48).
	// nil = inherit from the Default profile.
	EventProfileID   *uint   `json:"event_profile_id" gorm:"index"`
	CPUThreshold     float64 `json:"cpu_threshold"`
	MemoryThreshold  float64 `json:"memory_threshold"`
	DiskThreshold    float64 `json:"disk_threshold"`
	SessionThreshold int     `json:"session_threshold"`
	CooldownMinutes  int     `json:"cooldown_minutes"`
	// StormSources is the per-site cross-source digest threshold override
	// (v0.11.46). Nullable *int: nil = inherit; non-nil 0 = disable the digest for
	// this site (see AlertRule.StormSources for why it's a pointer, unlike the
	// plain-int CooldownMinutes above).
	StormSources *int      `json:"storm_sources" gorm:"column:storm_sources"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (SiteAlertConfig) TableName() string { return "site_alert_configs" }

type MaintenanceWindow struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	DeviceID    *uint     `json:"device_id" gorm:"index"`
	SiteID      *uint     `json:"site_id" gorm:"index"`
	Name        string    `json:"name" gorm:"not null"`
	StartTime   time.Time `json:"start_time" gorm:"not null;index"`
	EndTime     time.Time `json:"end_time" gorm:"not null;index"`
	Recurring   bool      `json:"recurring" gorm:"default:false"`
	RecurRule   string    `json:"recur_rule"`
	RecurDays   string    `json:"recur_days"`
	SuppressAll bool      `json:"suppress_all" gorm:"default:true"`
	AlertTypes  string    `json:"alert_types"`
	Notes       string    `json:"notes"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (MaintenanceWindow) TableName() string { return "maintenance_windows" }

type UptimeRecord struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	Timestamp      time.Time `json:"timestamp" gorm:"index:idx_uptime_device_ts,priority:2"`
	DeviceID       uint      `json:"device_id" gorm:"index;index:idx_uptime_device_ts,priority:1"`
	DeviceUptime   uint64    `json:"device_uptime"`
	TotalDowntime  float64   `json:"total_downtime_seconds"`
	UptimePercent  float64   `json:"uptime_percent"`
	DowntimeEvents int       `json:"downtime_events"`
}

// ProcessedBatch records the idempotency key of a probe data batch that has
// been successfully ingested (AUDIT-042). The collector sends a stable
// `X-Probe-Batch-ID` per batch and reuses it across its retry attempts; the
// server records the (probe_id, batch_id) pair after a successful save and
// short-circuits any later request carrying the same pair, so a response that
// times out after the data was saved doesn't produce duplicate rows on retry.
type ProcessedBatch struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	ProbeID   uint      `json:"probe_id" gorm:"uniqueIndex:idx_processed_batch,priority:1;not null"`
	BatchID   string    `json:"batch_id" gorm:"uniqueIndex:idx_processed_batch,priority:2;not null"`
	Timestamp time.Time `json:"timestamp" gorm:"index"`
}

type LoginAttempt struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp"`
	Username  string    `json:"username"`
	IPAddress string    `json:"ip_address"`
	Success   bool      `json:"success"`
	UserAgent string    `json:"user_agent"`
	// Method is how the attempt authenticated: "password", "totp" or
	// "passkey" (migration v70). NULL on rows written before v70. For a 2FA
	// account the password step writes no row; the TOTP second step records
	// the login's outcome as "totp" (both its own failures and the session).
	Method *string `json:"method,omitempty" gorm:"column:method"`
}

// SchemaMigration records one applied DB migration (AUDIT-044). The
// schema_migrations table is created by the migration runner via raw DDL
// before any migration runs (so the "which versions are applied?" query never
// depends on a migration having created it) — this struct is therefore the
// READ model only and is intentionally NOT added to any AutoMigrate list.
type SchemaMigration struct {
	Version    int       `json:"version" gorm:"primaryKey"`
	Name       string    `json:"name"`
	AppVersion string    `json:"app_version"`
	AppliedAt  time.Time `json:"applied_at"`
}

func (SchemaMigration) TableName() string { return "schema_migrations" }

// AuditLog records a privileged admin mutation (AUDIT-078): who did what, to
// which target, from where, and whether it succeeded. The audit middleware
// writes one row per authenticated POST/PUT/DELETE/PATCH under /admin. It is
// append-only — there is no update or delete path in the application, so the
// trail can't be silently rewritten through the API. `login_attempts` already
// covers authentication; this covers everything an authenticated admin changes.
type AuditLog struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	CreatedAt time.Time `json:"created_at" gorm:"index"`
	Actor     string    `json:"actor" gorm:"index"`  // username from the JWT
	ActorID   uint      `json:"actor_id"`            // admin user id
	Method    string    `json:"method"`              // POST / PUT / DELETE / PATCH
	Action    string    `json:"action" gorm:"index"` // matched route template, e.g. /admin/api/devices/:id
	Target    string    `json:"target"`              // concrete path params, e.g. id=5
	Status    int       `json:"status"`              // HTTP status the handler returned
	IPAddress string    `json:"ip_address"`
	UserAgent string    `json:"user_agent"`
}

// Device.Name is unique among ACTIVE devices only (v0.11.241, migration v63):
// the partial unique index idx_devices_name_active (name) WHERE retired_at IS
// NULL lets a replacement reuse a retired device's name while the retired row
// keeps its own history. The `index` tag declares the plain lookup index.
type Device struct {
	ID uint `json:"id" gorm:"primaryKey"`
	// UUID is the device's immutable identity, minted by BeforeCreate on first
	// insert (migration v64 backfills rows created before it existed). Unlike
	// the name it is never reused: it survives retire/restore under the same
	// row and is never carried onto a replacement device that takes over a
	// retired device's name. The IPSec wizard derives the default IKE identity
	// (`fwm-<uuid>`) from it, and it is the handle for future external
	// references. Read-only through the API (never in the PUT allow-list;
	// UpdateDevice omits the column on Save).
	UUID            string `json:"uuid" gorm:"size:36;uniqueIndex"`
	Name            string `json:"name" gorm:"index;not null"`
	Hostname        string `json:"hostname"`
	IPAddress       string `json:"ip_address" gorm:"not null"`
	SNMPPort        int    `json:"snmp_port" gorm:"default:161"`
	SNMPCommunity   string `json:"snmp_community"`
	SNMPVersion     string `json:"snmp_version" gorm:"default:2c"`
	SNMPV3Username  string `json:"snmpv3_username"`
	SNMPV3AuthType  string `json:"snmpv3_auth_type"`
	SNMPV3AuthPass  string `json:"snmpv3_auth_pass"`
	SNMPV3PrivType  string `json:"snmpv3_priv_type"`
	SNMPV3PrivPass  string `json:"snmpv3_priv_pass"`
	Enabled         bool   `json:"enabled" gorm:"default:true"`
	PublicVisible   bool   `json:"public_visible" gorm:"default:true"`
	Vendor          string `json:"vendor" gorm:"default:generic"`
	SiteID          *uint  `json:"site_id" gorm:"index"`
	Site            *Site  `json:"site,omitempty" gorm:"foreignKey:SiteID"`
	ProbeID         *uint  `json:"probe_id" gorm:"index"`
	Probe           *Probe `json:"probe,omitempty" gorm:"foreignKey:ProbeID"`
	Location        string `json:"location"`
	Description     string `json:"description"`
	WanSpeedMbps    int    `json:"wan_speed_mbps" gorm:"default:1000"` // WAN link speed in Mbps (default 1Gbps)
	SSLVPNUsers     int    `json:"sslvpn_users" gorm:"default:0"`
	SSLVPNTunnels   int    `json:"sslvpn_tunnels" gorm:"default:0"`
	SSHUsername     string `json:"ssh_username"`
	SSHPassword     string `json:"ssh_password"`
	SSHPort         int    `json:"ssh_port" gorm:"default:22"`
	SSHPollEnabled  bool   `json:"ssh_poll_enabled" gorm:"default:false"`
	SSHPollInterval int    `json:"ssh_poll_interval" gorm:"default:900"`
	// APIToken is the vendor REST-API credential used for config automation
	// (IPSec apply/preflight), separate from the SSH/SNMP creds. FortiGate holds
	// a Bearer token; OPNsense holds "key:secret". Encrypted at rest (like
	// SSHPassword), redacted on every read path, and revealed only via the
	// secure-reveal endpoint. APIPort is the management HTTPS port (default 443).
	APIToken string `json:"api_token"`
	APIPort  int    `json:"api_port" gorm:"default:443"`
	// APIInsecureTLS skips TLS certificate verification for the vendor REST API.
	// Default false (verify) — the API token would otherwise be exposed to a
	// MITM on the collector↔device path. Set true ONLY for a box with a
	// self-signed mgmt cert on a trusted segment (documented operator choice).
	APIInsecureTLS bool `json:"api_insecure_tls" gorm:"default:false"`
	// SSHHostKeys is the newline-joined set of known-good SSH host-key
	// fingerprints ("SHA256:...") for this device. A device legitimately has
	// more than one when it is a FortiGate HA cluster — each member presents its
	// own key — so the server learns each via trust-on-first-use rather than
	// treating any change as suspicious. A reported fingerprint not in this set
	// raises an SSH_HOST_KEY_CHANGED alert (CRITICAL if unexplained, WARNING if
	// it correlates with a recent HA failover) and is then added. Blank until the
	// first observation. Public data — stored plaintext (column kept as
	// ssh_host_key), NOT encrypted like the SSH password.
	SSHHostKeys string    `gorm:"column:ssh_host_key" json:"ssh_host_keys"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	LastPolled  time.Time `json:"last_polled"`
	Status      string    `json:"status" gorm:"default:unknown"`
	// RetiredAt marks a soft-deleted device (v0.11.239, migration v60): the row
	// and every device-keyed table (telemetry, alerts, incidents, config history)
	// are preserved, so the history stays attributable and the device can be
	// restored under the same id. Non-nil = retired: excluded from polling,
	// ingest allow-lists, dashboards, reports and counts via the ActiveDevices
	// scope; still returned by GetDevice/GetAllDevices so alert and detail pages
	// can name it. Status is deliberately left as-is (no fourth status bucket).
	// Mirrors Probe.DecommissionedAt.
	RetiredAt *time.Time `json:"retired_at,omitempty" gorm:"index"`
}

// BeforeCreate mints the device UUID when the caller left it empty. It is a
// GORM hook (the first in this package) rather than a CreateDevice step
// because the test suites insert devices with a raw `db.Create` in dozens of
// places: a plain string column stores an empty string (not NULL) for an unset field, so
// without the hook the second raw create would trip the unique index. A
// caller-supplied UUID is kept as-is.
func (d *Device) BeforeCreate(tx *gorm.DB) error {
	if d.UUID == "" {
		d.UUID = uuid.NewString()
	}
	return nil
}

type DeviceTunnel struct {
	ID            uint      `json:"id" gorm:"primaryKey"`
	DeviceID      uint      `json:"device_id" gorm:"not null;index"`
	Name          string    `json:"name" gorm:"not null"`
	RemoteGateway string    `json:"remote_gateway"`
	LocalSubnet   string    `json:"local_subnet"`
	RemoteSubnet  string    `json:"remote_subnet"`
	TunnelType    string    `json:"tunnel_type" gorm:"default:ipsec"`
	Status        string    `json:"status" gorm:"default:unknown"`
	BytesIn       uint64    `json:"bytes_in"`
	BytesOut      uint64    `json:"bytes_out"`
	LastChange    time.Time `json:"last_change"`
}

type DeviceConnection struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	Name           string    `json:"name" gorm:"not null"`
	SourceDeviceID uint      `json:"source_device_id" gorm:"not null;index"`
	SourceDevice   *Device   `json:"source_device,omitempty" gorm:"foreignKey:SourceDeviceID"`
	SourceTunnelID uint      `json:"source_tunnel_id"`
	DestDeviceID   uint      `json:"dest_device_id" gorm:"not null;index"`
	DestDevice     *Device   `json:"dest_device,omitempty" gorm:"foreignKey:DestDeviceID"`
	DestTunnelID   uint      `json:"dest_tunnel_id"`
	ConnectionType string    `json:"connection_type" gorm:"default:ipsec"`
	Status         string    `json:"status" gorm:"default:unknown"`
	Latency        float64   `json:"latency"`
	LastCheck      time.Time `json:"last_check"`
	Notes          string    `json:"notes"`
	AutoDetected   bool      `json:"auto_detected" gorm:"default:false"`
	TunnelNames    string    `json:"tunnel_names"`
	MatchMethod    string    `json:"match_method" gorm:"default:ip_match"`
	// Port-level endpoints (L2-inferred direct links, migration v46). Zero
	// ifIndex + empty name = that end's port is unknown (one-sided evidence).
	// Direction-normalized with SourceDeviceID < DestDeviceID for auto rows.
	SourceIfIndex int    `json:"source_if_index"`
	SourceIfName  string `json:"source_if_name"`
	DestIfIndex   int    `json:"dest_if_index"`
	DestIfName    string `json:"dest_if_name"`
	// VLANIDs is a comma-separated list of VLANs observed on the link (from
	// FDB evidence); "" = untagged/unknown.
	VLANIDs string `json:"vlan_ids" gorm:"column:vlan_ids"`
}

type InterfaceAddress struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp" gorm:"index:idx_ifaddr_device_ts,priority:2"`
	DeviceID  uint      `json:"device_id" gorm:"index;index:idx_ifaddr_device_ts,priority:1;uniqueIndex:idx_ifaddr_dev_ip,priority:1"`
	IfIndex   int       `json:"if_index"`
	IPAddress string    `json:"ip_address" gorm:"index:idx_ifaddr_ip,priority:1;uniqueIndex:idx_ifaddr_dev_ip,priority:2"`
	NetMask   string    `json:"net_mask"`
}

// TopologyEntry is one row of relayed L2 topology evidence (relay schema v5):
// an ARP-cache binding (entry_type "arp": remote IP+MAC seen via local
// interface if_index) or a MAC-table/FDB binding (entry_type "fdb": remote MAC
// learned on if_index, VLAN vlan_id). STATE TABLE, not time-series: ingestion
// REPLACES a device's rows per (device, entry_type) on every batch, so the
// table always holds the latest complete snapshot. MACs are canonical
// lowercase colon form ("aa:bb:cc:dd:ee:ff") — the poller's port-to-port link
// inference joins them against interface MACs.
type TopologyEntry struct {
	ID         uint      `json:"id" gorm:"primaryKey"`
	Timestamp  time.Time `json:"timestamp"`
	DeviceID   uint      `json:"device_id" gorm:"index;index:idx_topo_dev_type,priority:1"`
	EntryType  string    `json:"entry_type" gorm:"index:idx_topo_dev_type,priority:2"` // "fdb" | "arp"
	IfIndex    int       `json:"if_index"`
	IfName     string    `json:"if_name"`                       // SSH-sourced ARP only
	MACAddress string    `json:"mac_address" gorm:"index"`      // canonical lowercase
	IPAddress  string    `json:"ip_address"`                    // arp only
	VlanID     int       `json:"vlan_id" gorm:"column:vlan_id"` // fdb only
	Source     string    `json:"source"`                        // "snmp" | "ssh"
}

func (TopologyEntry) TableName() string { return "topology_entries" }

// TopologyNeighbor is one relayed LLDP/CDP neighbor-table row (relay schema
// v5): the reporting device's local port plus the identity the neighbor
// advertised. Same replace-per-(device, protocol) snapshot semantics as
// TopologyEntry. Remote* fields are NEIGHBOR-CONTROLLED strings — treat as
// untrusted in any UI.
type TopologyNeighbor struct {
	ID              uint      `json:"id" gorm:"primaryKey"`
	Timestamp       time.Time `json:"timestamp"`
	DeviceID        uint      `json:"device_id" gorm:"index;index:idx_topo_nbr_dev_proto,priority:1"`
	Protocol        string    `json:"protocol" gorm:"index:idx_topo_nbr_dev_proto,priority:2"` // "lldp" | "cdp"
	LocalIfIndex    int       `json:"local_if_index"`
	LocalPortName   string    `json:"local_port_name"`
	RemoteChassisID string    `json:"remote_chassis_id" gorm:"column:remote_chassis_id"`
	RemotePortID    string    `json:"remote_port_id" gorm:"column:remote_port_id"`
	RemotePortDesc  string    `json:"remote_port_desc"`
	RemoteSysName   string    `json:"remote_sys_name"`
	RemoteSysDesc   string    `json:"remote_sys_desc"`
	RemoteCaps      string    `json:"remote_caps"`
	RemoteMgmtAddr  string    `json:"remote_mgmt_addr"` // neighbor's advertised mgmt IP (CDP cacheAddress)
}

func (TopologyNeighbor) TableName() string { return "topology_neighbors" }

type SystemSetting struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Key       string    `json:"key" gorm:"uniqueIndex;not null"`
	Value     string    `json:"value"`
	Type      string    `json:"type" gorm:"default:string"`
	Label     string    `json:"label"`
	Category  string    `json:"category"`
	IsSecret  bool      `json:"is_secret" gorm:"default:false"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Admin struct {
	ID       uint   `json:"id" gorm:"primaryKey"`
	Username string `json:"username" gorm:"uniqueIndex;not null"`
	Password string `json:"-" gorm:"not null"`
	// MustChangePassword forces a password change before the account can use the
	// admin API. Set when the admin is bootstrapped with an auto-generated
	// password (which is written to logs/disk), so a first-time operator can't
	// silently keep that credential. Cleared on the first successful change.
	MustChangePassword bool `json:"-" gorm:"default:false"`
	TokenVersion       uint `json:"-" gorm:"default:0"`
	// Role is the RBAC role (auth.RoleAdmin/Operator/Viewer). The table keeps
	// its historical name `admins` but holds ALL users; the default `admin`
	// means the pre-RBAC single admin migrates to full rights with no data
	// step (migration v20). Role changes must bump TokenVersion so live JWTs
	// carrying the old role die immediately (fail-closed check in auth).
	Role string `json:"role" gorm:"default:admin"`
	// Disabled blocks login and invalidates sessions (via TokenVersion bump on
	// set) without destroying the account row or its audit-log identity.
	Disabled bool `json:"disabled" gorm:"default:false"`
	// Email / FullName are self-service profile fields (migration v28). Email
	// is deliberately NOT unique: login is by username, and ops teams share
	// mailboxes — uniqueness would add a failure mode with no security value.
	Email    string `json:"email"`
	FullName string `json:"full_name"`
	// DashboardPrefs is this user's saved system-health dashboard layout — a JSON
	// blob of {"modules":[{"id","visible"}...]} (order = display order). Empty =
	// never customized (the UI falls back to the default module layout). Never
	// exposed on the generic Admin JSON (json:"-"); served only via the dedicated
	// GET /api/me/dashboard endpoint.
	DashboardPrefs string `json:"-"`
	// MFAPromptDismissedAt records the user's explicit "I accept the risk"
	// decline of the login-time MFA onboarding wizard. NULL = never declined
	// (keep offering). Set once; enabling 2FA supersedes it. Never exposed
	// raw — GetMe reports only a boolean.
	MFAPromptDismissedAt *time.Time `json:"-"`
	// TOTPSecret is the RFC 6238 shared secret, stored {enc}-encrypted via the
	// field-encryption key chain (crypto.go) — never plaintext at rest. Empty
	// until the user starts enrollment; TOTPEnabled stays false until the
	// first code is verified, so an abandoned setup never locks anyone out.
	TOTPSecret      string     `json:"-"`
	TOTPEnabled     bool       `json:"totp_enabled" gorm:"default:false"`
	TOTPConfirmedAt *time.Time `json:"-"`
	// WebAuthnUserHandle is the account's WebAuthn user handle (migration
	// v70): 64 random bytes generated on the first passkey registration, never
	// derived from the username or ID and never reused by another account.
	// NULL until then. A passkey assertion is only accepted when the handle
	// the authenticator returns matches this stored value (constant time).
	WebAuthnUserHandle []byte `json:"-" gorm:"column:webauthn_user_handle;uniqueIndex:idx_admins_webauthn_user_handle"`
	// PasskeyNoticeSeenAt is when the user last acknowledged the "new passkey
	// added" notice (v70). Passkeys created after it (or all of them while it
	// is NULL) are reported on the next login and in the passkey list.
	PasskeyNoticeSeenAt *time.Time `json:"-" gorm:"column:passkey_notice_seen_at"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// WebAuthnCredential is one registered passkey (migration v70). Rows belong
// to exactly one account (AdminID); every read and write outside the login
// lookup is scoped by admin_id. Postgres declares admin_id as a foreign key
// with ON DELETE CASCADE as a backstop, but DeleteAdmin deletes the rows
// explicitly (SQLite does not enforce foreign keys).
type WebAuthnCredential struct {
	ID      uint `json:"id" gorm:"primaryKey"`
	AdminID uint `json:"-" gorm:"index:idx_webauthn_credentials_admin_id;not null"`
	// CredentialID is the authenticator's credential id (raw bytes).
	CredentialID    []byte `json:"-" gorm:"uniqueIndex:idx_webauthn_credentials_credential_id;not null"`
	PublicKey       []byte `json:"-" gorm:"not null"`
	AttestationType string `json:"-"`
	AAGUID          []byte `json:"-" gorm:"column:aaguid"`
	// SignCount holds the authenticator's uint32 signature counter.
	SignCount      int64      `json:"-"`
	BackupEligible bool       `json:"backup_eligible"`
	BackupState    bool       `json:"backup_state"`
	Transports     string     `json:"-"` // comma-separated AuthenticatorTransport values
	Name           string     `json:"name"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
}

func (WebAuthnCredential) TableName() string { return "webauthn_credentials" }

// UsedTOTPCode is one consumed TOTP code (D-14, migration v83): the replay
// guard every TOTP consumer shares. KeyHash is sha256("totp:<admin id>:<code>")
// — never the code itself; ExpiresAt (unix seconds) is when the code can no
// longer validate, after which the row is swept. In the database, not process
// memory, so a restart or a second API instance (ALLOW_MULTI_API) cannot
// accept an intercepted code a second time.
type UsedTOTPCode struct {
	KeyHash   string `gorm:"primaryKey;size:64"`
	ExpiresAt int64  `gorm:"not null;index:idx_used_totp_codes_expires_at"`
}

func (UsedTOTPCode) TableName() string { return "used_totp_codes" }

// VPNInventory is a collector writer's complete listing of one device's ipsec
// tunnels (relay schema v7, migration v86): the last two snapshots per
// (device, source), so a tunnel is dropped only once it is missing from two in
// a row. See database.vpnEvidenceEnds.
type VPNInventory struct {
	ID       uint   `json:"id" gorm:"primaryKey"`
	DeviceID uint   `json:"device_id" gorm:"not null;uniqueIndex:idx_vpn_inventory_dev_src,priority:1"`
	Source   string `json:"source" gorm:"size:16;not null;uniqueIndex:idx_vpn_inventory_dev_src,priority:2"`
	// TakenAt is the collector's cycle timestamp (the same instant stamped on
	// the cycle's rows); Tunnels the JSON array of tunnel names, [] when none.
	TakenAt time.Time `json:"taken_at"`
	Tunnels string    `json:"tunnels" gorm:"type:text"`
	// The previous snapshot, rotated out when a newer one is stored. Nil
	// before the second snapshot ever arrives: no drop can happen until then.
	PrevTakenAt *time.Time `json:"prev_taken_at"`
	PrevTunnels string     `json:"prev_tunnels" gorm:"type:text"`
	// EmptySince is set (server clock) when the current listing turns empty
	// after a non-empty one, and cleared by any non-empty listing. Two empty
	// listings act only after it is 10 minutes old.
	EmptySince *time.Time `json:"empty_since"`
	ReceivedAt time.Time  `json:"received_at"`
	// ListedAt / ListedTunnels are the most recent NON-EMPTY listing (collector
	// clock, like TakenAt), kept through any run of empty listings (migration
	// v87). The empty debounce protects only the tunnels this listing still
	// had: one it already omitted was proven gone before the device emptied,
	// and must not come back for the length of the debounce.
	ListedAt      *time.Time `json:"listed_at"`
	ListedTunnels string     `json:"listed_tunnels" gorm:"type:text"`
}

func (VPNInventory) TableName() string { return "vpn_inventories" }

// VPNTunnelTombstone records that Firewall-Mon removed a tunnel it provisioned
// from a device (written in the same transaction as the rolled_back
// transition; cleared when the tunnel is deployed again). Rows reported for
// that tunnel up to RemovedAt are no longer state. Migration v86.
type VPNTunnelTombstone struct {
	ID         uint   `json:"id" gorm:"primaryKey"`
	DeviceID   uint   `json:"device_id" gorm:"not null;uniqueIndex:idx_vpn_tombstone_dev_p1,priority:1"`
	Phase1Name string `json:"phase1_name" gorm:"size:128;not null;uniqueIndex:idx_vpn_tombstone_dev_p1,priority:2"`
	// Selectors is the tunnel's ProvisionedTunnelPair as JSON — what it
	// carried — so its unnamed dial-up rows (dialup-<ip>) can be matched too.
	Selectors string    `json:"selectors" gorm:"type:text"`
	RemovedAt time.Time `json:"removed_at" gorm:"index"`
}

func (VPNTunnelTombstone) TableName() string { return "vpn_tunnel_tombstones" }

// AdminRecoveryCode is a single-use 2FA fallback code (P0-3). Only the
// sha256: hash is stored (same at-rest scheme as probe keys / API tokens);
// consumption is an atomic UPDATE ... WHERE used_at IS NULL so two concurrent
// presentations of the same code can never both succeed.
type AdminRecoveryCode struct {
	ID        uint       `json:"id" gorm:"primaryKey"`
	AdminID   uint       `json:"admin_id" gorm:"index;not null"`
	CodeHash  string     `json:"-" gorm:"index;not null"`
	UsedAt    *time.Time `json:"used_at"`
	CreatedAt time.Time  `json:"created_at"`
}

func (AdminRecoveryCode) TableName() string { return "admin_recovery_codes" }

// ApiToken is a scoped bearer credential for programmatic API access (P0-2).
// The plaintext is `fwm_` + 43 url-safe random chars, shown exactly once at
// creation; only TokenHash ("sha256:"+hex, same at-rest scheme as probe
// registration keys) is stored. Scope maps onto the RBAC ladder (read→viewer,
// write→operator, admin→admin) so enforcement rides the same RequireRole
// middleware as sessions. Revocation is soft (RevokedAt) so the row keeps its
// audit-trail identity.
type ApiToken struct {
	ID        uint   `json:"id" gorm:"primaryKey"`
	Name      string `json:"name" gorm:"uniqueIndex;not null"`
	TokenHash string `json:"-" gorm:"uniqueIndex;not null"`
	// Prefix is the first 12 plaintext chars ("fwm_" + 8) kept for display so
	// an operator can match a token in hand against the list.
	Prefix      string     `json:"prefix"`
	Scope       string     `json:"scope" gorm:"not null;default:read"`
	CreatedBy   string     `json:"created_by"`
	CreatedByID uint       `json:"created_by_id"`
	ExpiresAt   *time.Time `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (ApiToken) TableName() string { return "api_tokens" }

type Site struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	Name         string    `json:"name" gorm:"uniqueIndex;not null"`
	Region       string    `json:"region"`
	Country      string    `json:"country"`
	Address      string    `json:"address"`
	Timezone     string    `json:"timezone"`
	ParentSiteID *uint     `json:"parent_site_id" gorm:"index"`
	ParentSite   *Site     `json:"parent_site,omitempty" gorm:"foreignKey:ParentSiteID"`
	Description  string    `json:"description"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	Probes       []Probe   `json:"probes,omitempty" gorm:"foreignKey:SiteID"`
}

type Probe struct {
	ID               uint       `json:"id" gorm:"primaryKey"`
	Name             string     `json:"name" gorm:"uniqueIndex;not null"`
	SiteID           uint       `json:"site_id" gorm:"index"`
	Site             *Site      `json:"site,omitempty" gorm:"foreignKey:SiteID"`
	RegistrationKey  string     `json:"registration_key" gorm:"uniqueIndex"`
	Enabled          bool       `json:"enabled" gorm:"default:true"`
	Status           string     `json:"status" gorm:"default:pending"`
	ApprovalStatus   string     `json:"approval_status" gorm:"default:pending;index:idx_probe_approval"`
	ApprovedAt       *time.Time `json:"approved_at"`
	ApprovedBy       *uint      `json:"approved_by"`
	RejectedAt       *time.Time `json:"rejected_at"`
	RejectedReason   string     `json:"rejected_reason"`
	LastSeen         time.Time  `json:"last_seen"`
	LastDataReceived time.Time  `json:"last_data_received" gorm:"index"`
	ListenAddress    string     `json:"listen_address"`
	ListenPort       int        `json:"listen_port" gorm:"default:8089"`
	TLSCertPath      string     `json:"tls_cert_path"`
	TLSKeyPath       string     `json:"tls_key_path"`
	ServerURL        string     `json:"server_url"`
	ServerTLSCert    string     `json:"server_tls_cert"`
	Description      string     `json:"description"`
	TFTPServerIP     string     `json:"tftp_server_ip"`
	// SchemaVersion is the relay wire-format version the server SELECTED for
	// this probe at its last successful registration (see RegisterProbe and
	// internal/relay/relay.go). 0 = registered before this column existed (or
	// never re-registered) and is treated as v1. The heartbeat handler gates
	// schema-v4 features (pending_commands delivery) on this value, so a v3
	// collector is never sent a wire field it does not understand.
	SchemaVersion int `json:"schema_version"`
	// AgentVersion is the collector's own software version, reported on register
	// and every heartbeat. Distinct from SchemaVersion, which tracks the WIRE
	// FORMAT: a collector can speak schema v5 on any number of builds, so the
	// schema told you nothing about which binary was running.
	//
	// Empty means a collector too old to report it (pre-v1.3.31), which is
	// itself informative — and why consumers must treat "" as unknown rather
	// than as old-or-new.
	AgentVersion string    `json:"agent_version" gorm:"size:32"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	// DecommissionedAt marks a probe as retired (decommissioned/replaced)
	// WITHOUT deleting its row or any of its telemetry, so historical running
	// totals continue to include it. Non-null => decommissioned: hidden from
	// active probe lists and excluded from the "active probes" count, but its
	// data is preserved. Cleared by RecommissionProbe.
	DecommissionedAt *time.Time `json:"decommissioned_at,omitempty" gorm:"index"`
}

type ProbeSite struct {
	ProbeID uint `json:"probe_id" gorm:"primaryKey"`
	SiteID  uint `json:"site_id" gorm:"primaryKey"`
}

// ProbeCommand is one queued server→collector command (relay schema v4).
// Commands are delivered DOWN the wire on the heartbeat response
// (pending_commands, gated on the probe's negotiated SchemaVersion ≥ 4) and
// the collector reports the outcome to POST /api/probes/:id/command-result,
// idempotent by CommandID. This channel will later carry configuration writes
// whose payloads include credentials (IPSec PSKs, API secrets), so:
//
//   - Payload is ENCRYPTED AT REST via the AES-256-GCM field crypto
//     (EnqueueProbeCommand encrypts, ClaimProbeCommands decrypts for the wire).
//   - Payload is json:"-" — it must never appear in an admin API response.
//   - Payload contents must NEVER be logged (log CommandID + Type only).
//
// Status lifecycle: pending → dispatched → succeeded | failed, with
// expired as the terminal state for anything (pending or dispatched) that
// passes ExpiresAt undelivered/unreported — a stale write command firing
// hours later against a firewall is dangerous, so undelivered commands die.
// A dispatched command whose result never arrives is re-delivered
// (at-least-once) until ProbeCommandMaxAttempts, then marked failed.
type ProbeCommand struct {
	ID uint `json:"id" gorm:"primaryKey"`
	// CommandID is the stable, globally-unique idempotency key (UUID) shared
	// with the collector: redeliveries reuse it, and the result endpoint
	// dedupes on it.
	CommandID string `json:"command_id" gorm:"uniqueIndex;not null"`
	ProbeID   uint   `json:"probe_id" gorm:"index"`
	// DeviceID scopes the command to one of the probe's devices (0 = probe-
	// level command, e.g. noop).
	DeviceID uint   `json:"device_id"`
	Type     string `json:"type"`
	// Payload is the command's type-specific JSON document. Encrypted at rest;
	// excluded from JSON serialization on purpose (see struct comment).
	Payload   string    `json:"-" gorm:"type:text"`
	Status    string    `json:"status" gorm:"default:pending;index"`
	Result    string    `json:"result" gorm:"type:text"`
	Attempts  int       `json:"attempts"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// TableName pins the table name so the wire/DB contract is explicit.
func (ProbeCommand) TableName() string { return "probe_commands" }

// IPSecTunnel is a persisted vendor-neutral IPSec tunnel intent created by the
// provisioning wizard. The full structured intent lives in IntentJSON (the
// in-memory form is ipsec.TunnelIntent); a handful of columns are promoted for
// querying/listing. The PSK is stored separately, ENCRYPTED at rest, excluded
// from JSON, and never returned unmasked.
type IPSecTunnel struct {
	ID      uint   `json:"id" gorm:"primaryKey"`
	Name    string `json:"name" gorm:"uniqueIndex;not null"`
	Enabled bool   `json:"enabled" gorm:"default:true"`
	// Status: draft, deploying, verifying, up, down, degraded, rolling_back,
	// rolled_back, rollback_failed, error.
	Status    string `json:"status" gorm:"default:draft;index"`
	LastError string `json:"last_error" gorm:"type:text"`

	// Promoted endpoint columns for listing/filtering.
	// AUDIT D5: pin column names explicitly. GORM currently derives exactly these
	// snake-case names, but UpdateIPSecTunnel hardcodes them in an Updates(map),
	// so a future field rename or GORM naming change would silently break the
	// write (same class as the v17 CIDR→c_id_r bug).
	ADeviceID uint   `json:"a_device_id" gorm:"column:a_device_id;index"`
	BDeviceID uint   `json:"b_device_id" gorm:"column:b_device_id;index"`
	AVendor   string `json:"a_vendor" gorm:"column:a_vendor"`
	BVendor   string `json:"b_vendor" gorm:"column:b_vendor"`

	// IntentJSON is the serialized ipsec.TunnelIntent WITHOUT the PSK. Excluded
	// from API JSON (the handler re-expands it into a masked response DTO).
	IntentJSON string `json:"-" gorm:"type:text"`
	// PSK is encrypted at rest via the field crypto; json:"-" so it never leaks.
	PSK string `json:"-" gorm:"type:text"`

	// DeployJSON is the per-deploy record (ipsec deploy state): per-end apply
	// command IDs + a body-less remove-steps snapshot (DELETE paths, NO PSK) +
	// rollback command IDs. Written atomically with the apply/remove enqueue so a
	// status poll can never see command IDs whose rows don't exist yet. Excluded
	// from API JSON; carries no secrets.
	DeployJSON string `json:"-" gorm:"type:text"`
	// DeployRev counts the writes of DeployJSON. Every write goes through
	// database.TransitionIPSecDeploy*, which increments it in the same UPDATE,
	// so a writer that read rev N can guard its write on "still N" — a stale
	// writer loses instead of overwriting a newer record (and the record need
	// not be compared as a whole blob).
	DeployRev uint64 `json:"-" gorm:"not null;default:0"`

	// PreflightJSON records the per-end preflight command IDs of the most recent
	// preflight run (AUDIT-258), so GetIPSecPreflightResult polls the EXACT command
	// for each end (tunnel-scoped) instead of the device's latest preflight command
	// — which, on a hub device terminating two tunnels, would return the other
	// tunnel's collision report. Same pattern as DeployJSON; carries no secrets.
	PreflightJSON string `json:"-" gorm:"type:text"`

	LastDeployedAt *time.Time `json:"last_deployed_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// TableName pins the table name so the wire/DB contract is explicit.
func (IPSecTunnel) TableName() string { return "ipsec_tunnels" }

type ProbeApproval struct {
	ID             uint       `json:"id" gorm:"primaryKey"`
	ProbeID        uint       `json:"probe_id" gorm:"uniqueIndex;not null"`
	Probe          *Probe     `json:"probe,omitempty" gorm:"foreignKey:ProbeID"`
	RequestedAt    time.Time  `json:"requested_at"`
	ApprovedAt     *time.Time `json:"approved_at"`
	ApprovedBy     *uint      `json:"approved_by"`
	ApprovedByUser string     `json:"approved_by_user"`
	RejectedAt     *time.Time `json:"rejected_at"`
	RejectedReason string     `json:"rejected_reason"`
	Status         string     `json:"status" gorm:"default:pending"` // pending, approved, rejected
	Notes          string     `json:"notes"`
}

type ProbeHeartbeat struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	ProbeID   uint      `json:"probe_id" gorm:"index:idx_heartbeat_probe_ts,priority:1;not null"`
	Probe     *Probe    `json:"probe,omitempty" gorm:"foreignKey:ProbeID"`
	Status    string    `json:"status"` // online, offline
	IPAddress string    `json:"ip_address"`
	Version   string    `json:"version"`
	Uptime    uint64    `json:"uptime"`
	Timestamp time.Time `json:"timestamp" gorm:"index:idx_heartbeat_probe_ts,priority:2"`
}

type PingResult struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	Timestamp    time.Time `json:"timestamp" gorm:"index;index:idx_ping_device_ts,priority:2"`
	DeviceID     uint      `json:"device_id" gorm:"index;index:idx_ping_device_ts,priority:1"`
	ProbeID      uint      `json:"probe_id" gorm:"index"`
	TargetIP     string    `json:"target_ip"`
	Success      bool      `json:"success"`
	Latency      float64   `json:"latency"`
	PacketLoss   float64   `json:"packet_loss"`
	TTL          int       `json:"ttl"`
	ErrorMessage string    `json:"error_message"`
}

type PingStats struct {
	ID uint `json:"id" gorm:"primaryKey"`
	// Ping stats are a single continuous series per (device_id, target_ip) so a
	// device's reachability history stays unified across probe replacements.
	// probe_id is kept as last-writer provenance only — it is NOT part of the
	// uniqueness key (see migration v3 unify_ping_stats_by_device_target).
	DeviceID   uint      `json:"device_id" gorm:"index:idx_pingstats_device_target,unique,priority:1"`
	ProbeID    uint      `json:"probe_id" gorm:"index"`
	TargetIP   string    `json:"target_ip" gorm:"index:idx_pingstats_device_target,unique,priority:2"`
	MinLatency float64   `json:"min_latency"`
	MaxLatency float64   `json:"max_latency"`
	AvgLatency float64   `json:"avg_latency"`
	PacketLoss float64   `json:"packet_loss"`
	Samples    int       `json:"samples"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (SystemStatus) TableName() string { return "system_status" }

// ServerMetric is the Firewall-Mon SERVER's own resource usage — the host
// running this software, not a monitored device.
//
// Deliberately NOT system_status rows with device_id 0. That table already has
// two writers with disjoint field sets, and more concretely
// GetLatestSystemStatus() is device-UNFILTERED (ORDER BY timestamp DESC LIMIT 1)
// and feeds the public dashboard — a server row every few minutes would
// routinely be the newest, so the public status page would present this server's
// CPU and memory as a firewall's.
type ServerMetric struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp" gorm:"index"`

	CPUPercent    float64 `json:"cpu_percent"`
	MemPercent    float64 `json:"mem_percent"`
	MemUsedBytes  uint64  `json:"mem_used_bytes"`
	MemTotalBytes uint64  `json:"mem_total_bytes"`
	Load1         float64 `json:"load1"`

	RootDiskPercent   float64 `json:"root_disk_percent"`
	RootDiskFreeBytes uint64  `json:"root_disk_free_bytes"`

	// NULLABLE ON PURPOSE. When the database volume could not be probed (an
	// external database, or a start into a dead database before the path is
	// known) these stay nil rather than defaulting to 0 — a zero would draw a
	// 0%-used flatline on the chart, which is "failure reads as healthy" in
	// graph form. Readers must omit nil points, not plot them.
	DataDiskPercent   *float64 `json:"data_disk_percent"`
	DataDiskFreeBytes *uint64  `json:"data_disk_free_bytes"`
	// DataDiskTotalBytes is the volume's size as the filesystem reports it
	// (migration v59). It is stored rather than derived from percent and free
	// because gopsutil's percent is Used/(Used+Free), which excludes ext4's
	// reserved blocks — so free ÷ (1 − pct) is NOT the size `df` shows, and a
	// "fits at N %" verdict built on it would disagree with the shell. Rows
	// written before v59 carry nil here; readers fall back to the derived figure
	// and say so.
	DataDiskTotalBytes *uint64 `json:"data_disk_total_bytes"`
	DataDiskPath       string  `json:"data_disk_path"`
}

func (ServerMetric) TableName() string     { return "server_metrics" }
func (InterfaceStats) TableName() string   { return "interface_stats" }
func (VPNStatus) TableName() string        { return "vpn_status" }
func (HAStatus) TableName() string         { return "ha_status" }
func (SecurityStats) TableName() string    { return "security_stats" }
func (SDWANHealth) TableName() string      { return "sdwan_health" }
func (LicenseInfo) TableName() string      { return "license_info" }
func (HardwareSensor) TableName() string   { return "hardware_sensors" }
func (TrapEvent) TableName() string        { return "trap_events" }
func (Alert) TableName() string            { return "alerts" }
func (UptimeRecord) TableName() string     { return "uptime_records" }
func (ProcessedBatch) TableName() string   { return "processed_batches" }
func (LoginAttempt) TableName() string     { return "login_attempts" }
func (Device) TableName() string           { return "devices" }
func (DeviceTunnel) TableName() string     { return "device_tunnels" }
func (DeviceConnection) TableName() string { return "device_connections" }
func (InterfaceAddress) TableName() string { return "interface_addresses" }
func (SystemSetting) TableName() string    { return "system_settings" }
func (Admin) TableName() string            { return "admins" }
func (Site) TableName() string             { return "sites" }
func (Probe) TableName() string            { return "probes" }
func (ProbeApproval) TableName() string    { return "probe_approvals" }
func (ProbeHeartbeat) TableName() string   { return "probe_heartbeats" }
func (PingResult) TableName() string       { return "ping_results" }
func (PingStats) TableName() string        { return "ping_stats" }

type SyslogMessage struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp" gorm:"index;index:idx_syslog_device_ts,priority:2;index:idx_syslog_sev_ts,priority:2"`
	// No standalone `index` here: (device_id) is a strict leading prefix of
	// idx_syslog_device_ts (device_id, timestamp), so the composite serves every
	// device_id lookup the single-column index could. On production the redundant
	// one cost 881 MB for 14 scans across the database's lifetime. Migration v56
	// drops it on existing installs; partitionIndexPlan already applied the same
	// prefix-coverage rule, so partitioned deployments never had it.
	DeviceID       uint      `json:"device_id" gorm:"index:idx_syslog_device_ts,priority:1"`
	ProbeID        uint      `json:"probe_id" gorm:"index"`
	Hostname       string    `json:"hostname"`
	AppName        string    `json:"app_name"`
	ProcessID      string    `json:"process_id"`
	MessageID      string    `json:"message_id"`
	StructuredData string    `json:"structured_data"`
	Message        string    `json:"message"`
	Priority       int       `json:"priority"`
	Facility       int       `json:"facility"`
	Severity       int       `json:"severity" gorm:"index:idx_syslog_sev_ts,priority:1"`
	SourceIP       string    `json:"source_ip"`
	CreatedAt      time.Time `json:"created_at"`
	// Format is the syslog framing the collector (1.3.48+) parsed the line
	// with: fortios_kv, rfc5424, rfc3164, meraki, cef or raw. A hint only —
	// internal/normalize reorders its family list by it and copes without it
	// (older collectors omit the key). The wire field: a row read back from
	// the database has it empty until the caller fills it from StoredFormat
	// (SyslogFormatName).
	Format string `json:"format,omitempty" gorm:"-"`
	// StoredFormat is Format as persisted (column `format`, smallint,
	// migration v74; codes SyslogFormatFortiOSKV..SyslogFormatRaw). The ingest
	// sets it only for a row of a probe registered at the framing contract
	// (relay schema >= 6) that carried a known hint, so non-NULL means "the
	// collector guaranteed this row's framing" and a re-read row may skip the
	// re-framing join exactly as the live ingest did. NULL for everything
	// else: v5 and older probes, a format-less spool replay, rows stored
	// before v74. Never taken from the request body (json "-"). The raw
	// columns stay the source of truth; this only records how they were cut.
	StoredFormat *int16 `json:"-" gorm:"column:format"`
}

// Stored codes of SyslogMessage.StoredFormat (the `format` smallint column).
// Append-only: a code once written lives in every database and archive.
const (
	SyslogFormatFortiOSKV int16 = 1
	SyslogFormatRFC5424   int16 = 2
	SyslogFormatRFC3164   int16 = 3
	SyslogFormatMeraki    int16 = 4
	SyslogFormatCEF       int16 = 5
	SyslogFormatRaw       int16 = 6
)

// syslogFormatNames is indexed by code; index 0 is no code.
var syslogFormatNames = [...]string{
	SyslogFormatFortiOSKV: "fortios_kv",
	SyslogFormatRFC5424:   "rfc5424",
	SyslogFormatRFC3164:   "rfc3164",
	SyslogFormatMeraki:    "meraki",
	SyslogFormatCEF:       "cef",
	SyslogFormatRaw:       "raw",
}

// SyslogFormatCode is the stored code of a collector format hint; nil (NULL)
// for an empty or unknown hint.
func SyslogFormatCode(name string) *int16 {
	if name == "" {
		return nil
	}
	for code, n := range syslogFormatNames {
		if n == name {
			c := int16(code)
			return &c
		}
	}
	return nil
}

// SyslogFormatName is the hint a stored code stands for; "" for NULL or a
// code this build does not know.
func SyslogFormatName(code *int16) string {
	if code == nil || *code <= 0 || int(*code) >= len(syslogFormatNames) {
		return ""
	}
	return syslogFormatNames[*code]
}

// SyslogIngestHourly is one hour × severity of accepted syslog ingest, written
// by the ingest meter (database.SaveSyslogMessages counts the rows it actually
// landed). Backs the Retention page's rows/day and projected-size figures, and
// the fleet-wide counts on the Syslog page and the dashboard.
//
// The column is named `timestamp` on purpose so the table rides the existing
// `batchedDeleteOlderThan` cleanup loop; row_count/byte_count avoid the `rows`
// keyword. At most 8 rows per hour (192/day) — never a volume concern.
type SyslogIngestHourly struct {
	ID uint `json:"id" gorm:"primaryKey"`
	// Timestamp is the hour start, UTC — the hour the rows were RECEIVED, not
	// their message time. UTC is this column's convention: its only writer
	// stores the UTC hour, so every bound compared against it must be UTC too
	// (SQLite compares the rendered text, offset included).
	Timestamp time.Time `json:"timestamp" gorm:"uniqueIndex:idx_syslog_ingest_hour_sev,priority:1"`
	Severity  int       `json:"severity" gorm:"uniqueIndex:idx_syslog_ingest_hour_sev,priority:2"`
	RowCount  int64     `json:"row_count"`
	// ByteCount is the sum of message+structured_data+hostname+app_name bytes
	// as received — the payload, not the on-disk cost.
	ByteCount int64 `json:"byte_count"`
}

func (SyslogIngestHourly) TableName() string { return "syslog_ingest_hourly" }

func (SyslogMessage) TableName() string { return "syslog_messages" }

// DeniedEvent is a compact, indexed projection of a FortiGate syslog
// action="deny" log line, written at ingest (internal/deny.Project) so the
// Tranche 4 Phase 2 deny detectors run bounded GROUP-BY aggregations over clean
// typed columns instead of regex-parsing the raw syslog_messages text (the
// detect package is a leaf that cannot import the KV parser). This is the
// direct analogue of flow_samples for sFlow. Monthly RANGE-partitioned on
// timestamp; short retention (denied_events aged out in ~2 days — the longest
// detector lookback is 60 min).
type DeniedEvent struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Timestamp time.Time `json:"timestamp" gorm:"index;index:idx_denied_device_ts,priority:2"`
	DeviceID  uint      `json:"device_id" gorm:"index;index:idx_denied_device_ts,priority:1"`
	ProbeID   uint      `json:"probe_id"`

	SrcAddr  string `json:"src_addr" gorm:"index:idx_denied_src"`
	DstAddr  string `json:"dst_addr" gorm:"index:idx_denied_dst"`
	SrcPort  uint16 `json:"src_port" gorm:"type:integer"`
	DstPort  uint16 `json:"dst_port" gorm:"type:integer"`
	Protocol uint8  `json:"protocol"`

	// SrcIntfRole is the source interface's role as the VENDOR reports it, when
	// it does (FortiGate srcintfrole; the filterlog projection has none and
	// leaves 0): 0 unknown, 1 wan, 2 lan, 3 dmz, 4 undefined. Better than the
	// flow CIDR guess (classify.Direction) when supplied — the deny_storm
	// variants split on it.
	SrcIntfRole uint8 `json:"src_intf_role" gorm:"default:0;not null"`
	// Subtype separates local-in denies (traffic TO the firewall's own IPs) from
	// transit/forward denies: 0 unknown, 1 local, 2 forward.
	Subtype uint8 `json:"subtype" gorm:"default:0;not null"`
	// Stored as the vendor supplies it: FortiGate emits full country NAMES
	// (e.g. "United States"), not ISO codes; filterlog carries no country.
	SrcCountry string `json:"src_country"`
	DstCountry string `json:"dst_country"`

	PolicyID   uint32 `json:"policy_id" gorm:"type:bigint"`
	PolicyName string `json:"policy_name"`
	Service    string `json:"service"`

	// Signal is the projection provenance: 1 = action="deny", 2 = block-policy
	// name pattern match on action="start" (the accept-log-drop scan convention).
	Signal uint8 `json:"signal" gorm:"default:1;not null"`

	// ThreatFlag mirrors FlowSample.ThreatFlag semantics for bits 0/1 only
	// (bit0 = src known-bad IP, bit1 = dst known-bad IP). Syslog carries no ASN,
	// so the ASN bits 2/8 are never set for denies.
	ThreatFlag uint8     `json:"threat_flag" gorm:"default:0;not null"`
	CreatedAt  time.Time `json:"created_at"`
}

func (DeniedEvent) TableName() string { return "denied_events" }

// DeniedEvent.SrcIntfRole enum — the vendor-reported interface role when one is
// supplied (FortiGate srcintfrole maps 1:1). Kept in models so both the
// projection (internal/deny) and detectors (internal/detect) agree.
const (
	IntfRoleUnknown   uint8 = 0
	IntfRoleWAN       uint8 = 1
	IntfRoleLAN       uint8 = 2
	IntfRoleDMZ       uint8 = 3
	IntfRoleUndefined uint8 = 4
)

// DeniedEvent.Subtype enum.
const (
	DenySubtypeUnknown uint8 = 0
	DenySubtypeLocal   uint8 = 1
	DenySubtypeForward uint8 = 2
)

// DeniedEvent.Signal enum.
const (
	DenySignalAction  uint8 = 1 // action="deny"
	DenySignalPattern uint8 = 2 // action="start" on a block-policy-name match
)

// NetEvent is one normalized network-class event (roadmap §1.2; migration
// v72). The columns are the normalize.Event fields of the network class, typed
// for Postgres: enums as smallint, addresses as inet / macaddr, country codes
// as char(2), vendor leftovers as jsonb. Every nullable column follows one
// rule — NULL = the vendor did not supply the field, 0 = the vendor supplied
// zero — so a pointer field here is nil exactly when the Event's is (a string
// column is NULL when the Event's string is empty). Activity, Action and
// ThreatFlag are value types on the Event and therefore NOT NULL here.
//
// The table is RANGE-partitioned on ts by DAY on Postgres (the one daily
// table; every other partitioned table is monthly) with a lookback equal to
// RETENTION_NET_EVENT_DAYS so the 30-day backfill never lands in the DEFAULT
// partition. ts is written in UTC: the COPY writer binds instants and the
// GORM fallback is the SQLite test lane. Retention is partition-drop only.
// The index tags are what partitionIndexPlan turns into the per-leaf index
// set — (device_id, ts), (ts), (rule_key, ts), (src_ip, ts) and (dst_ip, ts)
// — so a new index belongs here, never in a hand-written DDL list (LC-19).
// Every reader of the table selects on ts (rollup, retention, backfill probe
// and replace-mode delete) or on (device_id, ts) (device purge, device-scoped
// backfill). The (rule_key, ts), (src_ip, ts) and (dst_ip, ts) indexes were
// dropped by migration v80 after their one reader moved to net_event_rollups;
// the admin Events page (Phase 2, PR 1) reads them again, so migration v82
// re-adds them and they earn their write amplification back. An index belongs
// here only together with the query that uses it.
type NetEvent struct {
	ID       uint      `json:"id" gorm:"primaryKey"`
	Ts       time.Time `json:"ts" gorm:"index:idx_net_events_ts;index:idx_net_events_device_ts,priority:2;index:idx_net_events_rule_ts,priority:2;index:idx_net_events_src_ts,priority:2;index:idx_net_events_dst_ts,priority:2"`
	DeviceID uint      `json:"device_id" gorm:"index:idx_net_events_device_ts,priority:1"`
	ProbeID  uint      `json:"probe_id"`

	Activity      int16   `json:"activity" gorm:"not null;default:0"`
	Action        int16   `json:"action" gorm:"not null;default:0"`
	VendorEventID *string `json:"vendor_event_id"`

	// endpoints
	SrcIP     *string `json:"src_ip" gorm:"type:inet;index:idx_net_events_src_ts,priority:1"`
	SrcPort   *int32  `json:"src_port"`
	DstIP     *string `json:"dst_ip" gorm:"type:inet;index:idx_net_events_dst_ts,priority:1"`
	DstPort   *int32  `json:"dst_port"`
	Proto     *int16  `json:"proto"`
	SrcMAC    *string `json:"src_mac" gorm:"type:macaddr"`
	DstMAC    *string `json:"dst_mac" gorm:"type:macaddr"`
	SrcIf     *string `json:"src_if"`
	DstIf     *string `json:"dst_if"`
	SrcZone   *string `json:"src_zone"`
	DstZone   *string `json:"dst_zone"`
	SrcRole   *int16  `json:"src_role"`
	DstRole   *int16  `json:"dst_role"`
	Direction *int16  `json:"direction"`

	// rule (roadmap §1.3) — rule_key carries its tier prefix (u:/i:/n:/x:)
	RuleKey   *string `json:"rule_key" gorm:"index:idx_net_events_rule_ts,priority:1"`
	RuleUID   *string `json:"rule_uid"`
	RuleID    *int64  `json:"rule_id"`
	RuleName  *string `json:"rule_name"`
	RuleIndex *int32  `json:"rule_index"`
	Ruleset   *string `json:"ruleset"`

	// identity & app
	UserName    *string `json:"user_name"`
	UserGroup   *string `json:"user_group"`
	App         *string `json:"app"`
	AppCat      *string `json:"app_cat"`
	AppRisk     *int16  `json:"app_risk"`
	DevType     *string `json:"dev_type"`
	OSName      *string `json:"os_name"`
	SrcHostname *string `json:"src_hostname"`

	// counters
	BytesOut   *int64  `json:"bytes_out"`
	BytesIn    *int64  `json:"bytes_in"`
	PktsOut    *int64  `json:"pkts_out"`
	PktsIn     *int64  `json:"pkts_in"`
	DurationMS *int32  `json:"duration_ms"`
	SessionID  *string `json:"session_id"`

	// NAT
	NatSrcIP   *string `json:"nat_src_ip" gorm:"type:inet"`
	NatSrcPort *int32  `json:"nat_src_port"`
	NatDstIP   *string `json:"nat_dst_ip" gorm:"type:inet"`
	NatDstPort *int32  `json:"nat_dst_port"`

	// geo / threat
	SrcCountry *string `json:"src_country" gorm:"type:char(2)"`
	DstCountry *string `json:"dst_country" gorm:"type:char(2)"`
	ThreatFlag int16   `json:"threat_flag" gorm:"not null;default:0"`

	// web / dns
	URLHost  *string `json:"url_host"`
	URLPath  *string `json:"url_path"`
	DNSQName *string `json:"dns_qname" gorm:"column:dns_qname"`
	DNSQType *int16  `json:"dns_qtype" gorm:"column:dns_qtype"`
	WebCat   *string `json:"web_cat"`

	// provenance: the syslog_messages row the event came from (its PK is
	// (id, timestamp) on partitioned installs, hence both), and the vendor
	// leftovers the typed columns cannot hold, as a JSON object.
	RawID *int64     `json:"raw_id"`
	RawTS *time.Time `json:"raw_ts"`
	Extra *string    `json:"extra" gorm:"type:jsonb"`
}

func (NetEvent) TableName() string { return "net_events" }

// SecEvent is one normalized event of every class but network: finding,
// auth, config_change, vpn_session, device_health (roadmap §1.2; migration
// v72). Same NULL discipline as NetEvent. Monthly RANGE partitions on ts;
// retention is per class — config_change rows are kept forever by default
// (RETENTION_SEC_CONFIG_CHANGE_DAYS=0), the rest follow
// RETENTION_SEC_EVENT_DAYS — so the cleanup is a per-class batched delete
// and a partition drop only once every class in the partition has expired.
type SecEvent struct {
	ID       uint      `json:"id" gorm:"primaryKey"`
	Ts       time.Time `json:"ts" gorm:"index:idx_sec_events_ts;index:idx_sec_events_device_ts,priority:2;index:idx_sec_events_class_ts,priority:2"`
	DeviceID uint      `json:"device_id" gorm:"index:idx_sec_events_device_ts,priority:1"`
	ProbeID  uint      `json:"probe_id"`

	Class         int16   `json:"class" gorm:"not null;default:0;index:idx_sec_events_class_ts,priority:1"`
	Activity      int16   `json:"activity" gorm:"not null;default:0"`
	Action        int16   `json:"action" gorm:"not null;default:0"`
	Severity      *int16  `json:"severity"` // 0-10, CEF scale
	VendorEventID *string `json:"vendor_event_id"`

	SrcIP       *string `json:"src_ip" gorm:"type:inet"`
	SrcPort     *int32  `json:"src_port"`
	DstIP       *string `json:"dst_ip" gorm:"type:inet"`
	DstPort     *int32  `json:"dst_port"`
	Proto       *int16  `json:"proto"`
	SrcMAC      *string `json:"src_mac" gorm:"type:macaddr"`
	UserName    *string `json:"user_name"`
	UserGroup   *string `json:"user_group"`
	SrcHostname *string `json:"src_hostname"`

	AdminUser   *string `json:"admin_user"`
	AdminSrcIP  *string `json:"admin_src_ip" gorm:"type:inet"`
	AdminMethod *string `json:"admin_method"` // gui / ssh / api / console / cloud

	SigID     *string `json:"sig_id"`
	SigName   *string `json:"sig_name"`
	ThreatCat *string `json:"threat_cat"`
	FileHash  *string `json:"file_hash"`
	URLHost   *string `json:"url_host"`

	TunnelName *string `json:"tunnel_name"`
	TunnelType *string `json:"tunnel_type"`
	TunnelPeer *string `json:"tunnel_peer" gorm:"type:inet"`

	ConfigPath *string `json:"config_path"`
	ConfigObj  *string `json:"config_obj"`
	ConfigOld  *string `json:"config_old"`
	ConfigNew  *string `json:"config_new"`

	WANName     *string  `json:"wan_name"`
	MetricName  *string  `json:"metric_name"`
	MetricValue *float64 `json:"metric_value"`
	// Message is the vendor's human text, capped at SecEventMessageMax bytes.
	Message *string `json:"message"`

	RawID *int64     `json:"raw_id"`
	RawTS *time.Time `json:"raw_ts"`
	Extra *string    `json:"extra" gorm:"type:jsonb"`
}

func (SecEvent) TableName() string { return "sec_events" }

// SecEventMessageMax caps SecEvent.Message (roadmap §1.2: "≤512 B").
const SecEventMessageMax = 512

// NetEventRollup is one day of net_events per (device, rule, action,
// direction, app category, ruleset) — what policy analytics, zero-hit and
// reports read, so raw net_events can have a short TTL (roadmap §1.2; the
// ruleset / VDOM is in the key by operator decision). Written by
// RunNetEventRollupCycle: completed hours are folded in additively as they
// close, then each day is recomputed exactly from its partition once it is
// complete, which also makes distinct_src exact (a lower bound before that).
//
// The key columns are NOT NULL with the empty string / 0 for "not reported": a
// NULL in a unique index never conflicts with anything, so the additive
// upsert would otherwise insert a fresh row for every hour. day is UTC
// midnight (the DB buckets in UTC — Postgres under the DSN's TimeZone=UTC,
// SQLite's strftime), stored as a timestamp rather than a date so the two
// dialects compare it the same way.
type NetEventRollup struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	Day         time.Time `json:"day" gorm:"not null;uniqueIndex:idx_net_event_rollups_key,priority:1"`
	DeviceID    uint      `json:"device_id" gorm:"not null;uniqueIndex:idx_net_event_rollups_key,priority:2"`
	RuleKey     string    `json:"rule_key" gorm:"not null;default:'';uniqueIndex:idx_net_event_rollups_key,priority:3"`
	Action      int16     `json:"action" gorm:"not null;default:0;uniqueIndex:idx_net_event_rollups_key,priority:4"`
	Direction   int16     `json:"direction" gorm:"not null;default:0;uniqueIndex:idx_net_event_rollups_key,priority:5"`
	AppCat      string    `json:"app_cat" gorm:"not null;default:'';uniqueIndex:idx_net_event_rollups_key,priority:6"`
	Ruleset     string    `json:"ruleset" gorm:"not null;default:'';uniqueIndex:idx_net_event_rollups_key,priority:7"`
	Hits        int64     `json:"hits" gorm:"not null;default:0"`
	BytesIn     int64     `json:"bytes_in" gorm:"not null;default:0"`
	BytesOut    int64     `json:"bytes_out" gorm:"not null;default:0"`
	DistinctSrc int64     `json:"distinct_src" gorm:"not null;default:0"`
	// DistinctSrcExact is true once the day close recomputed DistinctSrc over
	// the whole day; false while the row is built from hour folds (a lower
	// bound), when the exact recompute exceeded its budget, or when the day
	// close was skipped after repeated failures.
	DistinctSrcExact bool      `json:"distinct_src_exact" gorm:"not null;default:false"`
	LastTs           time.Time `json:"last_ts"`
}

func (NetEventRollup) TableName() string { return "net_event_rollups" }

// FwRule is the rule catalog (roadmap §1.2): one row per (device, rule_key),
// fed by every normalized event that names a rule (Source 1), and later by
// the config-backup object parsers (2) and the collector's API poller (3),
// which is what resolves a UniFi rule index to a policy name. The four raw
// identity parts are kept beside the key so a re-key is an UPDATE here, never
// a rewrite of net_events. The natural key is the unique index (the surrogate
// id exists so the device purge's generic `id IN (...)` batches apply).
type FwRule struct {
	ID        uint    `json:"id" gorm:"primaryKey"`
	DeviceID  uint    `json:"device_id" gorm:"not null;uniqueIndex:idx_fw_rules_key,priority:1"`
	RuleKey   string  `json:"rule_key" gorm:"not null;uniqueIndex:idx_fw_rules_key,priority:2"`
	RuleUID   *string `json:"rule_uid"`
	RuleID    *int64  `json:"rule_id"`
	RuleName  *string `json:"rule_name"`
	RuleIndex *int32  `json:"rule_index"`
	Ruleset   *string `json:"ruleset"`
	// Source: 1 log / 2 config backup / 3 api (FwRuleSource*).
	Source    int16     `json:"source" gorm:"not null;default:1"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Enabled   *bool     `json:"enabled"`
	Position  *int32    `json:"position"`
	Extra     *string   `json:"extra" gorm:"type:jsonb"`
}

func (FwRule) TableName() string { return "fw_rules" }

// FwRule.Source enum.
const (
	FwRuleSourceLog          int16 = 1
	FwRuleSourceConfigBackup int16 = 2
	FwRuleSourceAPI          int16 = 3
)

// DeviceFieldObserved is the observed half of the capability matrix (roadmap
// §1.4): how many events of a class carried a non-NULL value for a field on
// a device, and when it was last seen. The ingest keeps the counts in memory
// and flushes them every few minutes (FlushFieldObserved upsert), so the
// table stays at devices × classes × fields rows.
type DeviceFieldObserved struct {
	ID       uint      `json:"id" gorm:"primaryKey"`
	DeviceID uint      `json:"device_id" gorm:"not null;uniqueIndex:idx_device_field_observed_key,priority:1"`
	Class    int16     `json:"class" gorm:"not null;uniqueIndex:idx_device_field_observed_key,priority:2"`
	Field    string    `json:"field" gorm:"not null;size:64;uniqueIndex:idx_device_field_observed_key,priority:3"`
	Count    int64     `json:"count" gorm:"not null;default:0"`
	LastSeen time.Time `json:"last_seen"`
}

func (DeviceFieldObserved) TableName() string { return "device_field_observed" }

type SyslogSummary struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	Timestamp      time.Time `json:"timestamp" gorm:"index;index:idx_syslog_summary_device_ts,priority:2"` // standalone + composite
	DeviceID       uint      `json:"device_id" gorm:"index:idx_syslog_summary_device_ts,priority:1"`
	IntervalType   string    `json:"interval_type" gorm:"size:4;index:idx_syslog_summary_interval,priority:1"` // "1h", "1d"
	Severity       int       `json:"severity" gorm:"index:idx_syslog_summary_severity"`                        // 6=Info, 7=Debug
	Facility       int       `json:"facility"`
	AppName        string    `json:"app_name"`        // first seen app name
	MessagePattern string    `json:"message_pattern"` // normalized message template
	Count          int64     `json:"count"`           // number of messages in this bucket
	SampleMessage  string    `json:"sample_message"`  // one example message for debugging
}

func (SyslogSummary) TableName() string { return "syslog_summaries" }

type FlowSample struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	Timestamp      time.Time `json:"timestamp" gorm:"index;index:idx_flow_device_ts,priority:2"`
	DeviceID       uint      `json:"device_id" gorm:"index;index:idx_flow_device_ts,priority:1"`
	ProbeID        uint      `json:"probe_id" gorm:"index"`
	SamplerAddress string    `json:"sampler_address"`
	// The uint32 fields below (and the uint16 ports further down) are pinned to
	// a Postgres column type WIDE ENOUGH for their unsigned range. GORM's
	// Postgres dialect picks a column type from a Go int's BIT WIDTH alone and
	// ignores signedness: uint32 -> `integer` (signed, max 2.15B) and uint16 ->
	// `smallint` (signed, max 32767). But sFlow sequence numbers routinely pass
	// 2^31 and ephemeral ports run to 65535, so realistic values overflow the
	// signed column and abort the ENTIRE pgx COPY batch with a 500 — the
	// collector then re-queues the same flows forever. bigint/integer hold the
	// full uint32/uint16 ranges. Migration v9 widens existing columns; these
	// tags fix fresh installs. See saveFlowSamplesPGX.
	SequenceNumber uint32 `json:"sequence_number" gorm:"type:bigint"`
	SamplingRate   uint32 `json:"sampling_rate" gorm:"type:bigint"`
	// AUDIT-034: idx_flow_src_addr / idx_flow_dst_addr back the connection
	// flow-stats queries, which filter with `src_addr LIKE ? OR dst_addr LIKE ?`
	// (cidrToLikePattern builds `192.168.1.%`-style prefixes). Without these
	// btree indexes every connection stats click was a full scan of
	// flow_samples. A prefix `LIKE 'x%'` is sargable on a btree, so these help
	// on both Postgres and SQLite.
	SrcAddr       string `json:"src_addr" gorm:"index:idx_flow_src_addr"`
	DstAddr       string `json:"dst_addr" gorm:"index:idx_flow_dst_addr"`
	SrcPort       uint16 `json:"src_port" gorm:"type:integer"`
	DstPort       uint16 `json:"dst_port" gorm:"type:integer"`
	Protocol      uint8  `json:"protocol"`
	Bytes         uint64 `json:"bytes"`
	Packets       uint64 `json:"packets"`
	InputIfIndex  uint32 `json:"input_if_index" gorm:"type:bigint"`
	OutputIfIndex uint32 `json:"output_if_index" gorm:"type:bigint"`
	TCPFlags      uint8  `json:"tcp_flags"`
	// Drops is the sFlow v5 §3.1.1 sample-pool drops counter for this
	// individual sample (RFC 3176). Non-zero values indicate the agent
	// had to drop packets between this sample and the previous one
	// because it couldn't keep up. The audit (2026-06-22,
	// taocp [MEDIUM] #5 + consolidated C-3) found this field was being
	// read by the collector parser and discarded; the server now
	// persists it so aggregate `drops_last_5m` per agent can drive
	// alerts and NOC widgets. omitempty keeps the wire contract
	// forward-compatible: pre-adopting collectors that don't send the
	// field see no JSON key and continue to function unchanged.
	Drops uint64 `json:"drops,omitempty" gorm:"column:drops;default:0;not null"`
	// AppCategory and Direction are ingest-time classification of the flow
	// (internal/classify), stored as narrow SMALLINT columns so the Flows page
	// can GROUP BY them directly. AppCategory is classify.Category (Web, DNS,
	// VPN, …); Direction is classify.Dir* (inbound/outbound/internal/external).
	// Both default 0 (Unknown) so pre-classification rows and any collector that
	// doesn't send them remain valid. Migration v11 adds the columns.
	AppCategory uint8 `json:"app_category" gorm:"column:app_category;default:0;not null"`
	Direction   uint8 `json:"direction" gorm:"column:direction;default:0;not null"`
	// ServicePort is the conversation's service side (classify.ServicePort):
	// the well-known or lower port, whichever end it is on, so a server's
	// replies (src 443 → dst 51234) count under 443 like its requests do. 0 when
	// both ports are ephemeral or the protocol has none. ClassRev is the
	// classification revision the row was stamped under (the internal-network
	// set it was classified against); 0 = not yet classified under any
	// revision. The server overwrites both at ingest — a collector cannot set
	// them — and ClassRev never leaves the server. Migration v68 adds both.
	// type:integer, not smallint: the uint16 signedness trap above.
	ServicePort uint16 `json:"service_port" gorm:"column:service_port;type:integer;default:0;not null"`
	ClassRev    uint16 `json:"-" gorm:"column:class_rev;type:integer;default:0;not null"`
	// ScopeLocal marks a flow as link-local/multicast/broadcast/loopback noise
	// (classify.ScopeLocal, true when either endpoint is scope-local). The Flows
	// page excludes it from top-talker charts. Computed server-side at ingest;
	// collectors never send it, so old rows and pre-adopting collectors default
	// false (visible). Migration v34 adds the column.
	ScopeLocal bool `json:"scope_local" gorm:"column:scope_local;default:false;not null"`
	// SrcCountry/DstCountry (ISO 3166-1 alpha-2) and SrcASN/DstASN are MaxMind
	// GeoLite2 enrichment stamped at ingest when GEOIP_ENABLED. Empty/0 when geo
	// is disabled, the DB lacks the IP, or the address is private (GeoLite2 maps
	// only public IPs). Migration v12 adds the columns. CHAR(2) keeps country
	// narrow; ASN is a uint32 -> bigint (AS numbers pass 2^16 and approach 2^32).
	SrcCountry string `json:"src_country,omitempty" gorm:"column:src_country;type:varchar(2)"`
	DstCountry string `json:"dst_country,omitempty" gorm:"column:dst_country;type:varchar(2)"`
	SrcASN     uint32 `json:"src_asn,omitempty" gorm:"column:src_asn;type:bigint;default:0;not null"`
	DstASN     uint32 `json:"dst_asn,omitempty" gorm:"column:dst_asn;type:bigint;default:0;not null"`
	// SrcASNOrg/DstASNOrg are the ASN organization/company names (e.g. "Google
	// LLC") from the GeoLite2/DB-IP ASN database, stamped at ingest alongside the
	// number — but ONLY when the number itself came from the geo DB. When a BGP AS
	// from the sFlow extended_gateway wins, the org is left empty rather than risk
	// pairing the geo DB's org with a different BGP AS number. Migration v32 adds
	// the columns.
	SrcASNOrg string `json:"src_asn_org,omitempty" gorm:"column:src_asn_org;type:text"`
	DstASNOrg string `json:"dst_asn_org,omitempty" gorm:"column:dst_asn_org;type:text"`
	// ThreatFlag is a bitfield set at ingest when an endpoint matches the
	// threat-intel feed (internal/threatintel): 1 = source IP is known-bad,
	// 2 = destination IP is known-bad, 4 = source ASN is known-bad, 8 =
	// destination ASN is known-bad. 0 = clean / no feed loaded. Migration v14
	// adds the column; the threat_intel detector aggregates rows where it is
	// non-zero, and the NOC threat lists split them by session initiator.
	ThreatFlag uint8 `json:"threat_flag,omitempty" gorm:"column:threat_flag;default:0;not null"`
	// ASPath / NextHop are BGP routing context from the collector's sFlow
	// extended_gateway parse (R5/migration v15), present only for BGP-speaking
	// samplers. ASPath is the space-separated dst AS path; NextHop is the BGP
	// next-hop address (varchar(45) holds IPv6). Both omitempty on the wire.
	ASPath  string `json:"as_path,omitempty" gorm:"column:as_path"`
	NextHop string `json:"next_hop,omitempty" gorm:"column:next_hop;type:varchar(45)"`
	// ---- Tranche 3 (NetFlow v5/v9 + IPFIX) columns, migration v29. All
	// additive omitempty: pre-1.3.0 collectors never send them (zero values =
	// sFlow semantics), pre-0.11.20 servers drop the unknown JSON keys.

	// FlowSource labels the exporting protocol: 0/absent = sFlow (and every
	// pre-adoption collector), 1 = NetFlow v5, 2 = NetFlow v9, 3 = IPFIX.
	// Ingest clamps unknown values to 0. Joins the rollup group key.
	FlowSource uint8 `json:"flow_source,omitempty" gorm:"column:flow_source;default:0;not null"`
	// FlowStart/FlowEnd bound the interval a NetFlow/IPFIX record aggregates
	// (active timeouts run to 30 min — a flow is NOT an instant). For sFlow
	// point samples both equal Timestamp. Timestamp stays = flow end for
	// chart compatibility; duration-aware bucketing is a Tranche 4 item.
	FlowStart *time.Time `json:"flow_start,omitempty" gorm:"column:flow_start"`
	FlowEnd   *time.Time `json:"flow_end,omitempty" gorm:"column:flow_end"`
	// FirewallEvent is IE 233 (NSEL/FortiGate): 0 none, 1 created, 2 deleted,
	// 3 denied, 4 alert, 5 update. Denied-flow visibility is the headline
	// NetFlow-over-sFlow win; denied/create records legally carry 0 bytes.
	FirewallEvent uint8 `json:"firewall_event,omitempty" gorm:"column:firewall_event;default:0;not null"`
	// FlowEndReason is IE 136; 2 = active timeout (the flow CONTINUES in a
	// later record) — required for Tranche 4 flow stitching.
	FlowEndReason uint8 `json:"flow_end_reason,omitempty" gorm:"column:flow_end_reason;default:0;not null"`
	// Post-NAT tuple (IEs 225-228/281-282, ASA legacy 40001-40004): what the
	// flow looked like AFTER translation. Empty/0 when the exporter is not
	// NATing or doesn't report it.
	PostNATSrcAddr string `json:"post_nat_src_addr,omitempty" gorm:"column:post_nat_src_addr;type:varchar(45)"`
	PostNATDstAddr string `json:"post_nat_dst_addr,omitempty" gorm:"column:post_nat_dst_addr;type:varchar(45)"`
	PostNATSrcPort uint16 `json:"post_nat_src_port,omitempty" gorm:"column:post_nat_src_port;type:integer;default:0;not null"`
	PostNATDstPort uint16 `json:"post_nat_dst_port,omitempty" gorm:"column:post_nat_dst_port;type:integer;default:0;not null"`
	// ICMPTypeCode is IE 32/139 (type*256+code) for protocol 1/58 rows; the
	// port columns are zeroed for ICMP by convention (both parsers).
	ICMPTypeCode uint16 `json:"icmp_type_code,omitempty" gorm:"column:icmp_type_code;type:integer;default:0;not null"`
	// TOS is IE 5 (or the v5 tos byte).
	TOS uint8 `json:"tos,omitempty" gorm:"column:tos;default:0;not null"`
	// SrcVLAN/DstVLAN are IEs 58/59 (sFlow extended_switch to follow later).
	SrcVLAN uint16 `json:"src_vlan,omitempty" gorm:"column:src_vlan;type:integer;default:0;not null"`
	DstVLAN uint16 `json:"dst_vlan,omitempty" gorm:"column:dst_vlan;type:integer;default:0;not null"`
	// AppName is the EXPORTER's application identification (PAN App-ID 56701,
	// FortiGate app options) — vendor truth that outranks the port heuristic
	// in app_category when present.
	AppName string `json:"app_name,omitempty" gorm:"column:app_name;type:varchar(64)"`

	// BGPSrcAS / BGPDstAS are inbound-only (gorm:"-", not persisted): the
	// collector sends src_as/dst_as from extended_gateway, and at ingest they
	// take precedence over the GeoLite2 ASN lookup, populating SrcASN/DstASN.
	BGPSrcAS uint32 `json:"src_as,omitempty" gorm:"-"`
	BGPDstAS uint32 `json:"dst_as,omitempty" gorm:"-"`

	CreatedAt time.Time `json:"created_at"`
}

// Flow source labels (FlowSample.FlowSource / FlowRollup.FlowSource).
const (
	FlowSourceSFlow     = 0
	FlowSourceNetFlowV5 = 1
	FlowSourceNetFlowV9 = 2
	FlowSourceIPFIX     = 3
	// FlowSourceMax is the ingest clamp ceiling — bump when a new source ships.
	FlowSourceMax = FlowSourceIPFIX
)

// FirewallEvent values (IE 233).
const (
	FirewallEventNone    = 0
	FirewallEventCreated = 1
	FirewallEventDeleted = 2
	FirewallEventDenied  = 3
	FirewallEventAlert   = 4
	FirewallEventUpdate  = 5
)

func (FlowSample) TableName() string { return "flow_samples" }

// ThreatIntel is one entry in the known-bad address feed: a CIDR (or single
// IP as /32 or /128) tagged with a category and severity, optionally expiring.
// Loaded into the in-memory threatintel.Matcher and consulted at ingest to set
// FlowSample.ThreatFlag. Curated via the admin threat-intel API (manual or
// automation/feed-loader). Added in migration v14. Not partitioned — the row
// count is the size of the feed, not the flow firehose.
type ThreatIntel struct {
	ID        uint       `json:"id" gorm:"primaryKey"`
	CIDR      string     `json:"cidr" gorm:"column:cidr;size:64;uniqueIndex:idx_threat_cidr_src,priority:1"` // "203.0.113.0/24" or "203.0.113.9/32"
	Category  string     `json:"category" gorm:"size:32"`                                                    // e.g. "malware","c2","scanner","tor"
	Source    string     `json:"source" gorm:"size:64;uniqueIndex:idx_threat_cidr_src,priority:2"`
	Severity  string     `json:"severity" gorm:"size:8"` // info | warning | critical
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
	ExpiresAt *time.Time `json:"expires_at" gorm:"index"` // nil = never expires
	CreatedAt time.Time  `json:"created_at"`
}

func (ThreatIntel) TableName() string { return "threat_intel" }

// ThreatFeedStatus records the outcome of the most recent fetch of one threat
// feed source, so the admin UI can show which feeds ran, when, how many
// indicators each contributed, and any error — the poller (writer) and API
// (reader) are separate processes, so this must be persisted, not in-memory.
// Keyed by Source (one row per feed name). Added in migration v31.
type ThreatFeedStatus struct {
	Source       string    `json:"source" gorm:"primaryKey;size:64"`
	URL          string    `json:"url" gorm:"size:512"`
	Category     string    `json:"category" gorm:"size:32"`
	Severity     string    `json:"severity" gorm:"size:8"`
	Kind         string    `json:"kind" gorm:"size:8"` // "ip" | "asn"
	EntryCount   int       `json:"entry_count"`
	LastError    string    `json:"last_error" gorm:"size:512"`
	LastSyncAt   time.Time `json:"last_sync_at"`
	LastDuration int       `json:"last_duration_ms" gorm:"column:last_duration_ms"`
	// Enabled is the admin toggle (v0.11.46). Disabling a feed purges its
	// indicators and stops it syncing. Kept OUT of UpsertThreatFeedStatus's update
	// set so periodic status syncs never clobber the operator's choice.
	Enabled bool `json:"enabled" gorm:"default:true"`
}

func (ThreatFeedStatus) TableName() string { return "threat_feed_status" }

// FlowSourceSuppression silences a specific attacking source IP for a window
// (v0.11.46): while `SuppressedUntil` is in the future, that source raises no new
// SFLOW_SECURITY / SFLOW_SECURITY_DIGEST alerts (its detections are acked so they
// don't flood the NOC card). One active row per source (unique src_addr, upsert
// extends the window).
type FlowSourceSuppression struct {
	ID               uint      `json:"id" gorm:"primaryKey"`
	SrcAddr          string    `json:"src_addr" gorm:"column:src_addr;size:45;uniqueIndex"`
	SuppressedUntil  time.Time `json:"suppressed_until" gorm:"index"`
	SuppressedBy     string    `json:"suppressed_by" gorm:"size:255"`
	SuppressedReason string    `json:"suppressed_reason" gorm:"type:text"`
	CreatedAt        time.Time `json:"created_at"`
}

func (FlowSourceSuppression) TableName() string { return "flow_source_suppressions" }

// FlowInterfaceCounter is one sFlow interface counter sample (counters_sample /
// if_counters) pushed by the collector — the agent-reported equivalent of the
// SNMP interface_stats poll: ifSpeed plus cumulative in/out octets, errors, and
// discards for one interface at one instant. The server uses it as a bandwidth
// source (and ifSpeed for the capacity detector) when SNMP is unavailable or
// host-restricted. Added in migration v16, schema_version 2. Not partitioned —
// retention-pruned alongside flow_samples (CleanupOldData); the row rate is
// per-interface-per-sample-cycle, far below the flow firehose.
type FlowInterfaceCounter struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	Timestamp      time.Time `json:"timestamp" gorm:"index:idx_ficnt_dev_ts,priority:2"`
	DeviceID       uint      `json:"device_id" gorm:"index:idx_ficnt_dev_ts,priority:1"`
	ProbeID        uint      `json:"probe_id"`
	SamplerAddress string    `json:"sampler_address"`
	IfIndex        uint32    `json:"if_index" gorm:"type:bigint;index:idx_ficnt_dev_ts,priority:3"`
	IfType         uint32    `json:"if_type" gorm:"type:bigint"`
	IfSpeed        uint64    `json:"if_speed"` // bits/sec
	IfDirection    uint32    `json:"if_direction" gorm:"type:bigint"`
	IfStatus       uint32    `json:"if_status" gorm:"type:bigint"`
	InOctets       uint64    `json:"in_octets"`
	InErrors       uint64    `json:"in_errors"`
	InDiscards     uint64    `json:"in_discards"`
	OutOctets      uint64    `json:"out_octets"`
	OutErrors      uint64    `json:"out_errors"`
	OutDiscards    uint64    `json:"out_discards"`
	CreatedAt      time.Time `json:"created_at"`
}

func (FlowInterfaceCounter) TableName() string { return "flow_if_counters" }

// AgentDrops is a rolling-window aggregate of sFlow agent drops, the
// running counter of packets the agent had to discard because it
// couldn't keep up with the sampled rate (sFlow v5 §3.1.1).
//
// One row per (agent, sampling_rate) tuple per minute-window (the
// caller buckets). The audit (2026-06-22, taocp [MEDIUM] #5
// + consolidated C-3) found this data was previously invisible —
// agent-side congestion was undetectable. Storing it here lets alert
// policies fire on `drops_last_5m` and surfaces it in the NOC strip.
//
// The flow_agent_drops table is intentionally NOT partitioned. Per-(agent, sampling_rate)
// row count is bounded by the number of monitored agents (typical
// deployments: tens to low hundreds); no monthly rollup needed.
type AgentDrops struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	AgentAddress string    `json:"agent_address" gorm:"size:64;index:idx_agent_drops_lookup,priority:1"`
	SamplingRate uint32    `json:"sampling_rate" gorm:"index:idx_agent_drops_lookup,priority:2"`
	WindowStart  time.Time `json:"window_start" gorm:"index:idx_agent_drops_lookup,priority:3;index:idx_agent_drops_window"`
	DropsCount   uint64    `json:"drops_count"`
	CreatedAt    time.Time `json:"created_at"`
}

func (AgentDrops) TableName() string { return "flow_agent_drops" }

type FlowRollup struct {
	ID              uint      `json:"id" gorm:"primaryKey"`
	Timestamp       time.Time `json:"timestamp" gorm:"index:idx_rollup_lookup,priority:3;index:idx_rollup_interval_ts,priority:2"`
	DeviceID        uint      `json:"device_id" gorm:"index:idx_rollup_lookup,priority:1"`
	IntervalType    string    `json:"interval_type" gorm:"size:4;index:idx_rollup_lookup,priority:2;index:idx_rollup_interval_ts,priority:1"` // "5m","1h","1d"
	SrcAddr         string    `json:"src_addr"`
	DstAddr         string    `json:"dst_addr"`
	DstPort         uint16    `json:"dst_port"`
	Protocol        uint8     `json:"protocol"`
	BytesSum        uint64    `json:"bytes_sum"`
	PacketsSum      uint64    `json:"packets_sum"`
	FlowCount       int64     `json:"flow_count"`
	SamplingRateAvg float64   `json:"sampling_rate_avg"`
	// AppCategory and Direction carry the ingest-time classification through the
	// rollup so the Flows page's By-Application / By-Direction views survive
	// after raw flow_samples are rolled up. They're part of the rollup GROUP BY;
	// because both are functionally determined by (src,dst,port,proto) they do
	// not increase rollup cardinality. Migration v11 adds the columns.
	AppCategory uint8 `json:"app_category" gorm:"column:app_category;default:0;not null"`
	Direction   uint8 `json:"direction" gorm:"column:direction;default:0;not null"`
	// ServicePort and ClassRev carry the ingest-time service port and
	// classification revision (see FlowSample) through the rollup. Both are
	// GROUP BY keys. Unlike direction, service_port is NOT functionally
	// determined by the key — rollups keep no src_port — but it can only take
	// the dst_port or the one source port the conversation's server side uses,
	// so it adds a small, bounded number of groups. class_rev keeps rows
	// classified under different revisions from ever merging in a promotion.
	// Migration v68 adds both.
	ServicePort uint16 `json:"service_port" gorm:"column:service_port;type:integer;default:0;not null"`
	ClassRev    uint16 `json:"-" gorm:"column:class_rev;type:integer;default:0;not null"`
	// ScopeLocal carries the ingest-time scope-local flag through the rollup so
	// the Flows page's scope-local exclusion survives after raw samples age out.
	// Part of the rollup GROUP BY; functionally determined by (src_addr, dst_addr)
	// so it adds no rollup cardinality (same argument as direction). Migration v34
	// adds the column.
	ScopeLocal bool `json:"scope_local" gorm:"column:scope_local;default:false;not null"`
	// DstCountry/DstASN carry the destination geo enrichment through the rollup
	// so the Top Countries / Top ASNs views survive after raw samples age out.
	// Destination only: those views are about where traffic is going. Both are
	// functionally determined by dst_addr (already a GROUP BY key) so they add
	// no rollup cardinality. Migration v12 adds the columns.
	DstCountry string `json:"dst_country,omitempty" gorm:"column:dst_country;type:varchar(2)"`
	DstASN     uint32 `json:"dst_asn,omitempty" gorm:"column:dst_asn;type:bigint;default:0;not null"`
	// FlowSource carries the exporting-protocol label through the rollup so
	// the Flows page source filter survives past the raw retention window.
	// Unlike app_category it is NOT functionally determined by the group key —
	// it multiplies groups by the number of sources actually in use for that
	// conversation (realistically 1, hard-capped at 4 by the ingest clamp).
	// Migration v29 adds the column.
	FlowSource uint8 `json:"flow_source,omitempty" gorm:"column:flow_source;default:0;not null"`
	// FirewallEvent carries the IE 233 event label (0 none, 3 denied, …)
	// through the rollup so denied-flow visibility — the headline NetFlow win —
	// survives the 1h raw collapse instead of being erased into an anonymous
	// flow_count. Group-key treatment mirrors flow_source: a conversation
	// realistically produces 1-2 distinct event values (hard-capped at 6), so
	// cardinality stays bounded. Per-flow forensics (post-NAT tuple, app_name,
	// flow_start/flow_end) intentionally do NOT join the rollup — the raw
	// window is the forensic window; longer raw retention is the planned
	// RETENTION_FLOW_RAW env (design record §6, Tranche 12 F79). Migration v30.
	FirewallEvent uint8 `json:"firewall_event,omitempty" gorm:"column:firewall_event;default:0;not null"`
}

func (FlowRollup) TableName() string { return "flow_rollups" }

// ---------------------------------------------------------------------------
// Flow summary: the pre-aggregate that makes wide windows answerable.
//
// WHY THIS EXISTS. flow_rollups is a rollup in name only. Its group key is 13
// columns wide and includes src_addr, dst_addr and dst_port, so every
// conversation stays its own row: 118M rows / 21 GB on production, with the 1h
// tier alone holding 70M rows over 28 days (~104,000 distinct conversation keys
// per hourly bucket). Aggregating it is the cost — a bare SUM measures 12.9s at
// 7 days and 19.5s at 90 days, and the Flows page issues roughly two dozen
// queries against a 30-second response budget. No index, no plan tuning and no
// partitioning changes that; only pre-aggregation does.
//
// Measured on production, these three tables cover the ENTIRE retained history
// (six months) in under a million rows, against 118M — and reproduce bytes,
// packets and flow counts EXACTLY.
//
// WHY THREE TABLES. The dimensions split into two populations that cannot share
// a shape:
//   - Low cardinality (protocol ~11, app_category 14, direction 3, country ~200,
//     flow_source, firewall_event). Stored as a full cross product in
//     FlowSummary, so ANY combination of them can be filtered and grouped —
//     including the protocol pill row, which a one-dimension-per-row design
//     would have forced back onto the slow path. Measured at 11,384 rows per
//     24h; adding dst_asn (10,961 distinct) would inflate it to 91k/day, which
//     is why ASN is not in the cube.
//   - High cardinality (src_addr 339,032 distinct in 24h, dst_addr, dst_port,
//     dst_asn, and the conversation tuple). Stored as per-bucket top-N in
//     FlowSummaryTop.
// Neither shape can carry a distinct COUNT, so per-bucket scalars live in
// FlowSummaryBucket.

// FlowSummary is the low-cardinality cube: one row per bucket per device per
// combination of the classification dimensions. Totals, packets, throughput,
// by-protocol, by-application, by-direction, by-country, local-traffic and the
// bandwidth chart all come from here, under any filter over these columns.
//
// Timestamp+IntervalType form a two-tier ladder mirroring flow_rollups: "1h"
// for the recent span, "1d" beyond it. That is not a preference — the 1h rollup
// tier only reaches back 28 days and everything older exists ONLY at day
// resolution in the 1d tier, so hourly summary rows cannot be reconstructed for
// it. The tiers are disjoint, so summing across them cannot double-count.
type FlowSummary struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	Timestamp    time.Time `json:"timestamp" gorm:"uniqueIndex:idx_flow_summary_key,priority:2;index:idx_flow_summary_scan,priority:2"`
	IntervalType string    `json:"interval_type" gorm:"size:4;uniqueIndex:idx_flow_summary_key,priority:1;index:idx_flow_summary_scan,priority:1"` // "1h","1d"
	DeviceID     uint      `json:"device_id" gorm:"uniqueIndex:idx_flow_summary_key,priority:3"`

	Protocol      uint8  `json:"protocol" gorm:"uniqueIndex:idx_flow_summary_key,priority:4;default:0;not null"`
	AppCategory   uint8  `json:"app_category" gorm:"uniqueIndex:idx_flow_summary_key,priority:5;default:0;not null"`
	Direction     uint8  `json:"direction" gorm:"uniqueIndex:idx_flow_summary_key,priority:6;default:0;not null"`
	ScopeLocal    bool   `json:"scope_local" gorm:"uniqueIndex:idx_flow_summary_key,priority:7;default:false;not null"`
	DstCountry    string `json:"dst_country,omitempty" gorm:"type:varchar(2);uniqueIndex:idx_flow_summary_key,priority:8"`
	FlowSource    uint8  `json:"flow_source" gorm:"uniqueIndex:idx_flow_summary_key,priority:9;default:0;not null"`
	FirewallEvent uint8  `json:"firewall_event" gorm:"uniqueIndex:idx_flow_summary_key,priority:10;default:0;not null"`

	BytesSum   uint64 `json:"bytes_sum"`
	PacketsSum uint64 `json:"packets_sum"`
	FlowCount  int64  `json:"flow_count"`
	// No sampling column here on purpose. The page reports a sampling RANGE, not
	// a weighted average (averaging across a sampling-regime change yields a rate
	// that never existed), and the range lives in FlowSummaryBucket. A
	// bytes-weighted numerator here would be a column nothing reads.
}

func (FlowSummary) TableName() string { return "flow_summaries" }

// FlowSummaryTop holds per-bucket top-N for the high-cardinality dimensions,
// which cannot go in the cube without destroying its size.
//
// N MATTERS AND IS NOT NEGOTIABLE DOWNWARD. A window's top-10 is a merge of
// per-bucket top-Ns, and the error bound is the sum of each bucket's Nth value.
// Measured over 24h of hourly buckets on production:
//
//	dimension      bound@N=10   bound@N=50   true #10
//	src_addr        1,286 MB       10 MB      2,607 MB
//	conversation    1,565 MB       43 MB      2,023 MB
//	dst_port        1,094 MB       55 MB        562 MB
//
// At N=10 the port bound EXCEEDS the true #10, so a merged top-10 can simply be
// wrong. At N=50 it is about a tenth of it. See flowSummaryTopN.
//
// Value is the dimension's value as text (an address, a port number, an "ASxxx"
// label, or "src|dst|port|proto" for a conversation) so one table serves all of
// them; the reader formats it per Dimension.
type FlowSummaryTop struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	Timestamp    time.Time `json:"timestamp" gorm:"uniqueIndex:idx_flow_summary_top_key,priority:3;index:idx_flow_summary_top_scan,priority:3"`
	IntervalType string    `json:"interval_type" gorm:"size:4;uniqueIndex:idx_flow_summary_top_key,priority:1;index:idx_flow_summary_top_scan,priority:1"`
	DeviceID     uint      `json:"device_id" gorm:"uniqueIndex:idx_flow_summary_top_key,priority:4"`
	ScopeLocal   bool      `json:"scope_local" gorm:"uniqueIndex:idx_flow_summary_top_key,priority:5;default:false;not null"`
	// Dimension is one of the flowSummaryDim* constants.
	Dimension string `json:"dimension" gorm:"size:16;uniqueIndex:idx_flow_summary_top_key,priority:2;index:idx_flow_summary_top_scan,priority:2"`
	Value     string `json:"value" gorm:"uniqueIndex:idx_flow_summary_top_key,priority:6"`

	BytesSum   uint64 `json:"bytes_sum"`
	PacketsSum uint64 `json:"packets_sum"`
	FlowCount  int64  `json:"flow_count"`
}

func (FlowSummaryTop) TableName() string { return "flow_summary_tops" }

// FlowSummaryBucket carries the per-bucket scalars that neither of the other
// two shapes can express: exact distinct address counts (not derivable from a
// top-N list) and the sampling range.
//
// Window-level distinct counts remain approximate — the union of per-bucket
// distinct sets is not their sum — so the reader reports them as an upper bound
// and marks the result approximate, exactly as the live path already does when
// it sums the raw and rolled-up tiers.
type FlowSummaryBucket struct {
	ID           uint      `json:"id" gorm:"primaryKey"`
	Timestamp    time.Time `json:"timestamp" gorm:"uniqueIndex:idx_flow_summary_bucket_key,priority:2;index:idx_flow_summary_bucket_scan,priority:2"`
	IntervalType string    `json:"interval_type" gorm:"size:4;uniqueIndex:idx_flow_summary_bucket_key,priority:1;index:idx_flow_summary_bucket_scan,priority:1"`
	DeviceID     uint      `json:"device_id" gorm:"uniqueIndex:idx_flow_summary_bucket_key,priority:3"`
	ScopeLocal   bool      `json:"scope_local" gorm:"uniqueIndex:idx_flow_summary_bucket_key,priority:4;default:false;not null"`

	DistinctSrc     int64   `json:"distinct_src"`
	DistinctDst     int64   `json:"distinct_dst"`
	SamplingRateMin float64 `json:"sampling_rate_min"`
	SamplingRateMax float64 `json:"sampling_rate_max"`
}

func (FlowSummaryBucket) TableName() string { return "flow_summary_buckets" }

// FlowDetection is one finding from the sFlow detection engine (internal/detect),
// run periodically by the poller over a recent window of flow_samples. Each row
// is a good-vs-bad traffic verdict (security / operational / policy) that the
// NOC can review, independent of whether it also fired an alert (sub-threshold
// signal is still persisted). The table is intentionally NOT partitioned: row
// volume is bounded by detector count × distinct targets × cycles, far below the
// raw-flow firehose, like flow_agent_drops. Added in migration v13.
type FlowDetection struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	DetectedAt  time.Time `json:"detected_at" gorm:"index:idx_flowdet_time;index:idx_flowdet_unack,priority:2"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Detector    string    `json:"detector" gorm:"size:32;index:idx_flowdet_cat,priority:2"` // e.g. "cleartext"
	Category    string    `json:"category" gorm:"size:16;index:idx_flowdet_cat,priority:1"` // security | operational | policy
	Severity    string    `json:"severity" gorm:"size:8"`                                   // info | warning | critical
	DeviceID    uint      `json:"device_id" gorm:"index"`                                   // 0 when agent/cross-device
	SrcAddr     string    `json:"src_addr"`
	DstAddr     string    `json:"dst_addr"`
	DstPort     uint16    `json:"dst_port" gorm:"type:integer"`
	Protocol    uint8     `json:"protocol"`
	Score       float64   `json:"score"` // magnitude (bytes/flows/pct) for ranking
	Message     string    `json:"message"`
	DedupKey    string    `json:"dedup_key" gorm:"size:128;index"` // stable key for cooldown + dedup
	Details     string    `json:"details" gorm:"type:text"`        // JSON-encoded structured context
	// AlertID links this detection to the alert that represents it ("single feed":
	// once a detection is escalated to an alert it lives on the Alerts page, not
	// the sFlow detections card). NULL = raw/sub-threshold detection shown as NOC
	// context. Also the src-discriminating handle the alert engine uses to find an
	// event's still-open alert across overlapping detection cycles. Migration v32.
	AlertID      *uint      `json:"alert_id,omitempty" gorm:"index:idx_flowdet_alert,where:alert_id IS NULL"`
	Acknowledged bool       `json:"acknowledged" gorm:"default:false;index:idx_flowdet_unack,priority:1"`
	ResolvedAt   *time.Time `json:"resolved_at"`
	CreatedAt    time.Time  `json:"created_at"`
}

func (FlowDetection) TableName() string { return "flow_detections" }

type SiteDatabase struct {
	ID           uint       `json:"id" gorm:"primaryKey"`
	SiteID       uint       `json:"site_id" gorm:"uniqueIndex;not null"`
	Site         *Site      `json:"site,omitempty" gorm:"foreignKey:SiteID"`
	DatabasePath string     `json:"database_path" gorm:"not null"`
	IsRemote     bool       `json:"is_remote" gorm:"default:false"`
	LastSync     *time.Time `json:"last_sync"`
	Status       string     `json:"status" gorm:"default:active"` // active, syncing, error
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func (SiteDatabase) TableName() string { return "site_databases" }

type SiteDevice struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	SiteDatabaseID uint      `json:"site_database_id" gorm:"index;not null"`
	LocalID        uint      `json:"local_id"` // ID from the site-specific database
	Name           string    `json:"name" gorm:"not null"`
	Hostname       string    `json:"hostname"`
	IPAddress      string    `json:"ip_address" gorm:"not null"`
	SNMPPort       int       `json:"snmp_port" gorm:"default:161"`
	SNMPCommunity  string    `json:"snmp_community"`
	SNMPVersion    string    `json:"snmp_version" gorm:"default:2c"`
	Enabled        bool      `json:"enabled" gorm:"default:true"`
	Location       string    `json:"location"`
	Description    string    `json:"description"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (SiteDevice) TableName() string { return "site_devices" }

type SiteSystemStatus struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	SiteDatabaseID uint      `json:"site_database_id" gorm:"index;not null"`
	Timestamp      time.Time `json:"timestamp" gorm:"index"`
	DeviceID       uint      `json:"device_id" gorm:"index"`
	Hostname       string    `json:"hostname"`
	Version        string    `json:"version"`
	CPUUsage       float64   `json:"cpu_usage"`
	MemoryUsage    float64   `json:"memory_usage"`
	MemoryTotal    uint64    `json:"memory_total"`
	DiskUsage      float64   `json:"disk_usage"`
	DiskTotal      uint64    `json:"disk_total"`
	SessionCount   int       `json:"session_count"`
	Uptime         uint64    `json:"uptime"`
	CreatedAt      time.Time `json:"created_at"`
}

func (SiteSystemStatus) TableName() string { return "site_system_status" }

type SiteInterfaceStats struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	SiteDatabaseID uint      `json:"site_database_id" gorm:"index;not null"`
	Timestamp      time.Time `json:"timestamp" gorm:"index"`
	DeviceID       uint      `json:"device_id" gorm:"index"`
	Name           string    `json:"name"`
	Index          int       `json:"index"`
	Type           int       `json:"type"`
	Speed          uint64    `json:"speed"`
	Status         string    `json:"status"`
	InBytes        uint64    `json:"in_bytes"`
	InPackets      uint64    `json:"in_packets"`
	InErrors       uint64    `json:"in_errors"`
	InDiscards     uint64    `json:"in_discards"`
	OutBytes       uint64    `json:"out_bytes"`
	OutPackets     uint64    `json:"out_packets"`
	OutErrors      uint64    `json:"out_errors"`
	OutDiscards    uint64    `json:"out_discards"`
	AdminStatus    string    `json:"admin_status"`
	Description    string    `json:"description"`
	Alias          string    `json:"alias"`
	MTU            int       `json:"mtu"`
	MACAddress     string    `json:"mac_address"`
	TypeName       string    `json:"type_name"`
	HighSpeed      uint64    `json:"high_speed"`
	VLANID         int       `json:"vlan_id"`
	CreatedAt      time.Time `json:"created_at"`
}

func (SiteInterfaceStats) TableName() string { return "site_interface_stats" }

type SiteTrapEvent struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	SiteDatabaseID uint      `json:"site_database_id" gorm:"index;not null"`
	Timestamp      time.Time `json:"timestamp" gorm:"index"`
	DeviceID       uint      `json:"device_id" gorm:"index"`
	SourceIP       string    `json:"source_ip"`
	TrapOID        string    `json:"trap_oid"`
	TrapType       string    `json:"trap_type"`
	Severity       string    `json:"severity"`
	Message        string    `json:"message"`
	Processed      bool      `json:"processed"`
	CreatedAt      time.Time `json:"created_at"`
}

func (SiteTrapEvent) TableName() string { return "site_trap_events" }

type SiteAlert struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	SiteDatabaseID uint      `json:"site_database_id" gorm:"index;not null"`
	Timestamp      time.Time `json:"timestamp" gorm:"index"`
	DeviceID       uint      `json:"device_id" gorm:"index"`
	AlertType      string    `json:"alert_type"`
	Severity       string    `json:"severity"`
	Message        string    `json:"message"`
	MetricName     string    `json:"metric_name"`
	Threshold      float64   `json:"threshold"`
	CurrentValue   float64   `json:"current_value"`
	Notified       bool      `json:"notified"`
	Acknowledged   bool      `json:"acknowledged"`
	CreatedAt      time.Time `json:"created_at"`
}

func (SiteAlert) TableName() string { return "site_alerts" }

type SitePingResult struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	SiteDatabaseID uint      `json:"site_database_id" gorm:"index;not null"`
	Timestamp      time.Time `json:"timestamp" gorm:"index"`
	DeviceID       uint      `json:"device_id" gorm:"index"`
	ProbeID        uint      `json:"probe_id" gorm:"index"`
	TargetIP       string    `json:"target_ip"`
	Success        bool      `json:"success"`
	Latency        float64   `json:"latency"`
	PacketLoss     float64   `json:"packet_loss"`
	TTL            int       `json:"ttl"`
	ErrorMessage   string    `json:"error_message"`
	CreatedAt      time.Time `json:"created_at"`
}

func (SitePingResult) TableName() string { return "site_ping_results" }

type SitePingStats struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	SiteDatabaseID uint      `json:"site_database_id" gorm:"index;not null"`
	DeviceID       uint      `json:"device_id" gorm:"index"`
	ProbeID        uint      `json:"probe_id" gorm:"index"`
	TargetIP       string    `json:"target_ip"`
	MinLatency     float64   `json:"min_latency"`
	MaxLatency     float64   `json:"max_latency"`
	AvgLatency     float64   `json:"avg_latency"`
	PacketLoss     float64   `json:"packet_loss"`
	Samples        int       `json:"samples"`
	UpdatedAt      time.Time `json:"updated_at"`
	CreatedAt      time.Time `json:"created_at"`
}

func (SitePingStats) TableName() string { return "site_ping_stats" }

type IRCServer struct {
	ID               uint         `json:"id" gorm:"primaryKey"`
	Name             string       `json:"name" gorm:"column:name;not null"`
	ServerHost       string       `json:"server_host" gorm:"column:server_host;not null"`
	ServerPort       int          `json:"server_port" gorm:"column:server_port;default:6667"`
	UseTLS           bool         `json:"use_tls" gorm:"column:use_tls;default:false"`
	Nick             string       `json:"nick" gorm:"column:nick;not null"`
	NickServPassword string       `json:"nickserv_password" gorm:"column:nickserv_password"`
	NickServIdentify bool         `json:"nickserv_identify" gorm:"column:nickserv_identify;default:false"`
	Username         string       `json:"username" gorm:"column:username"`
	RealName         string       `json:"real_name" gorm:"column:real_name"`
	ServerPassword   string       `json:"server_password" gorm:"column:server_password"`
	SASLEnabled      bool         `json:"sasl_enabled" gorm:"column:sasl_enabled;default:false"`
	SASLUsername     string       `json:"sasl_username" gorm:"column:sasl_username"`
	SASLPassword     string       `json:"sasl_password" gorm:"column:sasl_password"`
	Channels         []IRCChannel `json:"channels,omitempty" gorm:"foreignKey:ServerID"`
	Enabled          bool         `json:"enabled" gorm:"column:enabled;default:true"`
	Status           string       `json:"status" gorm:"column:status;default:disconnected"`
	LastConnected    *time.Time   `json:"last_connected" gorm:"column:last_connected"`
	LastError        string       `json:"last_error" gorm:"column:last_error"`
	AutoReconnect    bool         `json:"auto_reconnect" gorm:"column:auto_reconnect;default:true"`
	ReconnectDelay   int          `json:"reconnect_delay" gorm:"column:reconnect_delay;default:30"`
	CreatedAt        time.Time    `json:"created_at"`
	UpdatedAt        time.Time    `json:"updated_at"`
}

func (IRCServer) TableName() string { return "irc_servers" }

type IRCChannel struct {
	ID             uint       `json:"id" gorm:"primaryKey"`
	ServerID       uint       `json:"server_id" gorm:"column:server_id;not null;index"`
	Server         *IRCServer `json:"server,omitempty" gorm:"foreignKey:ServerID"`
	ChannelName    string     `json:"channel_name" gorm:"column:channel_name;not null"`
	ChannelKey     string     `json:"channel_key" gorm:"column:channel_key"`
	ChanServName   string     `json:"chanserv_name" gorm:"column:chanserv_name"`
	ChanServPass   string     `json:"chanserv_password" gorm:"column:chanserv_password"`
	ChanOperPass   string     `json:"chan_oper_pass" gorm:"column:chan_oper_pass"`
	AutoJoin       bool       `json:"auto_join" gorm:"column:auto_join;default:true"`
	SendAlerts     bool       `json:"send_alerts" gorm:"column:send_alerts;default:false"`
	SendStatus     bool       `json:"send_status" gorm:"column:send_status;default:false"`
	StatusInterval int        `json:"status_interval" gorm:"column:status_interval;default:300"`
	Enabled        bool       `json:"enabled" gorm:"column:enabled;default:true"`
	Status         string     `json:"status" gorm:"column:status;default:pending"`
	JoinedAt       *time.Time `json:"joined_at" gorm:"column:joined_at"`
	// AdminNicks is a semicolon-separated list of IRC nicks authorized to
	// execute commands with `AdminOnly: true` in this channel. AUDIT-019:
	// comparison is case-insensitive; an empty value means NO ONE (not even
	// the bot itself) can execute admin-only commands in the channel.
	// Examples: "alice;bob" or "ChanOp". Stored as a single text column
	// because the list is bounded (typically 1-5 entries per channel) and
	// a join table would be overkill for a feature most deployments
	// either don't use or use with 1-2 admins.
	AdminNicks string    `json:"admin_nicks" gorm:"column:admin_nicks;default:''"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (IRCChannel) TableName() string { return "irc_channels" }

type IRCCommand struct {
	ID          uint        `json:"id" gorm:"primaryKey"`
	Command     string      `json:"command" gorm:"not null;uniqueIndex"` // e.g., "!status", "!help", "!stats"
	Description string      `json:"description"`
	Response    string      `json:"response"`                           // Response template or command to execute
	CommandType CommandType `json:"command_type" gorm:"default:static"` // static, status, stats, custom
	Enabled     bool        `json:"enabled" gorm:"default:true"`
	AdminOnly   bool        `json:"admin_only" gorm:"default:false"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

func (IRCCommand) TableName() string { return "irc_commands" }

type IRCMessageLog struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	ServerID    uint      `json:"server_id" gorm:"index"`
	Channel     string    `json:"channel"`
	Nick        string    `json:"nick"`
	Message     string    `json:"message"`
	MessageType string    `json:"message_type"` // message, action, notice, join, part, quit
	Timestamp   time.Time `json:"timestamp" gorm:"index"`
}

func (IRCMessageLog) TableName() string { return "irc_message_logs" }

type SiteSyslogMessage struct {
	ID             uint      `json:"id" gorm:"primaryKey"`
	SiteDatabaseID uint      `json:"site_database_id" gorm:"index;not null"`
	Timestamp      time.Time `json:"timestamp" gorm:"index"`
	DeviceID       uint      `json:"device_id" gorm:"index"`
	ProbeID        uint      `json:"probe_id" gorm:"index"`
	Hostname       string    `json:"hostname"`
	AppName        string    `json:"app_name"`
	ProcessID      string    `json:"process_id"`
	MessageID      string    `json:"message_id"`
	StructuredData string    `json:"structured_data"`
	Message        string    `json:"message"`
	Priority       int       `json:"priority"`
	Facility       int       `json:"facility"`
	Severity       int       `json:"severity"`
	SourceIP       string    `json:"source_ip"`
	CreatedAt      time.Time `json:"created_at"`
}

func (SiteSyslogMessage) TableName() string { return "site_syslog_messages" }

func (s *SystemStatus) ToJSON() string {
	jsonBytes, err := json.Marshal(s)
	if err != nil {
		return "{}"
	}
	return string(jsonBytes)
}

type DashboardData struct {
	Devices         []Device           `json:"devices"`
	SystemStatus    SystemStatus       `json:"system_status"`
	Interfaces      []InterfaceStats   `json:"interfaces"`
	VPNStatus       []VPNStatus        `json:"vpn_status"`
	HAStatus        *HAStatus          `json:"ha_status"`
	HardwareSensors []HardwareSensor   `json:"hardware_sensors"`
	RecentAlerts    []Alert            `json:"recent_alerts"`
	UptimeData      *UptimeRecord      `json:"uptime_data"`
	Connections     []DeviceConnection `json:"connections"`
}

// APIResponse and its constructors moved to internal/api/response (AUDIT-073) —
// HTTP transport types don't belong in the GORM model package.

type DeviceConfigRevision struct {
	ID                 uint      `json:"id" gorm:"primaryKey"`
	DeviceID           uint      `json:"device_id" gorm:"not null;index"`
	Timestamp          time.Time `json:"timestamp" gorm:"not null"`
	Checksum           string    `json:"checksum"`
	NormalizedChecksum string    `json:"normalized_checksum" gorm:"index"`
	ConfigText         string    `json:"config_text"`
	Length             int       `json:"length"`
	BackupQuality      string    `json:"backup_quality"`              // full | masked | suspect | unknown
	TriggerSource      string    `json:"trigger_source" gorm:"index"` // syslog | poll | manual

	// Merge-into-latest model (v0.10.198+): one row per logical config state.
	// FirstSeenAt is when this state was first observed; LastVerifiedAt is the
	// most recent backup that confirmed the state still holds; VerifyCount is
	// how many refreshes have confirmed it. Operators see "this state has been
	// current for X, last verified Y, confirmed Z times."
	FirstSeenAt    time.Time `json:"first_seen_at"`
	LastVerifiedAt time.Time `json:"last_verified_at"`
	VerifyCount    int       `json:"verify_count"`

	// Change attribution (v0.10.440+): who made the change, from where, and how,
	// correlated from FortiGate config-change syslog events at insert time.
	//
	// AttributionChecked records whether correlation was actually attempted for
	// this row — only true for a real insert-change. It disambiguates the two
	// reasons ChangedBy can be empty: a first-seen/merged row that was never
	// correlated (AttributionChecked=false → "unknown"), versus a real change
	// with no matching authenticated session (AttributionChecked=true,
	// Attributed=false → a possible out-of-band/unauthorized change).
	ChangedBy          string `json:"changed_by"`
	ChangedFrom        string `json:"changed_from"`  // source IP
	ChangeMethod       string `json:"change_method"` // GUI | CLI(ssh) | jsconsole | API
	Attributed         bool   `json:"attributed"`
	AttributionChecked bool   `json:"attribution_checked"`
}

type ProcessStats struct {
	ID        uint          `json:"id" gorm:"primaryKey"`
	Timestamp time.Time     `json:"timestamp" gorm:"index:idx_procstats_device_ts,priority:2"`
	DeviceID  uint          `json:"device_id" gorm:"index;index:idx_procstats_device_ts,priority:1"`
	Processes []ProcessInfo `json:"processes" gorm:"serializer:json"`
}

type ProcessInfo struct {
	Name    string  `json:"name"`
	PID     int     `json:"pid"`
	CPU     float64 `json:"cpu"`
	Memory  float64 `json:"mem"`
	Command string  `json:"command"`
}

type InterfaceErrors struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	Timestamp   time.Time `json:"timestamp" gorm:"index:idx_ifaceerr_device_ts,priority:2"`
	DeviceID    uint      `json:"device_id" gorm:"index;index:idx_ifaceerr_device_ts,priority:1"`
	Interface   string    `json:"interface"`
	InErrors    uint64    `json:"in_errors"`
	InDiscards  uint64    `json:"in_discards"`
	OutErrors   uint64    `json:"out_errors"`
	OutDiscards uint64    `json:"out_discards"`
}
