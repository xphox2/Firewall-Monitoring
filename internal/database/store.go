package database

import (
	"context"
	"firewall-mon/internal/config"
	"firewall-mon/internal/ipsec"

	"gorm.io/gorm"

	"firewall-mon/internal/auth"
	"firewall-mon/internal/models"

	"time"
)

// Store is the repository interface the API handlers depend on instead of the
// concrete *Database god-object. It is satisfied for free by *Database — every
// method below already exists on it — so this is pure interface extraction: no
// query, ORM, or behaviour change. GORM remains the persistence layer; the
// Gorm() escape hatch below hands handlers the raw *gorm.DB exactly as before.
//
// The value is decoupling and testability: a handler can be constructed with a
// fake Store and unit-tested without a live database. Store is composed from
// narrow per-domain interfaces (DeviceStore, AlertStore, …) so a focused test
// or future caller can depend on just the slice it needs.
//
// Methods that mutate the data layer's wiring (migrations, partition setup,
// batchers, key chain) are deliberately NOT here — those stay on the concrete
// *Database used by the daemons (poller/trap-receiver), which never went
// through this interface.
type Store interface {
	DeviceStore
	ProbeStore
	SiteStore
	ConnectionStore
	AlertStore
	AlertPolicyStore
	MaintenanceWindowStore
	TelemetryReadStore
	ChartStore
	EventStatsStore
	IngestStore
	AuthStore
	UserStore
	TokenStore
	TOTPStore
	PasskeyStore
	IncidentStore
	AuditStore
	SecretStore
	MaintenanceOpsStore
	IPSecStore
	DevicePurgeStore
	NormalizeBackfillStore
	NetEventReadStore
	SecEventReadStore
	NetEventRollupReadStore
	NetEventStatsReadStore
	SecEventStatsReadStore
	ArchiveGateStore
	ArchiveStatusStore
	ArchiveRestoreStore
	ArchiveSettingsStore

	// Gorm exposes the raw *gorm.DB for handlers that build ad-hoc queries
	// (partial updates, one-off lookups). Unchanged escape hatch.
	Gorm() *gorm.DB

	// WithContextStore returns a request-scoped Store bound to ctx (AUDIT-032/079):
	// a client disconnect cancels in-flight queries. Mirrors WithContext, but
	// typed as Store so the handler layer stays on the interface.
	WithContextStore(ctx context.Context) Store
}

// Compile-time proof that the concrete database satisfies the interface.
var _ Store = (*Database)(nil)

// WithContextStore adapts the existing WithContext to the Store interface so the
// request-scoping plumbing in the handler layer never touches the concrete type.
func (d *Database) WithContextStore(ctx context.Context) Store {
	return d.WithContext(ctx)
}

// DevicePurgeStore covers the permanent device purge job queue (v0.11.243,
// purge_jobs.go). The worker itself (RunDevicePurge, DevicePurgeWorker) runs
// on the concrete background *Database in cmd/api, never through handlers.
type DevicePurgeStore interface {
	CreateDevicePurgeJob(job *models.DevicePurgeJob) error
	GetDevicePurgeJob(id uint) (*models.DevicePurgeJob, error)
	GetLatestDevicePurgeJob(deviceID uint) (*models.DevicePurgeJob, error)
	GetActiveDevicePurgeJob(deviceID uint) (*models.DevicePurgeJob, error)
	ListDevicePurgeJobs(recentTerminal int) ([]models.DevicePurgeJob, error)
	CancelDevicePurgeJob(id uint) (status string, applied bool, err error)
	EstimateDevicePurge(deviceID uint) (*DevicePurgeEstimate, error)
	ListIPSecTunnelsForDevice(deviceID uint) ([]models.IPSecTunnel, error)
}

// ArchiveGateStore covers the operator escapes of the raw archive's retention
// gate (archive_gate.go): the time-limited override of a stream's gate and the
// reset of a chunk parked in needs_attention.
type ArchiveGateStore interface {
	SetArchiveGateOverride(stream string, until time.Time) error
	ArchiveGateOverride(stream string, now time.Time) (until time.Time, active bool)
	GetArchiveChunk(id uint) (*models.ArchiveChunk, error)
	ListArchiveChunksNeedingAttention(limit int) ([]models.ArchiveChunk, error)
	ResetArchiveChunk(ctx context.Context, id uint, note string, at time.Time) (*models.ArchiveChunk, error)
}

// ArchiveStatusStore covers the reads behind the raw archive's status
// (archive_status.go; internal/archive/status): the admin status API and its
// CLI twin.
type ArchiveStatusStore interface {
	ArchiveTableProgress(ctx context.Context, table string) (ArchiveProgress, error)
	ArchiveChunkStatusCounts(ctx context.Context) (map[string]map[string]int64, error)
	ArchiveChunkMonths(ctx context.Context, table string) ([]string, error)
	ArchiveMonthRows(ctx context.Context, stream string) ([]models.ArchiveMonth, error)
	ArchiveTableTimes(ctx context.Context, table string) (ArchiveTableTimes, error)
	ArchiveGateEventsOverlapping(ctx context.Context, stream string, from, to time.Time) ([]models.ArchiveGateEvent, error)
	ArchiveWorkerState(ctx context.Context) (value string, ok bool, err error)
	ArchiveGateOverrideState(stream string, now time.Time) (until time.Time, active bool, err error)
	ArchiveBacklogs(ctx context.Context) (map[string]ArchiveBacklog, error)
	RecentArchiveChunks(ctx context.Context, table string, limit int) ([]ArchiveChunkSummary, error)
	ArchiveChunksWithStatus(ctx context.Context, status string, limit int) ([]ArchiveChunkSummary, error)
	ArchiveVerifiedTotals(ctx context.Context, table, stream string, months []string) ([]ArchiveMonthTotal, error)
	ArchiveGateHealthRecord(ctx context.Context) (*ArchiveGateHealth, error)
	SyslogRetentionWindows(ret config.RetentionConfig) [SyslogSeverityCount]SyslogWindow
	// The health verdict's inputs (status.AttachHealth): the alert
	// thresholds and the database volume's free-space trend.
	SettingValues(ctx context.Context, keys []string) (map[string]string, error)
	ServerDataDiskFreeAt(ctx context.Context, from, to time.Time) (*uint64, error)
}

// ArchiveRestoreStore covers the archive restore queue (archive plan PR 9,
// archive_restore.go). The worker runs on the poller's concrete *Database.
type ArchiveRestoreStore interface {
	PlanArchiveRestore(ctx context.Context, req ArchiveRestoreRequest) (*ArchiveRestorePlan, error)
	CreateArchiveRestoreJob(ctx context.Context, p *ArchiveRestorePlan, now time.Time) (*models.ArchiveRestoreJob, error)
	GetArchiveRestoreJob(id uint) (*models.ArchiveRestoreJob, error)
	ListArchiveRestoreJobs(limit int) ([]models.ArchiveRestoreJob, error)
	ArchiveRestoreTableBytes(ctx context.Context, name string) int64
	CancelArchiveRestoreJob(id uint) (status string, applied bool, err error)
	ResumeArchiveRestoreJob(id uint) (bool, error)
	DropArchiveRestore(ctx context.Context, id uint, now time.Time) (*models.ArchiveRestoreJob, error)
}

// ArchiveSettingsStore covers the raw archive's admin-UI settings (A-10,
// archive_settings.go): the configuration resolved over the environment, and
// the re-authenticated save.
type ArchiveSettingsStore interface {
	ResolveArchiveConfig(ctx context.Context, env config.ArchiveConfig) (ArchiveResolution, error)
	ArchiveHasChunks(ctx context.Context) (bool, error)
	ArchiveRecordedLocation(ctx context.Context) (loc string, ok bool, err error)
	ArchiveInstallID(ctx context.Context) (string, error)
	CanEncryptSettings() bool
	SaveArchiveSettings(ctx context.Context, set map[string]string, revert []string, disabled []string, now time.Time) error
}

// NetEventReadStore covers the read path of the normalized network-event table
// (Phase 2, PR 1 + PR 8, normalized_read.go): the Events page's filtered,
// ts-bounded, paged list plus the single-row detail getter behind a row click.
// The capped-count bool lets the handler render a "10,000+" pager without ever
// running an exact COUNT over the full window.
type NetEventReadStore interface {
	ListNetEvents(f NetEventFilter, offset, limit int) ([]NetEventRow, int64, bool, error)
	GetNetEvent(id uint) (*NetEventRow, error)
}

// SecEventReadStore covers the read path of the normalized security-event table
// (Phase 2, PR 3 + PR 8, normalized_read.go): the Security events tab's
// filtered, ts-bounded, paged list plus the single-row detail getter. Same
// capped-count discipline as NetEventReadStore — sec_events is already indexed
// (idx_sec_events_ts / idx_sec_events_device_ts / idx_sec_events_class_ts), so
// this reader adds no indexes or migrations.
type SecEventReadStore interface {
	ListSecEvents(f SecEventFilter, offset, limit int) ([]SecEventRow, int64, bool, error)
	GetSecEvent(id uint) (*SecEventRow, error)
}

// NetEventRollupReadStore covers the long-term analytics read path over
// net_event_rollups (Phase 2, PR 4, normalized_read.go): the Events page's
// counts-only history — policy hits/bytes, deny, app category, direction and
// ruleset series. Every series groups over `day >= from` and is served entirely
// by the rollup table's unique (day, device_id, …) key, so this reader adds no
// indexes or migrations.
type NetEventRollupReadStore interface {
	NetEventRollupStats(f NetEventRollupFilter) (*NetEventRollupStatsResult, error)
}

// NetEventStatsReadStore covers the short-window analytics read path over the
// raw net_events table (Phase 2, PR 5, normalized_read.go): the Events page's
// geo / identity / user / app / web-category / DNS / NAT breakdowns for the
// dimensions the rollups do not retain. Every series is a `ts >= cutoff` GROUP
// BY over a bounded window (≤720 h), so the daily partitions prune and no
// indexes or migrations are added.
type NetEventStatsReadStore interface {
	NetEventStats(f NetEventStatsFilter) (*NetEventStatsResult, error)
}

// SecEventStatsReadStore covers the class-scoped analytics read path over the
// raw sec_events table (Phase 2, PR 6, normalized_read.go): the Security tab's
// per-class day trends and top-N rankings — findings, admin logins, config
// changes, VPN sessions and WAN health. Every series is a `ts >= cutoff` GROUP
// BY over a bounded window, served by the existing (class, ts) /
// (device_id, ts) / (ts) indexes, so this reader adds no indexes or
// migrations.
type SecEventStatsReadStore interface {
	SecEventStats(f SecEventStatsFilter) (*SecEventStatsResult, error)
}

// NormalizeBackfillStore covers the one-time normalized-event backfill queue
// (v0.11.297, normalize_backfill.go). The worker (RunNormalizeBackfill,
// NormalizeBackfillWorker) runs on the poller's concrete *Database.
type NormalizeBackfillStore interface {
	NormalizeBackfillBounds(sinceDays int, now time.Time) (since, until time.Time, err error)
	EstimateNormalizeBackfill(since, until time.Time) (NormalizeBackfillEstimate, error)
	CreateNormalizeBackfillJob(job *models.NormalizeBackfillJob) error
	GetNormalizeBackfillJob(id uint) (*models.NormalizeBackfillJob, error)
	GetLatestNormalizeBackfillJob() (*models.NormalizeBackfillJob, error)
	GetActiveNormalizeBackfillJob() (*models.NormalizeBackfillJob, error)
	ListNormalizeBackfillJobs(limit int) ([]models.NormalizeBackfillJob, error)
	CancelNormalizeBackfillJob(id uint) (status string, applied bool, err error)
	ResumeNormalizeBackfillJob(id uint) (applied bool, err error)
}

// IPSecStore covers IPSec provisioning-wizard tunnel CRUD (PSK encrypted at
// rest by the implementation; masked by handlers on GET).
type IPSecStore interface {
	CreateIPSecTunnel(m *models.IPSecTunnel) error
	GetIPSecTunnel(id uint) (*models.IPSecTunnel, error)
	ListIPSecTunnels() ([]models.IPSecTunnel, error)
	GetProvisionedTunnelPairs() (map[string]ProvisionedTunnelPair, error)
	UpdateIPSecTunnel(m *models.IPSecTunnel) error
	UpdateIPSecTunnelStatus(id uint, status, lastErr string) error
	MarkIPSecTunnelDeployed(id uint, status, lastErr string) error
	SetIPSecPreflightState(id uint, preflightJSON string) error
	TransitionIPSecDeploy(id uint, fromStatuses []string, toStatus, lastErr, deployJSON string, setDeployedAt bool, cmds []*models.ProbeCommand) error
	TransitionIPSecDeployIfUnchanged(id uint, fromStatuses []string, prevRev uint64, toStatus, lastErr, deployJSON string, setDeployedAt bool, cmds []*models.ProbeCommand) error
	// ResolveIPSecRollback advances a rolling_back tunnel to its terminal state
	// (one guarded write). Shared by the deploy poll, the bulk orphaned-rollback
	// endpoint and the background reconciler so all three agree on the rules.
	ResolveIPSecRollback(id uint) (status, reason string, done bool, err error)
	// ListIPSecTunnelsByStatus returns the ids of every tunnel in one of the
	// given statuses (focused query for the rollback reconciler).
	ListIPSecTunnelsByStatus(statuses []string) ([]uint, error)
	// ListIPSecTunnelRevsByStatus returns id → deploy_rev for the tunnels in
	// the given statuses, without loading them.
	ListIPSecTunnelRevsByStatus(statuses []string) (map[uint]uint64, error)
	// MergeIPSecCapturedUUIDs merges the UUIDs the collector captured during an
	// end's apply back into the deploy state (from the apply command's stored
	// result). It does NOT write — the caller persists the state.
	MergeIPSecCapturedUUIDs(st *ipsec.DeployState) int
	DeleteIPSecTunnel(id uint) error
}

// DeviceStore covers device CRUD and probe-scoped device lookups.
type DeviceStore interface {
	CreateDevice(device *models.Device) error
	DeleteDevice(id uint) error
	GetDevice(id uint) (*models.Device, error)
	GetAllDevices() ([]models.Device, error)
	GetActiveDevices() ([]models.Device, error)
	RetireDevice(id uint) error
	RestoreDevice(id uint, updates map[string]interface{}) error
	GetDeviceIDsByProbe(probeID uint) ([]uint, error)
	GetDevicesByProbe(probeID uint) ([]models.Device, error)
	// GetDeviceLifecycleStates resolves active / retired / missing for a set of
	// device ids in one query (missing = absent from the returned map).
	GetDeviceLifecycleStates(ids []uint) (map[uint]DeviceLifecycle, error)
	GetDeviceStatuses() ([]map[string]interface{}, error)
	ResolveDevicesByIPs(ips []string) map[string]uint
}

// ProbeStore covers probe registration lifecycle and the relay schema-v4
// server→collector command channel (probe_commands.go).
type ProbeStore interface {
	ApproveProbe(probeID uint, approvedBy uint) error
	CreateProbe(probe *models.Probe) error
	DecommissionProbe(id uint) error
	DeleteProbe(id uint) error
	GetProbe(id uint) (*models.Probe, error)
	GetProbeByName(name string) (*models.Probe, error)
	GetAllProbes() ([]models.Probe, error)
	RecommissionProbe(id uint) error
	RejectProbe(probeID uint, reason string) error
	EnqueueProbeCommand(cmd *models.ProbeCommand) error
	ClaimProbeCommands(probeID uint) ([]models.ProbeCommand, error)
	CompleteProbeCommand(probeID uint, commandID, status, result string) (models.ProbeCommand, bool, error)
	GetProbeCommands(probeID uint, limit int) ([]models.ProbeCommand, error)
	GetLatestCommandByDeviceType(deviceID uint, cmdType string) (*models.ProbeCommand, error)
	GetProbeCommandByCommandID(commandID string) (*models.ProbeCommand, error)
	ExpireStaleProbeCommands() (int64, error)
	CancelProbeCommand(probeID uint, commandID string) (bool, error)
	ProbeTelemetryTotals(ids []uint) (map[uint]ProbeTotals, error)
}

// SiteStore covers site CRUD.
type SiteStore interface {
	CreateSite(site *models.Site) error
	DeleteSite(id uint) error
	GetSite(id uint) (*models.Site, error)
	GetAllSites() ([]models.Site, error)
	GetSiteByName(name string) (*models.Site, error)
}

// ConnectionStore covers the network-analyzer connection map and its details.
type ConnectionStore interface {
	CreateConnection(conn *models.DeviceConnection) error
	GetAllConnections() ([]models.DeviceConnection, error)
	GetConnectionDetail(connID uint) (*ConnectionDetailResult, error)
	GetConnectionEvents(srcDeviceID, dstDeviceID uint, hours int) ([]ConnectionEvent, error)
	GetConnectionFlowStats(connID uint, hours int) (*ConnectionFlowResult, error)
	GetConnectionStatuses() ([]map[string]interface{}, error)
	GetConnectionTraffic(connID uint, hours float64) ([]VPNChartBucket, error)
}

// AlertStore covers alert acknowledgement, snooze, and notes.
type AlertStore interface {
	AcknowledgeAlertEnhanced(id uint, notes string) error
	AcknowledgeAlertsBulk(ids []uint, notes string) (int64, error)
	AcknowledgeAlertsByFilter(f AlertFilter, notes string) (int64, error)
	GetAlerts(limit int, acknowledged *bool) ([]models.Alert, error)
	UpdateAlertNotes(id uint, notes string) error
	SnoozeAlert(id uint, until time.Time, by, reason string) error
	SnoozeAlertsBulk(ids []uint, until time.Time, by, reason string) (int64, error)
	SnoozeAlertsByFilter(f AlertFilter, until time.Time, by, reason string) (int64, error)
	UnsnoozeAlert(id uint) error
}

// AlertPolicyStore covers alert policies, rules, and per-device/site overrides.
type AlertPolicyStore interface {
	CreateAlertPolicy(policy *models.AlertPolicy) error
	DeleteAlertPolicy(id uint) error
	GetAlertPolicies() ([]models.AlertPolicy, error)
	GetAlertPolicy(id uint) (*models.AlertPolicy, error)
	UpdateAlertPolicy(policy *models.AlertPolicy) error
	UpdateAlertPolicyKeepDefault(policy *models.AlertPolicy) error
	BatchUpsertAlertRules(policyID uint, rules []models.AlertRule) error
	GetDeviceAlertConfig(deviceID uint) (*models.DeviceAlertConfig, error)
	GetAllDeviceAlertConfigs() ([]models.DeviceAlertConfig, error)
	UpsertDeviceAlertConfig(cfg *models.DeviceAlertConfig) error
	// UpsertDeviceAlertConfigWithProfile writes the config AND the event
	// profile in ONE transaction, so an override is applied whole or not at
	// all.
	UpsertDeviceAlertConfigWithProfile(cfg *models.DeviceAlertConfig, profileID *uint) error
	// UpsertSiteAlertConfigWithProfile is the site's variant.
	UpsertSiteAlertConfigWithProfile(cfg *models.SiteAlertConfig, profileID *uint) error
	DeleteDeviceAlertConfig(deviceID uint) error
	GetSiteAlertConfig(siteID uint) (*models.SiteAlertConfig, error)
	GetAllSiteAlertConfigs() ([]models.SiteAlertConfig, error)
	UpsertSiteAlertConfig(cfg *models.SiteAlertConfig) error
	DeleteSiteAlertConfig(siteID uint) error
	// Event rules (v35): unified vendor-aware alert/suppress rule engine.
	ListEventRules() ([]models.EventRule, error)
	GetEventRule(id uint) (*models.EventRule, error)
	CreateEventRule(r *models.EventRule) error
	UpdateEventRule(r *models.EventRule) error
	DeleteEventRule(id uint) error
	DefaultRuleTemplate(at models.AlertType) (*models.EventRule, bool)
	RecentSyslogForTest(limit int) ([]models.SyslogMessage, error)
	// Event rule profiles (v48): the Default > Site > Device toggle+rule chain.
	GetAllEventRuleProfiles() ([]models.EventRuleProfile, error)
	GetAllEventRuleProfileToggles() ([]models.EventRuleProfileToggle, error)
	GetDefaultEventRuleProfile() (*models.EventRuleProfile, error)
	GetEventRuleProfile(id uint) (*models.EventRuleProfile, error)
	CreateEventRuleProfile(p *models.EventRuleProfile) error
	UpdateEventRuleProfile(p *models.EventRuleProfile) error
	DeleteEventRuleProfile(id uint) error
	CloneEventRuleProfile(id uint, newName string) (*models.EventRuleProfile, error)
	GetProfileToggles(profileID uint) ([]models.EventRuleProfileToggle, error)
	ReplaceProfileToggles(profileID uint, toggles []models.EventRuleProfileToggle) error
	SetDeviceEventProfile(deviceID uint, profileID *uint) error
	SetSiteEventProfile(siteID uint, profileID *uint) error
	GetEventProfileCounts(defaultID uint) (map[uint]*EventProfileCounts, error)
	GetEventProfileAssignments(profileID uint) (sites, devices []EventProfileAssignment, err error)
}

// MaintenanceWindowStore covers scheduled maintenance windows.
type MaintenanceWindowStore interface {
	CreateMaintenanceWindow(w *models.MaintenanceWindow) error
	DeleteMaintenanceWindow(id uint) error
	GetActiveMaintenanceWindows() ([]models.MaintenanceWindow, error)
	GetMaintenanceWindows() ([]models.MaintenanceWindow, error)
	UpdateMaintenanceWindow(w *models.MaintenanceWindow) error
}

// TelemetryReadStore covers the latest/history telemetry reads used by the
// dashboard, device detail, and analytics pages.
type TelemetryReadStore interface {
	GetLatestHAStatus(deviceID uint) ([]models.HAStatus, error)
	GetLatestInterfaceAddresses() ([]models.InterfaceAddress, error)
	LoadInternalNetworks() ([]InternalNetwork, error)
	FlowReclassTargetRev() uint16
	FlowReclassDoneRev() uint16
	GetFlowReclassStatus() FlowReclassStatus
	MarkFlowReclassRearm() error
	BumpFlowReclassTargetRev() (uint16, error)
	GetFlowSummaryRecomputeStatus() FlowSummaryRecomputeStatus
	GetFlowSummaryHealth(ctx context.Context) (FlowSummaryHealth, error)
	GetLatestInterfaceStats() ([]models.InterfaceStats, error)
	GetLatestProcessorStats(deviceID uint) ([]models.ProcessorStats, error)
	GetLatestSDWANHealth(deviceID uint) ([]models.SDWANHealth, error)
	GetLatestSecurityStats(deviceID uint) (*models.SecurityStats, error)
	GetLatestSystemStatus() (*models.SystemStatus, error)
	GetLatestVPNStatuses(deviceID uint) ([]models.VPNStatus, error)
	GetAllLatestVPNStatuses() ([]models.VPNStatus, error)
	// GetAllLatestVPNStatusesWithDrops also returns the tunnels proven gone
	// (tombstoned or missing from their writer's own listing). See vpn_evidence.go.
	GetAllLatestVPNStatusesWithDrops() ([]models.VPNStatus, []VPNDrop, error)
	SaveVPNInventory(deviceID uint, source string, takenAt time.Time, tunnels []string, now time.Time) error
	// ResolveTunnelGroups stamps the computed TunnelGroup on rows fetched by a
	// path that does not resolve it (GetAllLatestVPNStatuses). GetLatestVPNStatuses
	// already calls it, so only the map path needs this.
	ResolveTunnelGroups(statuses []models.VPNStatus)
	GetVPNTunnelCounts(deviceID uint) (up, total int, err error)
	GetSystemStatusHistory(deviceID uint, hours int) ([]models.SystemStatus, error)
	// GetRecentSystemStatus is the newest-first, caller-limited variant used by
	// the F17 baseline builder (AUDIT-245); the ASC history method above stays
	// chart-ordered for its dashboard/device/report consumers.
	GetRecentSystemStatus(deviceID uint, hours, limit int) ([]models.SystemStatus, error)
	GetSystemStatusBuckets(deviceID uint, rangeStr string) ([]SystemStatusBucket, error)
	GetSystemStatusBucketsWindow(deviceID uint, from, to time.Time) ([]SystemStatusBucket, error)
	GetSecurityStatsHistory(deviceID uint, hours int) ([]models.SecurityStats, error)
	GetPingResultHistory(deviceID uint, hours int) ([]models.PingResult, error)
	GetPingStatsByTarget(deviceID uint, targetIP string) (*models.PingStats, error)
	GetLatestInterfaceCountersByDevice(deviceID uint) ([]models.FlowInterfaceCounter, error)
	GetUptimeRecords(deviceID uint, limit int) ([]models.UptimeRecord, error)
	// CountUptimeRecords is the device's full snapshot count; GetUptimeRecords
	// is capped, and the reset dialog must state what the reset deletes.
	CountUptimeRecords(deviceID uint) (int64, error)
	RecentHAFailover(deviceID uint, window time.Duration) bool
	GetTelemetryTotals() (*TelemetryTotals, error)
}

// ChartStore covers the adaptive-bucket chart windows and dashboard series.
type ChartStore interface {
	GetInterfaceChartWindow(deviceID uint, ifIndex int, from, to time.Time) ([]InterfaceChartBucket, error)
	GetFlowInterfaceChartWindow(deviceID uint, ifIndex int, from, to time.Time) ([]InterfaceChartBucket, error)
	GetVPNChartWindow(deviceID uint, tunnelName string, from, to time.Time) ([]VPNChartBucket, error)
	GetVPNChartGroupWindow(deviceID uint, tunnelNames []string, from, to time.Time) ([]VPNChartBucket, error)
	GetAlertsTimeSeries(hours int) (*DashboardTimeSeries, error)
	// Public dashboard tiles: boundary samples instead of every row (chart_sample.go).
	SampleInterfaceStats(deviceID uint, ifIndex int, from, to time.Time, buckets int) ([]models.InterfaceStats, error)
	SampleSystemStatus(deviceID uint, from, to time.Time, buckets int) ([]models.SystemStatus, error)
}

// EventStatsStore covers the alert/syslog/trap/flow statistics aggregates.
type EventStatsStore interface {
	GetAlertStats(hours int, deviceID uint) (*EventStatsResult, error)
	GetAlertStatsByType(hours int, deviceID uint, alertType string) (*EventStatsResult, error)
	GetSyslogStats(hours int, deviceID uint) (*EventStatsResult, error)
	GetTrapStats(hours int, deviceID uint) (*EventStatsResult, error)
	GetFlowStats(hours int, filter FlowStatsFilter) (*FlowStatsResult, error)
	GetFlowStatsOpts(hours int, filter FlowStatsFilter, opts FlowStatsOptions) (*FlowStatsResult, error)
	// GetMixedFlowSourceDevices lists devices double-reporting flows via more
	// than one protocol in the last hour (dual-export warning banner, v29).
	GetMixedFlowSourceDevices() []string
	GetRecentDetections(since time.Time, limit int, unackedOnly, includeAlerted bool) ([]models.FlowDetection, error)
	GetDetectionsByAlert(alertID uint) ([]models.FlowDetection, error)
	AckFlowDetection(id uint) error
	AckFlowDetections(ids []uint) error
	// UI-managed settings read-through (v0.11.46 — no new env vars).
	GetBoolSetting(key string, def bool) bool
	GetIntSetting(key string, def int) int
	GetSettingValue(key string) (string, bool)
	GetNOCSnapshot(window time.Duration) (*NOCSnapshot, error)
	GetNOCSnapshotFiltered(window time.Duration, filter NOCFilter) (*NOCSnapshot, error)
	GetDeviceAlertSeverities() (map[uint]string, error)
	GetActiveThreatIntel() ([]models.ThreatIntel, error)
	ListThreatIntel(limit int) ([]models.ThreatIntel, error)
	SearchThreatIntel(f ThreatIntelFilter, offset, limit int) ([]models.ThreatIntel, int64, error)
	CountActiveThreatIntel() (int64, error)
	CountThreatIntelBySource() ([]ThreatIntelSourceCount, error)
	UpsertThreatIntel(e *models.ThreatIntel) error
	DeleteThreatIntel(id uint) error
	DeleteThreatIntelBySource(source string) (int64, error)
	ListThreatFeedStatus() ([]models.ThreatFeedStatus, error)
	UpsertThreatFeedStatus(s *models.ThreatFeedStatus) error
	SetThreatFeedEnabled(source string, enabled bool) error
}

// IngestStore covers the probe-ingestion write path and batch idempotency.
type IngestStore interface {
	SaveFlowSamples(samples []models.FlowSample) error
	// SaveAgentDrops persists one per-window sFlow sample-pool drops delta
	// (M2 of the 2026-07-01 audit: previously this had no production caller,
	// so the sampling_backoff detector read a table nothing wrote).
	SaveAgentDrops(agentAddress string, samplingRate uint32, windowStart time.Time, dropsCount uint64) error
	SaveFlowInterfaceCounters(counters []models.FlowInterfaceCounter) error
	SaveHAStatuses(statuses []models.HAStatus) error
	SaveInterfaceAddresses(addrs []models.InterfaceAddress) error
	SaveInterfaceStats(stats []models.InterfaceStats) error
	SaveLicenseInfo(licenses []models.LicenseInfo) error
	SavePingResults(results []models.PingResult) error
	SavePingStats(stats *models.PingStats) error
	FoldPingStats(deviceID, probeID uint, targetIP string, minL, maxL, sum float64, count int, packetLoss float64, now time.Time) error
	SaveProcessorStats(stats []models.ProcessorStats) error
	SaveDiskUsage(rows []models.DiskUsage) error
	// Server self-monitoring samples (the host running this software).
	SaveServerMetric(m *models.ServerMetric) error
	GetServerMetricWindow(from, to time.Time) ([]ServerMetricBucket, error)
	// Retention page: resolved per-severity windows + estimated volume.
	SyslogVolume(ret config.RetentionConfig) SyslogVolumeReport
	// ResolveRetention overlays the operator-tunable data-retention knobs
	// (Settings → Retention) on the environment retention config. Read-through:
	// no value is seeded or written back.
	ResolveRetention(env config.RetentionConfig) config.RetentionConfig
	SaveLoadAverage(rows []models.LoadAverage) error
	SaveSDWANHealth(health []models.SDWANHealth) error
	SaveSecurityStats(stats []models.SecurityStats) error
	SaveSyslogMessages(msgs []models.SyslogMessage) error
	SaveDeniedEvents(events []models.DeniedEvent) error
	// Phase 1 (S-4) normalized event writers (normalized_write.go): the syslog
	// ingest derives these from the same parse that feeds the rule engine.
	SaveNetEvents(events []models.NetEvent) error
	SaveSecEvents(events []models.SecEvent) error
	UpsertFwRules(rules []models.FwRule) error
	FlushFieldObserved(rows []models.DeviceFieldObserved) error
	// GetFieldObserved is the observed half of the capability matrix (rows
	// since the given time, summed across classes; deviceID 0 = all).
	GetFieldObserved(deviceID uint, since time.Time) ([]models.DeviceFieldObserved, error)
	// InsertSettingIfAbsent writes a system setting only when the key is new
	// (the ingest records the normalize_ingest_started_at watermark the S-5
	// backfill bounds itself by; it must never be overwritten).
	InsertSettingIfAbsent(setting *models.SystemSetting) (bool, error)
	SaveSystemStatuses(statuses []models.SystemStatus) error
	// SaveUptimeRecord persists one per-device availability snapshot (AUDIT-318).
	// Written by the periodic uptime-snapshot worker in cmd/api.
	SaveUptimeRecord(record *models.UptimeRecord) error
	// SaveTopology*Snapshot REPLACE the device's rows per (device, type/
	// protocol) scope — state tables, not time-series (see topology.go).
	SaveTopologyEntriesSnapshot(entries []models.TopologyEntry) error
	SaveTopologyNeighborsSnapshot(neighbors []models.TopologyNeighbor) error
	SaveTrapEvents(traps []models.TrapEvent) error
	SaveVPNStatuses(statuses []models.VPNStatus) error
	MarkBatchProcessed(probeID uint, batchID string) error
	BatchAlreadyProcessed(probeID uint, batchID string) bool
}

// AuthStore covers admin credential reads/writes used by the auth handlers.
type AuthStore interface {
	GetAdminByUsername(username string) (*auth.AdminAuth, error)
	UpdateAdminPassword(id uint, password string) error
	IncrementAdminTokenVersion(id uint) error
	SetAdminMustChangePassword(id uint, must bool) error
	GetAdminMustChangePassword(id uint) (bool, error)
	SaveLoginAttempt(attempt *models.LoginAttempt) error
}

// UserStore covers multi-user management (RBAC, P0-1). The rows live in the
// historical `admins` table; "user" is the API/UI-facing name.
type UserStore interface {
	ListAdmins() ([]models.Admin, error)
	GetAdminByID(id uint) (*models.Admin, error)
	CreateAdmin(admin *models.Admin) error
	UpdateAdminRole(id uint, role string) error
	SetAdminDisabled(id uint, disabled bool) error
	DeleteAdmin(id uint) error
	// CountOtherEnabledAdmins counts enabled role-admin accounts EXCLUDING the
	// given id — the last-admin guard (must stay ≥1 before demote/disable/delete).
	CountOtherEnabledAdmins(excludeID uint) (int64, error)
	// UpdateAdminProfile writes only the self-service email/full_name columns
	// (v28) — never role/password.
	UpdateAdminProfile(id uint, email, fullName string) error
	// SetAdminMFAPromptDismissed records the explicit MFA-wizard decline;
	// idempotent, first timestamp wins.
	SetAdminMFAPromptDismissed(id uint) error
	// GetAdminDashboardPrefs / SetAdminDashboardPrefs persist the self-service
	// system-health dashboard layout JSON for one account.
	GetAdminDashboardPrefs(id uint) (string, error)
	SetAdminDashboardPrefs(id uint, prefs string) error
}

// TOTPStore covers two-factor enrollment state (P0-3). Secrets arrive already
// encrypted (EncryptField); recovery-code params are sha256: hashes.
type TOTPStore interface {
	SetAdminTOTP(id uint, encSecret string, enabled bool) error
	ClearAdminTOTP(id uint) error
	ReplaceRecoveryCodes(adminID uint, hashes []string) error
	ConsumeRecoveryCode(adminID uint, codeHash string) (bool, error)
}

// PasskeyStore covers WebAuthn credentials (migration v70, passkeys.go).
// Everything except GetPasskeyByCredentialID (the usernameless-login lookup)
// is scoped by admin_id.
type PasskeyStore interface {
	GetPasskeyByCredentialID(credentialID []byte) (*models.WebAuthnCredential, error)
	ListPasskeys(adminID uint) ([]models.WebAuthnCredential, error)
	CountPasskeys(adminID uint) (int64, error)
	CreatePasskey(cred *models.WebAuthnCredential, sessionTokenVersion uint) error
	RecordPasskeyUse(id, adminID uint, signCount uint32, backupState bool, usedAt time.Time) (bool, error)
	RenamePasskey(id, adminID uint, name string) (bool, error)
	DeletePasskeyAndEndSessions(id, adminID uint) (bool, error)
	ResetAdminCredentials(adminID uint, r AdminReset) (int64, error)
	EnsureWebAuthnUserHandle(adminID uint, candidate []byte) ([]byte, error)
	ListPasskeyNotices(adminID uint) ([]models.WebAuthnCredential, error)
	AckPasskeyNotices(adminID uint, sessionIssuedAt time.Time) error
}

// IncidentStore covers F12 incident grouping (read side for the API; the
// poller's correlator uses the concrete type).
type IncidentStore interface {
	ListIncidents(limit, offset int) ([]models.Incident, int64, error)
	GetIncidentAlerts(incidentID uint) ([]models.Alert, error)
}

// TokenStore covers scoped API-token management (P0-2). Resolution for the
// auth middleware is LookupAPIToken (plaintext in, row out — hashing stays in
// the database package).
type TokenStore interface {
	LookupAPIToken(plaintext string) (*models.ApiToken, error)
	CreateAPIToken(tok *models.ApiToken) error
	ListAPITokens() ([]models.ApiToken, error)
	RevokeAPIToken(id uint) error
	TouchAPITokenLastUsed(id uint, t time.Time) error
}

// AuditStore covers the admin-action audit trail.
type AuditStore interface {
	GetAuditLogs(actor, action string, since time.Time, limit, offset int) ([]models.AuditLog, int64, error)
	SaveAuditLog(entry *models.AuditLog) error
}

// SecretStore covers the field-level encrypt/decrypt helpers handlers use when
// echoing or storing device/IRC credentials.
type SecretStore interface {
	// EncryptField / Encrypt*Secrets fail closed (D-12): on error the caller
	// must abort the write — a secret is never stored as plaintext.
	EncryptField(plaintext string) (string, error)
	DecryptField(ciphertext string) string
	EncryptIRCChannelSecrets(ch *models.IRCChannel) error
	DecryptIRCChannelSecrets(ch *models.IRCChannel)
	EncryptIRCServerSecrets(s *models.IRCServer) error
	DecryptIRCServerSecrets(s *models.IRCServer)
}

// MaintenanceOpsStore covers the admin-triggered maintenance operations exposed
// through the settings/health endpoints.
type MaintenanceOpsStore interface {
	CleanupConfigRevisions() error
	CollapseLegacyConfigRevisionDuplicates() (int64, error)
	EnsurePartitions() error
	EncryptionVerified() (bool, string)
}
