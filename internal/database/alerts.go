package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"firewall-mon/internal/models"

	"gorm.io/gorm"
)

// --- Alert Policy CRUD ---

func (d *Database) EnsureDefaultPolicy() {
	var policy models.AlertPolicy
	d.db.Where("is_default = ?", true).Attrs(models.AlertPolicy{
		Name:            "Default",
		Description:     "Default alert policy — all notifications use global settings",
		IsDefault:       true,
		CooldownMinutes: 5,
	}).FirstOrCreate(&policy)
	// The policy-level CooldownMinutes:5 above shadows the per-type default, so
	// without an explicit rule the noisy SFLOW_SECURITY / _DIGEST types would
	// re-fire every 5 min. Seed both with a 6h cadence rule (rule-level wins,
	// editable in the policy UI). Idempotent; also run by migration v33 for
	// existing installs. Does not re-add after an operator deletes the rule.
	d.seedSFlowSecurityRules()
}

func (d *Database) GetAlertPolicies() ([]models.AlertPolicy, error) {
	var policies []models.AlertPolicy
	err := d.db.Preload("Rules").Order("is_default DESC, name ASC").Find(&policies).Error
	return policies, err
}

func (d *Database) GetAlertPolicy(id uint) (*models.AlertPolicy, error) {
	var policy models.AlertPolicy
	err := d.db.Preload("Rules").First(&policy, id).Error
	if err != nil {
		return nil, err
	}
	return &policy, nil
}

func (d *Database) GetDefaultAlertPolicy() (*models.AlertPolicy, error) {
	var policy models.AlertPolicy
	err := d.db.Preload("Rules").Where("is_default = ?", true).First(&policy).Error
	if err != nil {
		return nil, err
	}
	return &policy, nil
}

// ErrNoDefaultAlertPolicy is returned when an update would leave the fleet
// without a default notification profile.
//
// The alert engine falls back to the default profile for every device and
// site without an override (internal/alerts/policy.go keeps ONE
// defaultPolicy in its cache). With no default, that whole scope has no
// channels, no cooldown and no per-type rules; with two, the engine keeps
// the last one it walks, which is an accident of row order.
var ErrNoDefaultAlertPolicy = errors.New(
	"the default notification profile cannot be cleared — make another profile the default instead",
)

// CreateAlertPolicy stores a new profile. One created as the default takes
// the flag alone: it is cleared on every other profile in the same
// transaction. A profile created without the flag touches no other row.
func (d *Database) CreateAlertPolicy(policy *models.AlertPolicy) error {
	if !policy.IsDefault {
		return d.db.Create(policy).Error
	}
	return d.db.Transaction(func(tx *gorm.DB) error {
		if err := d.lockAlertPolicies(tx); err != nil {
			return err
		}
		if err := tx.Create(policy).Error; err != nil {
			return err
		}
		return clearOtherDefaultAlertPolicies(tx, policy.ID)
	})
}

// UpdateAlertPolicy writes a profile and keeps the default flag on at most
// one profile, in one transaction:
//
//   - is_default=true clears the flag on every OTHER profile, so a promotion
//     is one atomic write and a reader never sees two defaults.
//   - is_default=false on the only default is refused with
//     ErrNoDefaultAlertPolicy, before any column is written.
//   - a profile that was not the default and stays that way touches no other
//     row — exactly the old full-column Save.
//
// Databases written before this rule can hold several defaults (the console
// used to demote the old default in a second request that could fail) and,
// between a manual edit and the next start, none (EnsureDefaultPolicy
// re-creates one at startup). No migration rewrites them, because choosing
// which of several defaults "wins" is the operator's call, not ours:
//
//   - several defaults: the state converges on the first save that says
//     which one it is — saving any profile with is_default=true leaves that
//     one alone. Until then the extra defaults may each be un-defaulted (it
//     is refused only for the last one), and edits of non-default profiles
//     change nothing.
//   - no default: promoting any profile is accepted; nothing is refused,
//     because no update can make that state worse.
func (d *Database) UpdateAlertPolicy(policy *models.AlertPolicy) error {
	return d.updateAlertPolicy(policy, false)
}

// UpdateAlertPolicyKeepDefault is UpdateAlertPolicy for a write that does not
// say whether the profile is the default: policy.IsDefault is replaced with
// the stored flag, read under the same lock as the write. Reading it before
// the transaction would let a concurrent promotion of another profile slip
// in between, and this save would then write back a stale true — two
// defaults.
func (d *Database) UpdateAlertPolicyKeepDefault(policy *models.AlertPolicy) error {
	return d.updateAlertPolicy(policy, true)
}

func (d *Database) updateAlertPolicy(policy *models.AlertPolicy, keepDefault bool) error {
	return d.db.Transaction(func(tx *gorm.DB) error {
		// Lock first, so the "is another default left?" count below cannot be
		// invalidated by a concurrent un-default, promotion or delete.
		if err := d.lockAlertPolicies(tx); err != nil {
			return err
		}
		var existing models.AlertPolicy
		if err := tx.Select("id", "is_default").First(&existing, policy.ID).Error; err != nil {
			return fmt.Errorf("update alert policy %d: load policy: %w", policy.ID, err)
		}
		if keepDefault {
			policy.IsDefault = existing.IsDefault
		}
		if existing.IsDefault && !policy.IsDefault {
			var others int64
			if err := tx.Model(&models.AlertPolicy{}).
				Where("is_default = ? AND id <> ?", true, policy.ID).
				Count(&others).Error; err != nil {
				return fmt.Errorf("update alert policy %d: count defaults: %w", policy.ID, err)
			}
			if others == 0 {
				return ErrNoDefaultAlertPolicy
			}
		}
		if err := tx.Save(policy).Error; err != nil {
			return err
		}
		if policy.IsDefault {
			return clearOtherDefaultAlertPolicies(tx, policy.ID)
		}
		return nil
	})
}

// alertPolicyLockKey serialises every write that can move the default flag
// ("FWALRTPL").
const alertPolicyLockKey int64 = 0x4657414c5254504c

// lockAlertPolicies serialises the writers of notification profiles until tx
// ends. A row lock is not enough: with no profile rows yet it locks nothing,
// so two creates-as-default could both commit, and it cannot hold off a
// delete that has not yet read its row. A transaction-scoped advisory lock
// on one fixed key covers both and is released by commit or rollback.
// SQLite has a single writer; the transaction alone orders the writes there.
func (d *Database) lockAlertPolicies(tx *gorm.DB) error {
	if !d.dialect.IsPostgres() {
		return nil
	}
	if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", alertPolicyLockKey).Error; err != nil {
		return fmt.Errorf("lock alert policies: %w", err)
	}
	return nil
}

// clearOtherDefaultAlertPolicies clears the default flag on every profile
// that carries it, except keepID. UpdateColumn writes that one column only:
// the demoted rows keep their updated_at and every other field.
func clearOtherDefaultAlertPolicies(tx *gorm.DB, keepID uint) error {
	if err := tx.Model(&models.AlertPolicy{}).
		Where("is_default = ? AND id <> ?", true, keepID).
		UpdateColumn("is_default", false).Error; err != nil {
		return fmt.Errorf("clear other default alert policies: %w", err)
	}
	return nil
}

// ErrDeleteDefaultAlertPolicy refuses deleting the default profile: the
// alert engine would be left with no fallback profile.
var ErrDeleteDefaultAlertPolicy = errors.New("cannot delete the default alert policy")

// DeleteAlertPolicy removes a non-default profile and its rules. It reads the
// flag under the same lock as the promotions, so a delete racing a promotion
// of the same profile either sees it as the default (and is refused) or
// deletes it before the promotion runs (which then finds no row).
func (d *Database) DeleteAlertPolicy(id uint) error {
	return d.db.Transaction(func(tx *gorm.DB) error {
		if err := d.lockAlertPolicies(tx); err != nil {
			return err
		}
		var policy models.AlertPolicy
		if err := tx.Select("id", "is_default").First(&policy, id).Error; err != nil {
			return fmt.Errorf("delete alert policy %d: load policy: %w", id, err)
		}
		if policy.IsDefault {
			return ErrDeleteDefaultAlertPolicy
		}
		if err := tx.Where("policy_id = ?", id).Delete(&models.AlertRule{}).Error; err != nil {
			return fmt.Errorf("delete alert policy %d: delete rules: %w", id, err)
		}
		return tx.Delete(&models.AlertPolicy{}, id).Error
	})
}

func (d *Database) BatchUpsertAlertRules(policyID uint, rules []models.AlertRule) error {
	// Delete existing rules for this policy
	if err := d.db.Where("policy_id = ?", policyID).Delete(&models.AlertRule{}).Error; err != nil {
		return fmt.Errorf("batch upsert alert rules for policy %d: delete existing: %w", policyID, err)
	}
	// Insert new rules. Enabled is FORCED true (v48): per-type on/off authority
	// moved to Event Rule Profile toggles and the resolver no longer consults
	// AlertRule.Enabled — forcing it here stops a stale client payload from
	// resurrecting retired false state (which a rollback binary WOULD honor).
	for i := range rules {
		rules[i].ID = 0
		rules[i].PolicyID = policyID
		rules[i].Enabled = true
	}
	if len(rules) > 0 {
		return d.db.Create(&rules).Error
	}
	return nil
}

// --- Device Alert Config CRUD ---

func (d *Database) GetDeviceAlertConfig(deviceID uint) (*models.DeviceAlertConfig, error) {
	var cfg models.DeviceAlertConfig
	err := d.db.Where("device_id = ?", deviceID).First(&cfg).Error
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (d *Database) UpsertDeviceAlertConfig(cfg *models.DeviceAlertConfig) error {
	var existing models.DeviceAlertConfig
	err := d.db.Where("device_id = ?", cfg.DeviceID).First(&existing).Error
	if err == nil {
		cfg.ID = existing.ID
		return d.db.Save(cfg).Error
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("upsert device alert config (device %d): lookup existing: %w", cfg.DeviceID, err)
	}
	return d.db.Create(cfg).Error
}

// UpsertDeviceAlertConfigWithProfile writes a device's alert config AND its
// event profile in ONE transaction.
//
// The two used to be two requests: the console committed the config, then
// assigned the profile. A failure between them left the operator with HALF
// an override applied and a save that reported failure — the classic
// partial write. One transaction means the override is applied whole or not
// at all.
//
// The event profile is written COLUMN-TARGETED after the config row is in
// place, so the column is set even when the config row did not exist yet
// (the create path sets it directly).
func (d *Database) UpsertDeviceAlertConfigWithProfile(cfg *models.DeviceAlertConfig, profileID *uint) error {
	return d.db.Transaction(func(tx *gorm.DB) error {
		var existing models.DeviceAlertConfig
		err := tx.Where("device_id = ?", cfg.DeviceID).First(&existing).Error
		switch {
		case err == nil:
			cfg.ID = existing.ID
			if err := tx.Save(cfg).Error; err != nil {
				return err
			}
			return tx.Model(&models.DeviceAlertConfig{}).Where("device_id = ?", cfg.DeviceID).
				Update("event_profile_id", profileID).Error
		case errors.Is(err, gorm.ErrRecordNotFound):
			cfg.EventProfileID = profileID
			return tx.Create(cfg).Error
		default:
			return fmt.Errorf("upsert device alert config (device %d): lookup existing: %w", cfg.DeviceID, err)
		}
	})
}

// UpsertSiteAlertConfigWithProfile is the site's variant of
// UpsertDeviceAlertConfigWithProfile.
func (d *Database) UpsertSiteAlertConfigWithProfile(cfg *models.SiteAlertConfig, profileID *uint) error {
	return d.db.Transaction(func(tx *gorm.DB) error {
		var existing models.SiteAlertConfig
		err := tx.Where("site_id = ?", cfg.SiteID).First(&existing).Error
		switch {
		case err == nil:
			cfg.ID = existing.ID
			if err := tx.Save(cfg).Error; err != nil {
				return err
			}
			return tx.Model(&models.SiteAlertConfig{}).Where("site_id = ?", cfg.SiteID).
				Update("event_profile_id", profileID).Error
		case errors.Is(err, gorm.ErrRecordNotFound):
			cfg.EventProfileID = profileID
			return tx.Create(cfg).Error
		default:
			return fmt.Errorf("upsert site alert config (site %d): lookup existing: %w", cfg.SiteID, err)
		}
	})
}

func (d *Database) DeleteDeviceAlertConfig(deviceID uint) error {
	return d.db.Where("device_id = ?", deviceID).Delete(&models.DeviceAlertConfig{}).Error
}

func (d *Database) GetAllDeviceAlertConfigs() ([]models.DeviceAlertConfig, error) {
	var configs []models.DeviceAlertConfig
	err := d.db.Find(&configs).Error
	return configs, err
}

// --- Site Alert Config CRUD ---

func (d *Database) GetSiteAlertConfig(siteID uint) (*models.SiteAlertConfig, error) {
	var cfg models.SiteAlertConfig
	err := d.db.Where("site_id = ?", siteID).First(&cfg).Error
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (d *Database) UpsertSiteAlertConfig(cfg *models.SiteAlertConfig) error {
	var existing models.SiteAlertConfig
	err := d.db.Where("site_id = ?", cfg.SiteID).First(&existing).Error
	if err == nil {
		cfg.ID = existing.ID
		return d.db.Save(cfg).Error
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("upsert site alert config (site %d): lookup existing: %w", cfg.SiteID, err)
	}
	return d.db.Create(cfg).Error
}

func (d *Database) DeleteSiteAlertConfig(siteID uint) error {
	return d.db.Where("site_id = ?", siteID).Delete(&models.SiteAlertConfig{}).Error
}

func (d *Database) GetAllSiteAlertConfigs() ([]models.SiteAlertConfig, error) {
	var configs []models.SiteAlertConfig
	err := d.db.Find(&configs).Error
	return configs, err
}

// --- Maintenance Window CRUD ---

func (d *Database) GetMaintenanceWindows() ([]models.MaintenanceWindow, error) {
	var windows []models.MaintenanceWindow
	err := d.db.Order("start_time DESC").Find(&windows).Error
	return windows, err
}

func (d *Database) GetActiveMaintenanceWindows() ([]models.MaintenanceWindow, error) {
	now := time.Now()
	// Recurring windows cannot be filtered in SQL by their stored end_time
	// (that is the first occurrence's end); fetch them all and evaluate the
	// schedule in Go. One-off windows keep the indexed range query.
	var candidates []models.MaintenanceWindow
	if err := d.db.Where(
		"recurring = ? OR (start_time <= ? AND end_time >= ?)",
		true, now, now,
	).Find(&candidates).Error; err != nil {
		return nil, err
	}
	active := make([]models.MaintenanceWindow, 0, len(candidates))
	for _, window := range candidates {
		if window.ActiveAt(now) {
			active = append(active, window)
		}
	}
	return active, nil
}

// GetUnexpiredMaintenanceWindows returns windows whose end_time is still in the
// future — active now OR scheduled ahead. The alert-policy cache loads these
// (rather than only currently-active ones, LC-9) so a window created in advance
// is already in a long-lived process's snapshot when it starts;
// resolveAlertConfig re-checks start/end against time.Now() on every evaluation.
func (d *Database) GetUnexpiredMaintenanceWindows() ([]models.MaintenanceWindow, error) {
	var windows []models.MaintenanceWindow
	// Recurring windows have no series end (delete stops them), so they are
	// always candidates; resolveAlertConfig re-evaluates ActiveAt(now).
	err := d.db.Where("recurring = ? OR end_time >= ?", true, time.Now()).Find(&windows).Error
	return windows, err
}

func (d *Database) CreateMaintenanceWindow(w *models.MaintenanceWindow) error {
	return d.db.Create(w).Error
}

func (d *Database) UpdateMaintenanceWindow(w *models.MaintenanceWindow) error {
	return d.db.Save(w).Error
}

func (d *Database) DeleteMaintenanceWindow(id uint) error {
	return d.db.Delete(&models.MaintenanceWindow{}, id).Error
}

// --- Enhanced Alert methods ---

// ackUpdates is the column set every acknowledge writes.
//
// Empty notes mean "keep what the row has": the key is left out of the UPDATE,
// so an acknowledge without a note can never blank one the operator saved
// earlier (PATCH /alerts/:id/notes writes notes on an open alert). Non-empty
// notes are set as before.
func ackUpdates(now time.Time, notes string) map[string]interface{} {
	updates := map[string]interface{}{
		"acknowledged":    true,
		"acknowledged_at": now,
	}
	if strings.TrimSpace(notes) != "" {
		updates["notes"] = notes
	}
	return updates
}

// AcknowledgeAlertEnhanced acknowledges one alert. It only ever makes the
// open -> acknowledged transition: a row that is already acknowledged is left
// untouched (its acknowledged_at and notes stand), so a repeated or stale
// request cannot falsify the ack time or replace the notes - which for an
// auto-resolved row carry the "Auto-resolved:" marker the MTTA statistic keys
// on. Notes on an acknowledged alert are edited with UpdateAlertNotes.
func (d *Database) AcknowledgeAlertEnhanced(id uint, notes string) error {
	return d.db.Model(&models.Alert{}).
		Where("id = ? AND acknowledged = ?", id, false).
		Updates(ackUpdates(time.Now(), notes)).Error
}

// SnoozeAlert sets SnoozedUntil to the given timestamp (v0.10.218,
// bundle G2). The handler clamps `until` into a 1h..30d window before
// calling here. Audit fields SnoozedBy / SnoozedReason are recorded for
// post-mortem review.
func (d *Database) SnoozeAlert(id uint, until time.Time, by, reason string) error {
	return d.db.Model(&models.Alert{}).Where("id = ?", id).Updates(map[string]interface{}{
		"snoozed_until":  until,
		"snoozed_by":     by,
		"snoozed_reason": reason,
	}).Error
}

// UnsnoozeAlert clears the snooze window (v0.10.218, bundle G2). Used
// when an operator changes their mind, or programmatically from the
// frontend when a snooze duration has obviously elapsed.
func (d *Database) UnsnoozeAlert(id uint) error {
	return d.db.Model(&models.Alert{}).Where("id = ?", id).Updates(map[string]interface{}{
		"snoozed_until":  nil,
		"snoozed_by":     "",
		"snoozed_reason": "",
	}).Error
}

// AcknowledgeAlertsBulk acknowledges the OPEN rows whose ID is in ids, in a
// single UPDATE, and returns how many rows made the transition. Rows in the
// list that are already acknowledged are skipped, not rewritten (see
// AcknowledgeAlertEnhanced), so the count can be lower than len(ids). Empty
// notes keep each row's existing notes (ackUpdates).
//
// Caller is responsible for capping len(ids); a sensible upper bound (e.g. 500)
// is enforced by the handler so we don't send unbounded SQL parameter lists.
func (d *Database) AcknowledgeAlertsBulk(ids []uint, notes string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	res := d.db.Model(&models.Alert{}).
		Where("id IN ?", ids).
		Where("acknowledged = ?", false).
		Updates(ackUpdates(time.Now(), notes))
	return res.RowsAffected, res.Error
}

// AlertFilter narrows an alert query for bulk ack-by-filter. Empty / zero
// fields are not added to the WHERE clause. Mirrors the query parameters
// accepted by GetAlerts so the client can ack exactly the rows it sees.
type AlertFilter struct {
	DeviceID     uint   // 0 = any
	AlertType    string // "" = any
	Severity     string // "" = any
	Acknowledged *bool  // nil = any (typically the caller passes false to ack only unacked rows)
	// IncludeSnoozed keeps the SNOOZED rows in scope. It defaults to false so
	// the filter matches the LIST's default, which hides snoozed alerts
	// (handlers_analytics.go: "snoozed_until IS NULL OR snoozed_until < now").
	//
	// Without this the by-filter bulk actions reached alerts the list was
	// hiding: the operator was shown N alerts and the action touched more.
	IncludeSnoozed bool
	// SiteID scopes to a site exactly as the LIST does (handlers_analytics.go,
	// applyAlertFilters): device-scoped alerts via device->site, plus
	// site-scoped alerts via alerts.site_id. "unassigned" is the null-site
	// bucket; "" = any. The caller validates a numeric value.
	//
	// It was missing, so "Select all N matching" under a site filter reached
	// every site: the classic console sent site_id, this filter dropped it.
	SiteID string
}

// scopeToSite applies AlertFilter.SiteID with the list's own predicate. The
// OR is parenthesised so it cannot widen the other conditions.
func scopeToSite(q *gorm.DB, siteID string) *gorm.DB {
	switch siteID {
	case "":
		return q
	case "unassigned":
		return q.Where("device_id IN (SELECT id FROM devices WHERE site_id IS NULL)")
	default:
		return q.Where("(device_id IN (SELECT id FROM devices WHERE site_id = ?) OR site_id = ?)", siteID, siteID)
	}
}

// AcknowledgeAlertsByFilter acknowledges the OPEN rows matching the filter.
// Used by the admin UI's "Select all N matching" -> "Acknowledge" flow when
// the result set is too large to ship as an ID list. Single UPDATE; bounded
// only by the filter, not by client-side IDs.
//
// Whatever the filter says, only unacknowledged rows are written: the
// "acknowledged = false" predicate is unconditional, so a filter that omits
// Acknowledged - or asks for acknowledged rows - cannot rewrite the ack time
// and notes of alerts that were acknowledged long ago (Acknowledged=true
// therefore matches nothing). Empty notes keep each row's existing notes
// (ackUpdates). Returns the number of rows that made the transition.
func (d *Database) AcknowledgeAlertsByFilter(f AlertFilter, notes string) (int64, error) {
	now := time.Now()
	q := d.db.Model(&models.Alert{}).Where("acknowledged = ?", false)
	if f.DeviceID > 0 {
		q = q.Where("device_id = ?", f.DeviceID)
	}
	q = scopeToSite(q, f.SiteID)
	if f.AlertType != "" {
		q = q.Where("alert_type = ?", f.AlertType)
	}
	if f.Severity != "" {
		q = q.Where("severity = ?", f.Severity)
	}
	if f.Acknowledged != nil {
		q = q.Where("acknowledged = ?", *f.Acknowledged)
	}
	if !f.IncludeSnoozed {
		q = q.Where("snoozed_until IS NULL OR snoozed_until < ?", now)
	}
	res := q.Updates(ackUpdates(now, notes))
	return res.RowsAffected, res.Error
}

// SnoozeAlertsBulk sets snoozed_until to `until` (with audit fields
// `by` and `reason`) for every alert whose ID is in `ids`, in a single
// UPDATE. AUDIT-143: the audit complained that bulk-ack had both an
// ID-list form and a filter form, but bulk-snooze only had a single-
// alert form. This brings bulk-snooze to parity.
//
// Caller is responsible for capping len(ids); the handler enforces
// the same 500-row limit that AcknowledgeAlertsBulk uses.
//
// `until` is the snooze-expiry timestamp; the handler clamps the
// `hours` value to [1, 720] before calling here.
func (d *Database) SnoozeAlertsBulk(ids []uint, until time.Time, by, reason string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	res := d.db.Model(&models.Alert{}).
		Where("id IN ?", ids).
		Updates(map[string]interface{}{
			"snoozed_until":  until,
			"snoozed_by":     by,
			"snoozed_reason": reason,
		})
	return res.RowsAffected, res.Error
}

// SnoozeAlertsByFilter sets snoozed_until on every alert matching
// the filter. AUDIT-143: mirror of AcknowledgeAlertsByFilter for
// the snooze flow. Used by the admin UI's "Select all N matching"
// → "Snooze for 4h" flow.
//
// Same filter semantics as AcknowledgeAlertsByFilter (DeviceID,
// AlertType, Severity, Acknowledged). The Acknowledged filter
// is especially useful here — an operator who wants to snooze
// only the unacked alerts can pass `acknowledged=false` to skip
// already-handled rows.
//
// `until` is the snooze-expiry timestamp; the handler clamps
// the `hours` value to [1, 720] before calling here.
func (d *Database) SnoozeAlertsByFilter(f AlertFilter, until time.Time, by, reason string) (int64, error) {
	q := d.db.Model(&models.Alert{})
	if f.DeviceID > 0 {
		q = q.Where("device_id = ?", f.DeviceID)
	}
	q = scopeToSite(q, f.SiteID)
	if f.AlertType != "" {
		q = q.Where("alert_type = ?", f.AlertType)
	}
	if f.Severity != "" {
		q = q.Where("severity = ?", f.Severity)
	}
	if f.Acknowledged != nil {
		q = q.Where("acknowledged = ?", *f.Acknowledged)
	}
	if !f.IncludeSnoozed {
		q = q.Where("snoozed_until IS NULL OR snoozed_until < ?", time.Now())
	}
	res := q.Updates(map[string]interface{}{
		"snoozed_until":  until,
		"snoozed_by":     by,
		"snoozed_reason": reason,
	})
	return res.RowsAffected, res.Error
}

func (d *Database) UpdateAlertNotes(id uint, notes string) error {
	return d.db.Model(&models.Alert{}).Where("id = ?", id).Update("notes", notes).Error
}

func (d *Database) GetUnacknowledgedAlerts(since time.Time) ([]models.Alert, error) {
	var alerts []models.Alert
	// LC-10: an actively-snoozed alert is operator-silenced — it must not feed
	// the escalation engine until the snooze expires (mirrors the UI's default
	// list filter, which hides rows with snoozed_until in the future).
	err := d.db.Where("acknowledged = ? AND suppressed = ? AND timestamp > ? AND (snoozed_until IS NULL OR snoozed_until < ?)",
		false, false, since, time.Now()).
		Find(&alerts).Error
	return alerts, err
}

// --- Operational response stats (v0.11 Tranche 2, F05/F06) -----------------

// NoiseRow is one row of the noisiest-alerts leaderboard: a (type, device)
// pair with its fire count over the window.
type NoiseRow struct {
	AlertType  string `json:"alert_type"`
	DeviceID   uint   `json:"device_id"`
	DeviceName string `json:"device_name"`
	Count      int64  `json:"count"`
	Suppressed int64  `json:"suppressed"`
}

// syntheticCompanionMetrics are the metric_name discriminators of rows the
// alert paths create as instant-acked companions, not operator work items:
// sendRecovery's "recovery" records and closeIncident's F12 "incident"
// summaries. Both carry AcknowledgedAt==ResolvedAt==Timestamp, so counting
// them would inject zero-minute samples into MTTA/MTTR (LC-27).
var syntheticCompanionMetrics = []string{"recovery", "incident"}

// GetAlertResponseStats computes MTTA/MTTR over the trailing window (days).
// Durations are averaged in SQL (conditional AVG/COUNT) so the whole window is
// summarised deterministically rather than an arbitrary DB-ordered slice —
// AUDIT-266. Synthetic companion rows (recovery + incident summaries) are
// excluded everywhere; auto-resolved rows (notes "Auto-resolved: …") count
// toward MTTR (the condition's lifetime) but NOT MTTA — auto-ack would fake
// instant operator response. The `>= 0` guards drop clock-skew rows whose
// ack/resolve predate the alert. notes is COALESCE'd to an empty string so a NULL scans as
// the empty string the former Go loop saw (SQL NULL is not false, so a bare
// `notes NOT LIKE` would wrongly exclude a NULL-notes acked row).
func (d *Database) GetAlertResponseStats(days int) (mttaMinutes, mttrMinutes float64, ackedCount, resolvedCount int64, err error) {
	cutoff := time.Now().AddDate(0, 0, -days)
	ackMin := d.dialect.MinutesBetween("acknowledged_at", "timestamp")
	resMin := d.dialect.MinutesBetween("resolved_at", "timestamp")
	// MTTA excludes auto-resolved rows; MTTR includes them. Both drop negative
	// (pre-alert) durations. The LIKE prefix mirrors strings.HasPrefix.
	ackCond := fmt.Sprintf("acknowledged_at IS NOT NULL AND COALESCE(notes, '') NOT LIKE 'Auto-resolved:%%' AND %s >= 0", ackMin)
	resCond := fmt.Sprintf("resolved_at IS NOT NULL AND %s >= 0", resMin)
	selectExpr := fmt.Sprintf(
		"COUNT(CASE WHEN %[1]s THEN 1 END) AS acked_count, "+
			"AVG(CASE WHEN %[1]s THEN %[2]s END) AS mtta, "+
			"COUNT(CASE WHEN %[3]s THEN 1 END) AS resolved_count, "+
			"AVG(CASE WHEN %[3]s THEN %[4]s END) AS mttr",
		ackCond, ackMin, resCond, resMin)

	var agg struct {
		AckedCount    int64
		Mtta          sql.NullFloat64
		ResolvedCount int64
		Mttr          sql.NullFloat64
	}
	if err = d.db.Model(&models.Alert{}).
		Select(selectExpr).
		Where("timestamp > ? AND metric_name NOT IN ? AND (acknowledged_at IS NOT NULL OR resolved_at IS NOT NULL)", cutoff, syntheticCompanionMetrics).
		Scan(&agg).Error; err != nil {
		return 0, 0, 0, 0, err
	}
	return agg.Mtta.Float64, agg.Mttr.Float64, agg.AckedCount, agg.ResolvedCount, nil
}

// GetNoisiestAlerts returns the top (alert_type, device) pairs by fire count
// over the trailing window — the F06 noise leaderboard.
func (d *Database) GetNoisiestAlerts(days, limit int) ([]NoiseRow, error) {
	cutoff := time.Now().AddDate(0, 0, -days)
	var out []NoiseRow
	err := d.db.Model(&models.Alert{}).
		Select("alerts.alert_type AS alert_type, alerts.device_id AS device_id, COALESCE(devices.name, '') AS device_name, COUNT(*) AS count, SUM(CASE WHEN alerts.suppressed THEN 1 ELSE 0 END) AS suppressed").
		Joins("LEFT JOIN devices ON devices.id = alerts.device_id").
		Where("alerts.timestamp > ? AND alerts.metric_name NOT IN ?", cutoff, syntheticCompanionMetrics).
		Group("alerts.alert_type, alerts.device_id, devices.name").
		Order("count DESC").
		Limit(limit).
		Scan(&out).Error
	return out, err
}
