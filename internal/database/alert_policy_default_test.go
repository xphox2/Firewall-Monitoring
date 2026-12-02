package database

import (
	"errors"
	"testing"

	"firewall-mon/internal/models"
)

// defaultCount returns how many notification profiles carry the default flag.
func defaultCount(t *testing.T, d *Database) int64 {
	t.Helper()
	var n int64
	if err := d.db.Model(&models.AlertPolicy{}).Where("is_default = ?", true).Count(&n).Error; err != nil {
		t.Fatalf("count the default profiles: %v", err)
	}
	return n
}

// forceDefault writes the flag straight to the table, past the store's rule,
// to build the states an older database can hold (several defaults, or none).
func forceDefault(t *testing.T, d *Database, id uint, isDefault bool) {
	t.Helper()
	if err := d.db.Model(&models.AlertPolicy{}).Where("id = ?", id).
		UpdateColumn("is_default", isDefault).Error; err != nil {
		t.Fatalf("force is_default=%v on profile %d: %v", isDefault, id, err)
	}
}

// seedPolicy stores a profile and returns it.
func seedPolicy(t *testing.T, d *Database, name string, isDefault bool) *models.AlertPolicy {
	t.Helper()
	p := &models.AlertPolicy{Name: name, IsDefault: isDefault, CooldownMinutes: 5}
	if err := d.CreateAlertPolicy(p); err != nil {
		t.Fatalf("create the profile %q: %v", name, err)
	}
	return p
}

// TestCreateAlertPolicy_AsDefaultClearsTheOthers pins that a profile created
// as the default takes the flag ALONE.
//
// The store used to write whatever it was handed, so two profiles could carry
// the default flag at once — and the alert engine keeps the LAST default it
// walks (internal/alerts/policy.go), which is alphabetical, not intentional.
func TestCreateAlertPolicy_AsDefaultClearsTheOthers(t *testing.T) {
	d := NewDatabaseForTesting(t)

	first := seedPolicy(t, d, "first", true)
	if got := defaultCount(t, d); got != 1 {
		t.Fatalf("the seeded default was not stored as the only default: %d defaults", got)
	}

	second := seedPolicy(t, d, "second", true)

	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
	stored, err := d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the first profile back: %v", err)
	}
	if stored.IsDefault {
		t.Error("the first profile is still the default after a second profile was created as the default")
	}
	stored, err = d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the second profile back: %v", err)
	}
	if !stored.IsDefault {
		t.Error("the new profile did not become the default")
	}
}

// TestUpdateAlertPolicy_PromotionClearsTheOthers pins the promotion: making a
// profile the default clears the flag on every OTHER profile, in the same
// write.
//
// The console used to do this as two requests (promote, then demote the old
// default), so a failure between them left TWO profiles marked default — and
// the engine then picked one of them by name.
func TestUpdateAlertPolicy_PromotionClearsTheOthers(t *testing.T) {
	d := NewDatabaseForTesting(t)

	first := seedPolicy(t, d, "first", true)
	second := seedPolicy(t, d, "second", false)

	promoted, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the profile to promote: %v", err)
	}
	promoted.IsDefault = true
	if err := d.UpdateAlertPolicy(promoted); err != nil {
		t.Fatalf("promote the profile: %v", err)
	}

	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
	old, err := d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the old default back: %v", err)
	}
	if old.IsDefault {
		t.Error("the old default is still marked default after the promotion")
	}
	newer, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the promoted profile back: %v", err)
	}
	if !newer.IsDefault {
		t.Error("the promoted profile is not marked default")
	}
}

// TestUpdateAlertPolicy_RefusesToClearTheLastDefault pins that the fleet
// keeps exactly one default profile.
//
// The engine resolves the DEFAULT profile for every scope without an
// override (internal/alerts/policy.go: the policy cache keeps ONE
// defaultPolicy), so a fleet with no default has no channels, no cooldown
// and no per-type rules. Clearing the last default is therefore refused —
// and refused WITHOUT writing, so the stored row is untouched.
func TestUpdateAlertPolicy_RefusesToClearTheLastDefault(t *testing.T) {
	d := NewDatabaseForTesting(t)

	only := seedPolicy(t, d, "only", true)

	cleared, err := d.GetAlertPolicy(only.ID)
	if err != nil {
		t.Fatalf("read the profile: %v", err)
	}
	cleared.IsDefault = false
	cleared.CooldownMinutes = 42
	err = d.UpdateAlertPolicy(cleared)
	if err == nil {
		t.Fatal("clearing the only default profile was accepted — the fleet would have no default")
	}
	if !errors.Is(err, ErrNoDefaultAlertPolicy) {
		t.Fatalf("the refusal is not the documented one: %v", err)
	}

	stored, err := d.GetAlertPolicy(only.ID)
	if err != nil {
		t.Fatalf("read the profile back: %v", err)
	}
	if !stored.IsDefault {
		t.Error("the refused update still cleared the default flag")
	}
	if stored.CooldownMinutes == 42 {
		t.Error("the refused update still wrote the other columns")
	}
	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
}

// TestUpdateAlertPolicy_AllowsClearingOneOfTwoDefaults pins the legacy case:
// an install that already carries two defaults (written before the store
// enforced the rule) can still drop one of them — only the LAST default is
// protected.
func TestUpdateAlertPolicy_AllowsClearingOneOfTwoDefaults(t *testing.T) {
	d := NewDatabaseForTesting(t)

	first := seedPolicy(t, d, "first", true)
	second := seedPolicy(t, d, "second", false)
	forceDefault(t, d, second.ID, true)

	cleared, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the profile: %v", err)
	}
	cleared.IsDefault = false
	if err := d.UpdateAlertPolicy(cleared); err != nil {
		t.Fatalf("clearing one of two defaults was refused: %v", err)
	}
	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
	kept, err := d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the kept default back: %v", err)
	}
	if !kept.IsDefault {
		t.Error("the remaining default lost its flag")
	}
}

// TestUpdateAlertPolicy_NonDefaultUpdateKeepsTheDefault pins that an
// ordinary edit of a non-default profile does not touch the default flag.
func TestUpdateAlertPolicy_NonDefaultUpdateKeepsTheDefault(t *testing.T) {
	d := NewDatabaseForTesting(t)

	first := seedPolicy(t, d, "first", true)
	second := seedPolicy(t, d, "second", false)

	edited, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the profile: %v", err)
	}
	edited.CooldownMinutes = 30
	if err := d.UpdateAlertPolicy(edited); err != nil {
		t.Fatalf("update the profile: %v", err)
	}
	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
	stored, err := d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the default back: %v", err)
	}
	if !stored.IsDefault {
		t.Error("editing another profile cleared the default flag")
	}
}

// TestUpdateAlertPolicy_SeveralDefaultsConvergeOnTheSavedOne pins what happens
// to a database that already holds several defaults: saving one of them as
// the default leaves it the only one, and editing a NON-default profile in
// that state changes no flag.
func TestUpdateAlertPolicy_SeveralDefaultsConvergeOnTheSavedOne(t *testing.T) {
	d := NewDatabaseForTesting(t)

	first := seedPolicy(t, d, "first", true)
	second := seedPolicy(t, d, "second", false)
	third := seedPolicy(t, d, "third", false)
	forceDefault(t, d, second.ID, true)

	bystander, err := d.GetAlertPolicy(third.ID)
	if err != nil {
		t.Fatalf("read the non-default profile: %v", err)
	}
	bystander.CooldownMinutes = 11
	if err := d.UpdateAlertPolicy(bystander); err != nil {
		t.Fatalf("edit the non-default profile: %v", err)
	}
	if got := defaultCount(t, d); got != 2 {
		t.Fatalf("editing a non-default profile changed the default flags: %d defaults, want the 2 that were there", got)
	}

	keep, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the profile to keep: %v", err)
	}
	if err := d.UpdateAlertPolicy(keep); err != nil {
		t.Fatalf("save one of the defaults: %v", err)
	}
	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
	other, err := d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the other default back: %v", err)
	}
	if other.IsDefault {
		t.Error("the other default kept its flag")
	}
}

// TestUpdateAlertPolicy_NoDefaultAcceptsEditsAndPromotion pins the other
// legacy state: with no default at all, an ordinary edit is not refused and a
// promotion works.
func TestUpdateAlertPolicy_NoDefaultAcceptsEditsAndPromotion(t *testing.T) {
	d := NewDatabaseForTesting(t)

	first := seedPolicy(t, d, "first", true)
	second := seedPolicy(t, d, "second", false)
	forceDefault(t, d, first.ID, false)

	edited, err := d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the profile: %v", err)
	}
	edited.CooldownMinutes = 12
	if err := d.UpdateAlertPolicy(edited); err != nil {
		t.Fatalf("an edit was refused while no profile is the default: %v", err)
	}
	if got := defaultCount(t, d); got != 0 {
		t.Fatalf("an ordinary edit set a default: %d", got)
	}

	promoted, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the profile to promote: %v", err)
	}
	promoted.IsDefault = true
	if err := d.UpdateAlertPolicy(promoted); err != nil {
		t.Fatalf("promote a profile: %v", err)
	}
	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
}

// TestUpdateAlertPolicy_DemotionWritesOnlyTheFlag pins that the profile
// losing the default keeps every other column.
func TestUpdateAlertPolicy_DemotionWritesOnlyTheFlag(t *testing.T) {
	d := NewDatabaseForTesting(t)

	first := &models.AlertPolicy{
		Name: "first", IsDefault: true, CooldownMinutes: 7,
		NotifyEmail: true, EmailRecipients: "noc@example.com",
	}
	if err := d.CreateAlertPolicy(first); err != nil {
		t.Fatalf("create the default: %v", err)
	}
	second := seedPolicy(t, d, "second", false)

	promoted, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the profile to promote: %v", err)
	}
	promoted.IsDefault = true
	if err := d.UpdateAlertPolicy(promoted); err != nil {
		t.Fatalf("promote the profile: %v", err)
	}

	old, err := d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the old default back: %v", err)
	}
	if old.IsDefault {
		t.Error("the old default kept its flag")
	}
	if old.CooldownMinutes != 7 || !old.NotifyEmail || old.EmailRecipients != "noc@example.com" {
		t.Errorf("the demotion changed other columns: %+v", old)
	}
}

// TestUpdateAlertPolicyKeepDefault_ReadsTheFlagInsideTheWrite pins that a
// write which does not say whether the profile is the default takes the flag
// from the row as it stands when the write runs, not from the caller's copy.
//
// The caller's copy can be stale: a profile read while it was the default,
// then promoted away from by another request, must not be written back with
// is_default=true — that would leave two defaults.
func TestUpdateAlertPolicyKeepDefault_ReadsTheFlagInsideTheWrite(t *testing.T) {
	d := NewDatabaseForTesting(t)

	first := seedPolicy(t, d, "first", true)
	second := seedPolicy(t, d, "second", false)

	stale, err := d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the default profile: %v", err)
	}

	promoted, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the profile to promote: %v", err)
	}
	promoted.IsDefault = true
	if err := d.UpdateAlertPolicy(promoted); err != nil {
		t.Fatalf("promote the second profile: %v", err)
	}

	stale.CooldownMinutes = 11
	if !stale.IsDefault {
		t.Fatal("the stale copy should still say default")
	}
	if err := d.UpdateAlertPolicyKeepDefault(stale); err != nil {
		t.Fatalf("save the stale copy: %v", err)
	}
	if stale.IsDefault {
		t.Error("the saved copy was not given the stored flag (false)")
	}
	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
	stored, err := d.GetAlertPolicy(second.ID)
	if err != nil {
		t.Fatalf("read the promoted profile back: %v", err)
	}
	if !stored.IsDefault {
		t.Error("the stale save took the default away from the promoted profile")
	}
	stored, err = d.GetAlertPolicy(first.ID)
	if err != nil {
		t.Fatalf("read the first profile back: %v", err)
	}
	if stored.IsDefault || stored.CooldownMinutes != 11 {
		t.Errorf("the stale save wrote is_default=%v cooldown=%d, want false and 11", stored.IsDefault, stored.CooldownMinutes)
	}
}

// TestUpdateAlertPolicyKeepDefault_KeepsAStoredDefault pins the other side:
// a caller copy that says "not default" does not clear the stored default
// (and so is not refused as clearing the last one).
func TestUpdateAlertPolicyKeepDefault_KeepsAStoredDefault(t *testing.T) {
	d := NewDatabaseForTesting(t)

	only := seedPolicy(t, d, "only", true)
	edited, err := d.GetAlertPolicy(only.ID)
	if err != nil {
		t.Fatalf("read the profile: %v", err)
	}
	edited.IsDefault = false
	if err := d.UpdateAlertPolicyKeepDefault(edited); err != nil {
		t.Fatalf("save without touching the flag: %v", err)
	}
	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag, want exactly 1", got)
	}
}

// TestDeleteAlertPolicy_DefaultIsRefused pins that the default profile cannot
// be deleted, and that deleting another profile takes its rules with it.
func TestDeleteAlertPolicy_DefaultIsRefused(t *testing.T) {
	d := NewDatabaseForTesting(t)

	def := seedPolicy(t, d, "default", true)
	other := seedPolicy(t, d, "other", false)
	if err := d.BatchUpsertAlertRules(other.ID, []models.AlertRule{{AlertType: "INTERFACE_DOWN"}}); err != nil {
		t.Fatalf("seed a rule: %v", err)
	}

	if err := d.DeleteAlertPolicy(def.ID); !errors.Is(err, ErrDeleteDefaultAlertPolicy) {
		t.Fatalf("deleting the default returned %v, want ErrDeleteDefaultAlertPolicy", err)
	}
	if got := defaultCount(t, d); got != 1 {
		t.Errorf("%d profiles carry the default flag after the refused delete, want 1", got)
	}

	if err := d.DeleteAlertPolicy(other.ID); err != nil {
		t.Fatalf("delete the non-default profile: %v", err)
	}
	if _, err := d.GetAlertPolicy(other.ID); err == nil {
		t.Error("the deleted profile is still there")
	}
	var rules int64
	if err := d.db.Model(&models.AlertRule{}).Where("policy_id = ?", other.ID).Count(&rules).Error; err != nil {
		t.Fatalf("count the rules: %v", err)
	}
	if rules != 0 {
		t.Errorf("%d rules of the deleted profile remain, want 0", rules)
	}
}
