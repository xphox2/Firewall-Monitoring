package alerts

import "firewall-mon/internal/database"

// RefreshEventRules reloads only the Event Rule engine state. Production
// always goes through RefreshPolicyCache, which installs this state and the
// policy cache in one swap; the rule-engine tests use this narrower reload so
// a policy cache they installed by hand is left alone.
func (am *AlertManager) RefreshEventRules(db *database.Database) {
	if db == nil {
		return
	}
	st, ok := am.loadEventRuleState(db)
	if !ok {
		return
	}
	am.mu.Lock()
	am.installEventRuleStateLocked(st)
	am.mu.Unlock()
}
