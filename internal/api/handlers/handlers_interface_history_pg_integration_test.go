//go:build integration

package handlers

import (
	"testing"

	"firewall-mon/internal/config"
	"firewall-mon/internal/database"
)

// TestGetInterfaceHistory_NewestSamplesOldestFirst_PG runs the newest-N
// interface history test on real PostgreSQL, where interface_stats is a
// monthly-partitioned parent: the ORDER BY timestamp DESC LIMIT must pick the
// newest rows across leaves, which SQLite (one plain table) cannot show.
// Skips unless TEST_PG_DSN is set.
func TestGetInterfaceHistory_NewestSamplesOldestFirst_PG(t *testing.T) {
	db := database.NewIntegrationDB(t) // skips if TEST_PG_DSN unset
	if err := db.EnsurePartitions(); err != nil {
		t.Fatalf("EnsurePartitions: %v", err)
	}
	h := NewHandler(&config.Config{}, nil, db)
	assertInterfaceHistoryNewestOldestFirst(t, h)
}
