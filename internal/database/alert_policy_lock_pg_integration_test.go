//go:build integration

package database

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"firewall-mon/internal/models"
)

// The default-notification-profile rule (exactly one default) is kept by a
// transaction-scoped advisory lock that only exists on PostgreSQL; the SQLite
// unit tests have one writer and cannot show it working. These tests race
// real concurrent transactions against it. Each race is run several rounds:
// without the lock, READ COMMITTED lets two writers each miss the other's
// uncommitted row, and the end state breaks the rule.

const alertPolicyRaceWriters = 8
const alertPolicyRaceRounds = 5

func pgCountDefaultPolicies(t *testing.T, d *Database) int64 {
	t.Helper()
	var n int64
	if err := d.Gorm().Model(&models.AlertPolicy{}).Where("is_default = ?", true).Count(&n).Error; err != nil {
		t.Fatalf("count defaults: %v", err)
	}
	return n
}

func pgResetPolicies(t *testing.T, d *Database) {
	t.Helper()
	if err := d.Gorm().Exec("DELETE FROM alert_rules").Error; err != nil {
		t.Fatalf("clear rules: %v", err)
	}
	if err := d.Gorm().Exec("DELETE FROM alert_policies").Error; err != nil {
		t.Fatalf("clear policies: %v", err)
	}
}

// runConcurrently starts every fn at once (behind one gate) and returns
// their errors in order.
func runConcurrently(fns []func() error) []error {
	errs := make([]error, len(fns))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, fn := range fns {
		wg.Add(1)
		go func(i int, fn func() error) {
			defer wg.Done()
			<-start
			errs[i] = fn()
		}(i, fn)
	}
	close(start)
	wg.Wait()
	return errs
}

func TestPostgresAlertPolicyDefaultLock(t *testing.T) {
	d := newPGForTest(t) // skips if TEST_PG_DSN is unset
	if sqlDB, err := d.Gorm().DB(); err == nil {
		// Every writer needs its own connection, or the pool serialises them
		// and the race never happens.
		sqlDB.SetMaxOpenConns(alertPolicyRaceWriters + 2)
	}

	// The races below only fail without the lock when two writers happen to
	// overlap, which the fast paths (create, promote) rarely do. This one is
	// deterministic: with the lock held elsewhere, every writer that can move
	// the default flag must wait for it.
	t.Run("EveryWriterWaitsForTheLock", func(t *testing.T) {
		pgResetPolicies(t, d)
		if err := d.CreateAlertPolicy(&models.AlertPolicy{Name: "seed", IsDefault: true}); err != nil {
			t.Fatalf("seed: %v", err)
		}
		promote := &models.AlertPolicy{Name: "to-promote"}
		victim := &models.AlertPolicy{Name: "to-delete"}
		edit := &models.AlertPolicy{Name: "to-edit"}
		for _, p := range []*models.AlertPolicy{promote, victim, edit} {
			if err := d.CreateAlertPolicy(p); err != nil {
				t.Fatalf("create: %v", err)
			}
		}

		sqlDB, err := d.Gorm().DB()
		if err != nil {
			t.Fatalf("sql handle: %v", err)
		}
		ctx := context.Background()
		holder, err := sqlDB.Conn(ctx)
		if err != nil {
			t.Fatalf("holder conn: %v", err)
		}
		defer holder.Close()
		if _, err := holder.ExecContext(ctx, "SELECT pg_advisory_lock($1)", alertPolicyLockKey); err != nil {
			t.Fatalf("hold lock: %v", err)
		}
		released := false
		release := func() {
			if !released {
				released = true
				if _, err := holder.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", alertPolicyLockKey); err != nil {
					t.Errorf("release lock: %v", err)
				}
			}
		}
		defer release()

		writers := map[string]func() error{
			"create as default": func() error {
				return d.CreateAlertPolicy(&models.AlertPolicy{Name: "new-default", IsDefault: true})
			},
			"promote": func() error { promote.IsDefault = true; return d.UpdateAlertPolicy(promote) },
			"edit keeping the flag": func() error {
				edit.Description = "edited"
				return d.UpdateAlertPolicyKeepDefault(edit)
			},
			"delete": func() error { return d.DeleteAlertPolicy(victim.ID) },
		}
		done := make(map[string]chan error, len(writers))
		for name, fn := range writers {
			ch := make(chan error, 1)
			done[name] = ch
			go func() { ch <- fn() }()
		}
		time.Sleep(300 * time.Millisecond)
		for name, ch := range done {
			select {
			case err := <-ch:
				t.Errorf("%s finished (err=%v) while the lock was held elsewhere: it does not take the lock", name, err)
				delete(done, name) // its result is already in; nothing left to wait for
			default:
			}
		}
		release()
		for name, ch := range done {
			select {
			case err := <-ch:
				if err != nil {
					t.Errorf("%s after the lock was released: %v", name, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s still waiting 10 s after the lock was released", name)
			}
		}
		if n := pgCountDefaultPolicies(t, d); n != 1 {
			t.Fatalf("%d default profiles, want 1", n)
		}
	})

	// With no profile rows at all a row lock locks nothing: only the
	// advisory lock stops two creates-as-default from both committing.
	t.Run("ConcurrentCreatesAsDefaultOnEmptyTable", func(t *testing.T) {
		for round := 0; round < alertPolicyRaceRounds; round++ {
			pgResetPolicies(t, d)
			fns := make([]func() error, alertPolicyRaceWriters)
			for i := range fns {
				name := fmt.Sprintf("create-%d-%d", round, i)
				fns[i] = func() error {
					return d.CreateAlertPolicy(&models.AlertPolicy{Name: name, IsDefault: true})
				}
			}
			for i, err := range runConcurrently(fns) {
				if err != nil {
					t.Fatalf("round %d writer %d: %v", round, i, err)
				}
			}
			if n := pgCountDefaultPolicies(t, d); n != 1 {
				t.Fatalf("round %d: %d default profiles after concurrent creates, want 1", round, n)
			}
		}
	})

	t.Run("ConcurrentPromotions", func(t *testing.T) {
		for round := 0; round < alertPolicyRaceRounds; round++ {
			pgResetPolicies(t, d)
			if err := d.CreateAlertPolicy(&models.AlertPolicy{Name: "seed", IsDefault: true}); err != nil {
				t.Fatalf("seed: %v", err)
			}
			policies := make([]*models.AlertPolicy, alertPolicyRaceWriters)
			for i := range policies {
				policies[i] = &models.AlertPolicy{Name: fmt.Sprintf("promote-%d-%d", round, i)}
				if err := d.CreateAlertPolicy(policies[i]); err != nil {
					t.Fatalf("create: %v", err)
				}
			}
			fns := make([]func() error, len(policies))
			for i, p := range policies {
				fns[i] = func() error {
					p.IsDefault = true
					return d.UpdateAlertPolicy(p)
				}
			}
			for i, err := range runConcurrently(fns) {
				if err != nil {
					t.Fatalf("round %d writer %d: %v", round, i, err)
				}
			}
			if n := pgCountDefaultPolicies(t, d); n != 1 {
				t.Fatalf("round %d: %d default profiles after concurrent promotions, want 1", round, n)
			}
		}
	})

	// A database written before the rule can hold two defaults. Un-defaulting
	// both at once must refuse one of them: each must see the other as the
	// default that remains, and without the lock both counts would find it
	// and the fleet would end with none.
	t.Run("ConcurrentUndefaultOfTheLastTwo", func(t *testing.T) {
		for round := 0; round < alertPolicyRaceRounds; round++ {
			pgResetPolicies(t, d)
			a := &models.AlertPolicy{Name: fmt.Sprintf("a-%d", round)}
			b := &models.AlertPolicy{Name: fmt.Sprintf("b-%d", round)}
			for _, p := range []*models.AlertPolicy{a, b} {
				if err := d.CreateAlertPolicy(p); err != nil {
					t.Fatalf("create: %v", err)
				}
			}
			// The legacy state, written behind the rule's back.
			if err := d.Gorm().Model(&models.AlertPolicy{}).Where("id IN ?", []uint{a.ID, b.ID}).
				UpdateColumn("is_default", true).Error; err != nil {
				t.Fatalf("legacy two defaults: %v", err)
			}
			errs := runConcurrently([]func() error{
				func() error { a.IsDefault = false; return d.UpdateAlertPolicy(a) },
				func() error { b.IsDefault = false; return d.UpdateAlertPolicy(b) },
			})
			refused := 0
			for i, err := range errs {
				switch {
				case err == nil:
				case errors.Is(err, ErrNoDefaultAlertPolicy):
					refused++
				default:
					t.Fatalf("round %d writer %d: %v", round, i, err)
				}
			}
			if refused != 1 {
				t.Fatalf("round %d: %d un-defaults refused, want exactly 1 (errors %v)", round, refused, errs)
			}
			if n := pgCountDefaultPolicies(t, d); n != 1 {
				t.Fatalf("round %d: %d default profiles, want 1", round, n)
			}
		}
	})

	// A delete racing a promotion of the same profile either sees it as the
	// default (refused) or deletes it before the promotion runs (which then
	// finds no row). Either way a default must remain.
	t.Run("DeleteRacingPromotionOfTheSameProfile", func(t *testing.T) {
		for round := 0; round < alertPolicyRaceRounds; round++ {
			pgResetPolicies(t, d)
			if err := d.CreateAlertPolicy(&models.AlertPolicy{Name: "seed", IsDefault: true}); err != nil {
				t.Fatalf("seed: %v", err)
			}
			p := &models.AlertPolicy{Name: fmt.Sprintf("victim-%d", round)}
			if err := d.CreateAlertPolicy(p); err != nil {
				t.Fatalf("create: %v", err)
			}
			promoted := *p
			promoted.IsDefault = true
			errs := runConcurrently([]func() error{
				func() error { return d.UpdateAlertPolicy(&promoted) },
				func() error { return d.DeleteAlertPolicy(p.ID) },
			})
			promoteErr, deleteErr := errs[0], errs[1]
			switch {
			case promoteErr == nil && errors.Is(deleteErr, ErrDeleteDefaultAlertPolicy):
				// The promotion won; the delete saw the new default.
			case deleteErr == nil && promoteErr != nil:
				// The delete won; the promotion found no row.
			default:
				t.Fatalf("round %d: promote=%v delete=%v — neither order the lock allows", round, promoteErr, deleteErr)
			}
			if n := pgCountDefaultPolicies(t, d); n != 1 {
				t.Fatalf("round %d: %d default profiles, want 1", round, n)
			}
		}
	})
}
