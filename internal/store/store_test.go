package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestLegacyCaseCollidingAdminsCoexistAndRejectNewVariants(t *testing.T) {
	// Verify PostgresStore migration SQL no longer attempts to create a UNIQUE index on LOWER(username)
	// which fails with SQLSTATE 23505 on legacy PostgreSQL 18 databases containing "Sam" and "sam".
	pgSrc, err := os.ReadFile("postgres.go")
	if err != nil {
		t.Fatalf("read postgres.go: %v", err)
	}
	src := string(pgSrc)
	if strings.Contains(src, "CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_users_username_lower ") {
		t.Fatalf("postgres.go Migrate must NOT create unique index on LOWER(username) for admin_users")
	}
	if !strings.Contains(src, "DROP INDEX IF EXISTS idx_admin_users_username_lower;") {
		t.Fatalf("postgres.go Migrate must drop legacy idx_admin_users_username_lower if present")
	}
	if !strings.Contains(src, "pg_advisory_xact_lock(hashtext('admin_users_lower:' || LOWER($1)))") {
		t.Fatalf("postgres.go must enforce case-insensitive uniqueness for NEW admins transactionally")
	}

	ctx := context.Background()
	ms := NewMemoryStore()

	samUpper, err := ms.SeedLegacyAdmin(ctx, "Sam", "hash-Sam", "admin", AdminStatusActive)
	if err != nil {
		t.Fatalf("SeedLegacyAdmin(Sam): %v", err)
	}
	samLower, err := ms.SeedLegacyAdmin(ctx, "sam", "hash-sam", "admin", AdminStatusActive)
	if err != nil {
		t.Fatalf("SeedLegacyAdmin(sam): %v", err)
	}

	// Exact lookups MUST return their distinct accounts and hashes without ambiguity
	gotUpper, err := ms.GetAdminByUsername(ctx, "Sam")
	if err != nil || gotUpper.ID != samUpper.ID || gotUpper.PasswordHash != "hash-Sam" {
		t.Fatalf("GetAdminByUsername(Sam) = %+v, err=%v", gotUpper, err)
	}
	gotLower, err := ms.GetAdminByUsername(ctx, "sam")
	if err != nil || gotLower.ID != samLower.ID || gotLower.PasswordHash != "hash-sam" {
		t.Fatalf("GetAdminByUsername(sam) = %+v, err=%v", gotLower, err)
	}
	// Ambiguous case variant MUST fail closed instead of guessing
	if _, err := ms.GetAdminByUsername(ctx, "SAM"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for ambiguous 'SAM', got %v", err)
	}

	// Creating ANY new duplicate or case-only variant MUST be rejected
	for _, variant := range []string{"Sam", "sam", "SAM", "sAm"} {
		if _, err := ms.CreateAdmin(ctx, variant, "hash-new", "admin"); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("CreateAdmin(%q) expected ErrDuplicate, got %v", variant, err)
		}
	}

	// UpdateAdminPassword("Sam") MUST update ONLY "Sam", never "sam"; ambiguous "SAM" returns ErrNotFound
	if err := ms.UpdateAdminPassword(ctx, "SAM", "hash-ambig"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateAdminPassword(SAM) expected ErrNotFound, got %v", err)
	}
	if err := ms.UpdateAdminPassword(ctx, "Sam", "hash-Sam-rotated"); err != nil {
		t.Fatalf("UpdateAdminPassword(Sam): %v", err)
	}
	checkUpper, _ := ms.GetAdminByUsername(ctx, "Sam")
	checkLower, _ := ms.GetAdminByUsername(ctx, "sam")
	if checkUpper.PasswordHash != "hash-Sam-rotated" || checkLower.PasswordHash != "hash-sam" {
		t.Fatalf("UpdateAdminPassword leaked across case-colliding admins: upper=%q lower=%q", checkUpper.PasswordHash, checkLower.PasswordHash)
	}

	// Self-lockout is exact-account: "Sam" cannot disable "Sam", CAN disable "sam"
	if _, err := ms.DisableAdmin(ctx, samUpper.ID, "Sam"); !errors.Is(err, ErrSelfLockout) {
		t.Fatalf("expected ErrSelfLockout disabling self Sam, got %v", err)
	}
	// Concurrent disable: Sam disables sam while sam disables Sam -> exactly one succeeds, >=1 active remains
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errA = ms.DisableAdmin(ctx, samLower.ID, "Sam")
	}()
	go func() {
		defer wg.Done()
		_, errB = ms.DisableAdmin(ctx, samUpper.ID, "sam")
	}()
	wg.Wait()
	if (errA == nil) == (errB == nil) {
		t.Fatalf("expected exactly one concurrent disable to succeed: errA=%v errB=%v", errA, errB)
	}
	all, _ := ms.ListAdmins(ctx, "")
	active := 0
	for _, a := range all {
		if a.Status == AdminStatusActive {
			active++
		}
	}
	if active < 1 {
		t.Fatalf("expected at least 1 active admin after concurrent disable, got %d", active)
	}

	// Single-admin install still allows convenient case-insensitive lookup
	single := NewMemoryStore()
	a, _ := single.CreateAdmin(ctx, "admin", "hash-1", "admin")
	if got, err := single.GetAdminByUsername(ctx, "ADMIN"); err != nil || got.ID != a.ID {
		t.Fatalf("single-admin case-insensitive lookup failed: got=%+v err=%v", got, err)
	}
	if _, err := single.DisableAdmin(ctx, a.ID, "ADMIN"); !errors.Is(err, ErrSelfLockout) {
		t.Fatalf("single-admin case-insensitive self-lockout expected ErrSelfLockout, got %v", err)
	}
}

func TestBootstrapFirstAdminAtomicityAndNoOverwrite(t *testing.T) {
	ctx := context.Background()
	ms := NewMemoryStore()

	created, err := ms.BootstrapFirstAdmin(ctx, "first-admin", "hash-1", "admin", "runtime_config", `{"SetupCompleted":true}`)
	if err != nil {
		t.Fatalf("BootstrapFirstAdmin failed: %v", err)
	}
	if created.Username != "first-admin" || created.Role != "admin" {
		t.Fatalf("unexpected bootstrapped admin: %+v", created)
	}
	if val, err := ms.GetSetting(ctx, "runtime_config"); err != nil || val != `{"SetupCompleted":true}` {
		t.Fatalf("expected bootstrapped setting, got val=%q err=%v", val, err)
	}

	// Second bootstrap MUST fail with ErrDuplicate without overwriting admin or settings!
	if _, err := ms.BootstrapFirstAdmin(ctx, "attacker", "hash-2", "admin", "runtime_config", `{"SetupCompleted":false}`); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate on repeated bootstrap, got %v", err)
	}
	if _, err := ms.GetAdminByUsername(ctx, "attacker"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeated bootstrap must never create attacker admin")
	}
	if val, _ := ms.GetSetting(ctx, "runtime_config"); val != `{"SetupCompleted":true}` {
		t.Fatalf("repeated bootstrap must never overwrite runtime_config, got %q", val)
	}
}
