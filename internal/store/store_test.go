package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func migrationsFrom(t *testing.T, files map[string]string) []Migration {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, content := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(content)}
	}
	migrations, err := loadMigrations(fsys, "migrations")
	if err != nil {
		t.Fatalf("loadMigrations: %v", err)
	}
	return migrations
}

// privateTestDir mirrors production initialization: the state directory itself
// is created with 0700, independent of the possibly looser test parent.
func privateTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir private test dir: %v", err)
	}
	return dir
}

func TestOpenFreshDatabaseAppliesVersionedSchemaAndReopens(t *testing.T) {
	ctx := context.Background()
	dir := privateTestDir(t)
	db, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}
	defer db.Close()
	version, err := migrationVersion(ctx, db.SQL())
	if err != nil || version != 2 {
		t.Fatalf("migration version = %d, %v; want 2", version, err)
	}
	for _, table := range []string{"admins", "settings", "sessions", "login_challenges", "totp_credentials",
		"recovery_codes", "login_throttle", "audit_events", "schema_migrations", "firewall_rules", "traffic_monthly"} {
		var count int
		if err := db.SQL().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil || count != 1 {
			t.Errorf("table %s count=%d err=%v", table, count, err)
		}
	}
	// A freshly initialized schema has no weak default account.
	var admins int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&admins); err != nil || admins != 0 {
		t.Fatalf("fresh schema admins = %d, %v; want 0", admins, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(db.Path())
		if err != nil {
			t.Fatalf("Stat db: %v", err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("database permissions are too open: %o", info.Mode().Perm())
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	if version, err := migrationVersion(ctx, reopened.SQL()); err != nil || version != 2 {
		t.Fatalf("version after reopen = %d, %v", version, err)
	}
}

func TestFailedMigrationRollsBackAllPendingChangesAndKeepsBackup(t *testing.T) {
	ctx := context.Background()
	dir := privateTestDir(t)
	firstSQL := `CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT NOT NULL);`
	first := migrationsFrom(t, map[string]string{"migrations/0001_items.sql": firstSQL})
	now := func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) }
	db, err := openWithMigrations(ctx, dir, first, false, now)
	if err != nil {
		t.Fatalf("open version 1: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO items(value) VALUES ('original')`); err != nil {
		t.Fatalf("seed row: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close version 1: %v", err)
	}
	three := migrationsFrom(t, map[string]string{
		"migrations/0001_items.sql":  firstSQL,
		"migrations/0002_insert.sql": `INSERT INTO items(value) VALUES ('must-roll-back');`,
		"migrations/0003_broken.sql": `CREATE TABLE broken (;`,
	})
	if _, err := openWithMigrations(ctx, dir, three, true, now); err == nil {
		t.Fatal("Open unexpectedly succeeded with a broken third migration")
	} else if !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("migration failure did not identify rollback: %v", err)
	}
	backups, err := filepath.Glob(filepath.Join(dir, "panel.db.pre-v1-*.bak"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("pre-migration backups = %v, err=%v; want exactly one", backups, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(backups[0])
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("backup permissions are unsafe: info=%v err=%v", info, err)
		}
	}
	backupDB, err := sql.Open("sqlite", backups[0])
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	var backupValue string
	if err := backupDB.QueryRow(`SELECT value FROM items`).Scan(&backupValue); err != nil || backupValue != "original" {
		t.Fatalf("backup contents = %q, %v; want original", backupValue, err)
	}
	_ = backupDB.Close()
	recovered, err := openWithMigrations(ctx, dir, first, true, now)
	if err != nil {
		t.Fatalf("reopen after failed migration: %v", err)
	}
	defer recovered.Close()
	rows, err := recovered.SQL().QueryContext(ctx, `SELECT value FROM items ORDER BY id`)
	if err != nil {
		t.Fatalf("query items: %v", err)
	}
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatalf("scan item: %v", err)
		}
		values = append(values, value)
	}
	_ = rows.Close()
	if len(values) != 1 || values[0] != "original" {
		t.Fatalf("items after rollback = %v; want [original]", values)
	}
	if version, _ := migrationVersion(ctx, recovered.SQL()); version != 1 {
		t.Fatalf("version after failed migration = %d, want 1", version)
	}
	if err := recovered.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='broken'`).Scan(new(int)); err != nil {
		t.Fatalf("inspect broken table: %v", err)
	}
}

func TestModifiedAppliedMigrationIsRejected(t *testing.T) {
	ctx := context.Background()
	dir := privateTestDir(t)
	original := migrationsFrom(t, map[string]string{"migrations/0001_items.sql": `CREATE TABLE items(id INTEGER PRIMARY KEY);`})
	db, err := openWithMigrations(ctx, dir, original, false, time.Now)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	_ = db.Close()
	modified := migrationsFrom(t, map[string]string{"migrations/0001_items.sql": `CREATE TABLE items(id INTEGER PRIMARY KEY, extra TEXT);`})
	if _, err := openWithMigrations(ctx, dir, modified, false, time.Now); err == nil || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("modified migration error = %v, want checksum rejection", err)
	}
}

func TestNewerOrUnknownSchemaIsRejected(t *testing.T) {
	ctx := context.Background()
	dir := privateTestDir(t)
	first := migrationsFrom(t, map[string]string{"migrations/0001_items.sql": `CREATE TABLE items(id INTEGER PRIMARY KEY);`})
	db, err := openWithMigrations(ctx, dir, first, false, time.Now)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx,
		`INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (2, 'future', 'abc', 0)`); err != nil {
		t.Fatalf("insert future marker: %v", err)
	}
	_ = db.Close()
	if _, err := openWithMigrations(ctx, dir, first, false, time.Now); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("newer schema error = %v, want rejection", err)
	}
}

func TestMigrationLoaderRejectsInvalidOrdering(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"gap":        {"migrations/0001_a.sql": "SELECT 1;", "migrations/0003_c.sql": "SELECT 1;"},
		"not-one":    {"migrations/0002_b.sql": "SELECT 1;"},
		"duplicate":  {"migrations/0001_a.sql": "SELECT 1;", "migrations/01_dup.sql": "SELECT 1;"},
		"empty-sql":  {"migrations/0001_a.sql": "  \n"},
		"bad-number": {"migrations/xxxx_a.sql": "SELECT 1;"},
	} {
		t.Run(name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for path, content := range files {
				fsys[path] = &fstest.MapFile{Data: []byte(content)}
			}
			if _, err := loadMigrations(fsys, "migrations"); err == nil {
				t.Fatal("loadMigrations unexpectedly accepted invalid input")
			}
		})
	}
}
