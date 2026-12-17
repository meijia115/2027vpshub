package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Migration is one immutable, ordered schema change. Checksum covers the exact
// embedded SQL bytes and is verified every time an existing database opens.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string
}

//go:embed migrations/*.sql
var migrationFiles embed.FS

func embeddedMigrations() ([]Migration, error) {
	return loadMigrations(migrationFiles, "migrations")
}

func loadMigrations(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, errors.New("read embedded migrations")
	}
	migrations := make([]Migration, 0, len(entries))
	seen := make(map[int]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		base := strings.TrimSuffix(entry.Name(), ".sql")
		pieces := strings.SplitN(base, "_", 2)
		if len(pieces) != 2 || pieces[1] == "" {
			return nil, fmt.Errorf("invalid migration filename %q", entry.Name())
		}
		version, err := strconv.Atoi(pieces[0])
		if err != nil || version < 1 {
			return nil, fmt.Errorf("invalid migration version in %q", entry.Name())
		}
		if seen[version] {
			return nil, fmt.Errorf("duplicate migration version %d", version)
		}
		seen[version] = true
		raw, err := fs.ReadFile(fsys, dir+"/"+entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %q", entry.Name())
		}
		if strings.TrimSpace(string(raw)) == "" {
			return nil, fmt.Errorf("migration %q is empty", entry.Name())
		}
		sum := sha256.Sum256(raw)
		migrations = append(migrations, Migration{
			Version:  version,
			Name:     pieces[1],
			SQL:      string(raw),
			Checksum: hex.EncodeToString(sum[:]),
		})
	}
	sort.Slice(migrations, func(i, j int) bool { return migrations[i].Version < migrations[j].Version })
	if len(migrations) == 0 {
		return nil, errors.New("no embedded schema migrations")
	}
	for index, migration := range migrations {
		if migration.Version != index+1 {
			return nil, errors.New("schema migrations must be contiguous starting at version 1")
		}
	}
	return migrations, nil
}

func migrate(ctx context.Context, db *sql.DB, migrations []Migration, backupBeforeMigrate bool, now func() time.Time) error {
	if len(migrations) == 0 {
		return errors.New("no schema migrations supplied")
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		checksum TEXT NOT NULL,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return errors.New("initialize schema migration table")
	}
	applied := make(map[int]string)
	rows, err := db.QueryContext(ctx, `SELECT version, checksum FROM schema_migrations ORDER BY version`)
	if err != nil {
		return errors.New("read schema migrations")
	}
	for rows.Next() {
		var version int
		var checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			_ = rows.Close()
			return errors.New("read schema migration row")
		}
		applied[version] = checksum
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return errors.New("iterate schema migrations")
	}
	if err := rows.Close(); err != nil {
		return errors.New("close schema migration rows")
	}
	known := make(map[int]bool, len(migrations))
	for _, migration := range migrations {
		known[migration.Version] = true
	}
	for version := range applied {
		if !known[version] {
			if version > migrations[len(migrations)-1].Version {
				return errors.New("database schema is newer than this panel binary")
			}
			return errors.New("database schema contains an unknown migration version")
		}
	}
	pending := make([]Migration, 0)
	for _, migration := range migrations {
		if checksum, ok := applied[migration.Version]; ok {
			if checksum != migration.Checksum {
				return fmt.Errorf("migration %04d_%s was modified after being applied", migration.Version, migration.Name)
			}
			continue
		}
		pending = append(pending, migration)
	}
	if len(pending) == 0 {
		return nil
	}
	if backupBeforeMigrate && len(applied) > 0 {
		current := 0
		for version := range applied {
			if version > current {
				current = version
			}
		}
		backupPath, err := uniqueBackupPath(dbPathFromDSN(db), current, now())
		if err != nil {
			return err
		}
		if err := vacuumBackup(ctx, db, backupPath); err != nil {
			return err
		}
	}
	// SQLite DDL is transactional. All pending migrations are applied in one
	// transaction so a failure leaves the database at its prior schema/data.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("begin schema migration")
	}
	defer func() { _ = tx.Rollback() }()
	for _, migration := range pending {
		if _, err := tx.ExecContext(ctx, migration.SQL); err != nil {
			return fmt.Errorf("apply migration %04d_%s failed; transaction rolled back: %w", migration.Version, migration.Name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`,
			migration.Version, migration.Name, migration.Checksum, now().Unix()); err != nil {
			return fmt.Errorf("record migration %04d_%s failed; transaction rolled back", migration.Version, migration.Name)
		}
	}
	if err := tx.Commit(); err != nil {
		return errors.New("commit schema migrations failed; transaction rolled back")
	}
	return nil
}

// dbPathFromDSN extracts the path from the file:... DSN used by openWithMigrations.
func dbPathFromDSN(db *sql.DB) string {
	var seq int
	var name, file string
	if err := db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &file); err != nil {
		return ""
	}
	return file
}

func uniqueBackupPath(dbPath string, currentVersion int, now time.Time) (string, error) {
	if dbPath == "" {
		return "", errors.New("cannot locate database file for pre-migration backup")
	}
	random := make([]byte, 4)
	if _, err := rand.Read(random); err != nil {
		return "", errors.New("prepare pre-migration backup name")
	}
	path := fmt.Sprintf("%s.pre-v%d-%s-%s.bak", dbPath, currentVersion, now.UTC().Format("20060102T150405Z"), hex.EncodeToString(random))
	if _, err := os.Lstat(path); err == nil {
		return "", errors.New("pre-migration backup path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("inspect pre-migration backup path")
	}
	return path, nil
}

func vacuumBackup(ctx context.Context, db *sql.DB, backupPath string) error {
	quoted := strings.ReplaceAll(backupPath, "'", "''")
	// VACUUM INTO writes a transactionally consistent snapshot without relying
	// on copying a live WAL database. It runs before the migration transaction.
	if _, err := db.ExecContext(ctx, "VACUUM INTO '"+quoted+"'"); err != nil {
		return errors.New("create pre-migration backup failed")
	}
	if err := privatefsCheck(backupPath); err != nil {
		return err
	}
	return nil
}

func privatefsCheck(path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return errors.New("protect pre-migration backup permissions")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("pre-migration backup is not a regular file")
	}
	return nil
}

// migrationVersion is used by tests to assert the schema recorded by an apply.
func migrationVersion(ctx context.Context, db *sql.DB) (int, error) {
	var version int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return 0, err
	}
	return version, nil
}
