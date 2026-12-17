// Package store opens the panel's embedded SQLite database and applies
// versioned, transactional schema migrations. It deliberately contains no
// authentication policy; that belongs to internal/auth.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/meijia115/2027vpshub/internal/privatefs"
)

// DBFileName is the single SQLite database file inside a data directory.
const DBFileName = "panel.db"

// DB wraps one serialized SQLite connection.
type DB struct {
	sql  *sql.DB
	path string
}

// Open creates or opens panel.db in an existing private data directory and
// applies all pending migrations atomically. It is used for an existing data
// directory; first-time initialization stages a fresh directory separately.
func Open(ctx context.Context, dataDir string) (*DB, error) {
	migrations, err := embeddedMigrations()
	if err != nil {
		return nil, err
	}
	return openWithMigrations(ctx, dataDir, migrations, true, time.Now)
}

func openWithMigrations(ctx context.Context, dataDir string, migrations []Migration, backupBeforeMigrate bool, now func() time.Time) (*DB, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if now == nil {
		now = time.Now
	}
	privatefs.HardenProcess()
	if err := privatefs.CheckPrivateDir(dataDir); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dataDir, DBFileName)
	query := url.Values{}
	query.Add("_pragma", "busy_timeout(5000)")
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "synchronous(FULL)")
	query.Add("_pragma", "foreign_keys(ON)")
	dsn := "file:" + filepath.ToSlash(dbPath) + "?" + query.Encode()
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, errors.New("open panel database")
	}
	// One connection removes in-process SQLITE_BUSY races and keeps PRAGMAs on
	// the same connection for the lifetime of the process. SQLite WAL still
	// provides crash-safe atomic transactions.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)
	store := &DB{sql: sqlDB, path: dbPath}
	ok := false
	defer func() {
		if !ok {
			_ = sqlDB.Close()
		}
	}()
	if err := sqlDB.PingContext(ctx); err != nil {
		return nil, errors.New("ping panel database")
	}
	if err := verifyPragmas(ctx, sqlDB); err != nil {
		return nil, err
	}
	if err := hardenDatabaseFiles(dbPath); err != nil {
		return nil, err
	}
	if err := migrate(ctx, sqlDB, migrations, backupBeforeMigrate, now); err != nil {
		return nil, err
	}
	if err := hardenDatabaseFiles(dbPath); err != nil {
		return nil, err
	}
	if err := quickCheck(ctx, sqlDB); err != nil {
		return nil, err
	}
	ok = true
	return store, nil
}

func verifyPragmas(ctx context.Context, db *sql.DB) error {
	var foreignKeys int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		return errors.New("could not enforce SQLite foreign keys")
	}
	var journalMode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil || !strings.EqualFold(journalMode, "wal") {
		return errors.New("could not enable SQLite WAL mode")
	}
	var synchronous int
	if err := db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil || synchronous != 2 {
		return errors.New("could not enable SQLite full synchronous writes")
	}
	var busyTimeout int
	if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil || busyTimeout < 5000 {
		return errors.New("could not configure SQLite busy timeout")
	}
	return nil
}

func quickCheck(ctx context.Context, db *sql.DB) error {
	var result string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&result); err != nil {
		return errors.New("run SQLite integrity check")
	}
	if !strings.EqualFold(result, "ok") {
		return errors.New("SQLite integrity check failed")
	}
	return nil
}

func hardenDatabaseFiles(dbPath string) error {
	// -wal and -shm are created lazily by SQLite. Chmod whichever files exist;
	// the process umask also ensures newly created side files are private.
	for _, suffix := range []string{"", "-wal", "-shm"} {
		path := dbPath + suffix
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.New("inspect database file permissions")
		}
		if !info.Mode().IsRegular() {
			return errors.New("database side file is not a regular file")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return errors.New("protect database file permissions")
		}
		if err := privatefs.CheckPrivateFile(path); err != nil {
			return err
		}
	}
	return nil
}

// SQL exposes the serialized database handle to the auth package and tests.
func (d *DB) SQL() *sql.DB {
	if d == nil {
		return nil
	}
	return d.sql
}

// Path returns the database file path.
func (d *DB) Path() string {
	if d == nil {
		return ""
	}
	return d.path
}

// Close closes the database. SQLite checkpoints the WAL on last-connection
// close; errors are returned so callers can surface a failed shutdown.
func (d *DB) Close() error {
	if d == nil || d.sql == nil {
		return nil
	}
	if err := d.sql.Close(); err != nil {
		return fmt.Errorf("close panel database: %w", err)
	}
	return nil
}
