package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/meijia115/2027vpshub/internal/privatefs"
	"github.com/meijia115/2027vpshub/internal/store"
	"github.com/meijia115/2027vpshub/internal/vault"
)

const (
	settingEntryPath      = "entry_path"
	settingSecurityPolicy = "security_policy"
	preauthTokenTTL       = 30 * time.Minute
	loginChallengeTTL     = 5 * time.Minute
	loginChallengeBytes   = 32
	sessionTokenBytes     = 32
)

// Service contains the M2 authentication, session, TOTP, throttling and audit
// policy. It is safe for concurrent HTTP use; SQLite is deliberately serialized
// through one connection and shared state is immutable after Open.
type Service struct {
	store      *store.DB
	db         *sql.DB
	vault      *vault.Vault
	hasher     *Hasher
	dummyHash  string
	mu         sync.RWMutex
	policy     SecurityPolicy
	entryPath  string
	now        func() time.Time
	logger     *slog.Logger
	sinks      []AlertSink
	auditCount atomic.Uint64
	captcha    *CaptchaVerifier
}

// InitOptions configures the local, explicit first-time administrator setup.
type InitOptions struct {
	DataDir   string
	Username  string
	Password  string
	EntryPath string
	Policy    *SecurityPolicy
	Now       func() time.Time
	Hasher    *Hasher
	Logger    *slog.Logger
}

// InitResult is safe to display locally after initialization: it contains no
// password, hash, key, or session material.
type InitResult struct {
	DataDir   string
	Username  string
	EntryPath string
	Policy    SecurityPolicy
}

// OpenOptions configures opening an already initialized data directory.
type OpenOptions struct {
	DataDir string
	Now     func() time.Time
	Hasher  *Hasher
	Logger  *slog.Logger
	Sinks   []AlertSink
}

// Initialize stages the complete first-time state in a sibling temporary
// directory and atomically renames it into place. It never overwrites an
// existing data directory and never creates a default account or password.
func Initialize(ctx context.Context, opts InitOptions) (InitResult, error) {
	var result InitResult
	if ctx == nil {
		return result, internalError("initialize", errors.New("nil context"))
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		return result, publicError(CodeInvalidRequest, "必须指定数据目录")
	}
	abs, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return result, publicError(CodeInvalidRequest, "数据目录路径无效")
	}
	if _, err := os.Lstat(abs); err == nil {
		return result, publicError(CodeAlreadyInitialized, "数据目录已存在。为避免覆盖已有数据，初始化不会继续；如已初始化，请直接启动面板")
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, internalError("inspect target data directory", err)
	}
	username := normalizeUsername(opts.Username)
	if err := validateUsername(username); err != nil {
		return result, err
	}
	if err := ValidatePassword(opts.Password, username); err != nil {
		return result, err
	}
	policy := DefaultPolicy()
	if opts.Policy != nil {
		policy = *opts.Policy
	}
	if err := policy.validate(); err != nil {
		return result, publicError(CodeInvalidRequest, "安全策略参数超出允许范围")
	}
	entry := opts.EntryPath
	entryGenerated := strings.TrimSpace(entry) == ""
	if strings.TrimSpace(entry) == "" {
		generated, err := GenerateEntryPath()
		if err != nil {
			return result, internalError("generate entry path", err)
		}
		entry = generated
	} else {
		normalized, err := NormalizeEntryPath(entry)
		if err != nil {
			return result, err
		}
		entry = normalized
	}
	hasher := opts.Hasher
	if hasher == nil {
		hasher = DefaultHasher()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	privatefs.HardenProcess()
	parent := filepath.Dir(abs)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return result, internalError("create data directory parent", err)
	}
	passwordHash, err := hasher.Hash(ctx, opts.Password)
	if err != nil {
		return result, internalError("hash administrator password", err)
	}
	staging, err := os.MkdirTemp(parent, "."+filepath.Base(abs)+".init-")
	if err != nil {
		return result, internalError("create initialization staging directory", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, 0o700); err != nil {
		return result, internalError("protect staging directory", err)
	}
	if _, err := vault.Create(staging); err != nil {
		return result, internalError("create data-encryption key", err)
	}
	db, err := store.Open(ctx, staging)
	if err != nil {
		return result, internalError("create panel database", err)
	}
	dbOpen := true
	defer func() {
		if dbOpen {
			_ = db.Close()
		}
	}()
	encryptionKey, err := vault.Load(staging)
	if err != nil {
		return result, internalError("reload data-encryption key", err)
	}
	svc := &Service{
		store:     db,
		db:        db.SQL(),
		vault:     encryptionKey,
		hasher:    hasher,
		policy:    policy,
		entryPath: entry,
		now:       now,
		logger:    logger,
	}
	if err := svc.initializeAdmin(ctx, username, passwordHash, entry, policy, entryGenerated); err != nil {
		return result, err
	}
	if err := db.Close(); err != nil {
		dbOpen = false
		return result, internalError("close initialized database", err)
	}
	dbOpen = false
	if err := privatefs.SyncDir(staging); err != nil {
		return result, internalError("sync initialized directory", err)
	}
	if err := os.Rename(staging, abs); err != nil {
		return result, internalError("commit initialized data directory", err)
	}
	committed = true
	if err := privatefs.SyncDir(parent); err != nil {
		return result, internalError("sync data directory parent", err)
	}
	return InitResult{DataDir: abs, Username: username, EntryPath: entry, Policy: policy}, nil
}

func (s *Service) initializeAdmin(ctx context.Context, username, passwordHash, entry string, policy SecurityPolicy, entryGenerated bool) error {
	policyRaw, err := encodePolicy(policy)
	if err != nil {
		return internalError("encode security policy", err)
	}
	nowUnix := s.now().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin administrator initialization", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO admins(id, username, password_hash, password_changed_at, created_at) VALUES (1, ?, ?, ?, ?)`,
		username, passwordHash, nowUnix, nowUnix); err != nil {
		return internalError("create administrator", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?), (?, ?, ?)`,
		settingEntryPath, entry, nowUnix, settingSecurityPolicy, policyRaw, nowUnix); err != nil {
		return internalError("store initial settings", err)
	}
	event := s.newAuditEvent(EventAdminInitialized, 1, "", map[string]any{"entry_path_generated": entryGenerated})
	if err := insertAudit(ctx, tx, event); err != nil {
		return internalError("record administrator initialization audit", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit administrator initialization", err)
	}
	s.emitAudit(ctx, event)
	return nil
}

// Open opens an initialized data directory, verifies its schema, policy, key,
// and administrator, and only then returns a usable service. A missing key is
// never regenerated automatically.
func Open(ctx context.Context, opts OpenOptions) (*Service, error) {
	if ctx == nil {
		return nil, internalError("open service", errors.New("nil context"))
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, publicError(CodeInvalidRequest, "必须指定数据目录")
	}
	abs, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return nil, publicError(CodeInvalidRequest, "数据目录路径无效")
	}
	if err := privatefs.CheckPrivateDir(abs); err != nil {
		return nil, internalError("verify data directory", err)
	}
	encryptionKey, err := vault.Load(abs)
	if err != nil {
		return nil, internalError("load data-encryption key", err)
	}
	db, err := store.Open(ctx, abs)
	if err != nil {
		return nil, internalError("open panel database", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = db.Close()
		}
	}()
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	hasher := opts.Hasher
	if hasher == nil {
		hasher = DefaultHasher()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	svc := &Service{
		store:   db,
		db:      db.SQL(),
		vault:   encryptionKey,
		hasher:  hasher,
		now:     now,
		logger:  logger,
		sinks:   append([]AlertSink(nil), opts.Sinks...),
		captcha: NewCaptchaVerifier(nil),
	}
	entryRaw, err := getSetting(ctx, svc.db, settingEntryPath)
	if err != nil {
		return nil, internalError("load entry path", err)
	}
	entry, err := NormalizeEntryPath(entryRaw)
	if err != nil || entry != entryRaw {
		return nil, internalError("validate stored entry path", errors.New("stored entry path is invalid"))
	}
	policyRaw, err := getSetting(ctx, svc.db, settingSecurityPolicy)
	if err != nil {
		return nil, internalError("load security policy", err)
	}
	policy, err := decodePolicy(policyRaw)
	if err != nil {
		return nil, internalError("decode security policy", err)
	}
	svc.entryPath = entry
	svc.policy = policy
	var username string
	var passwordHash string
	if err := svc.db.QueryRowContext(ctx, `SELECT username, password_hash FROM admins WHERE id = 1`).Scan(&username, &passwordHash); err != nil {
		return nil, internalError("load administrator", err)
	}
	if err := validateUsername(username); err != nil {
		return nil, internalError("validate stored administrator", err)
	}
	if _, err := parseHash(passwordHash); err != nil {
		return nil, internalError("validate stored administrator password hash", err)
	}
	dummyPassword, err := secureToken(32)
	if err != nil {
		return nil, internalError("prepare timing-equalization hash", err)
	}
	dummyHash, err := hasher.Hash(ctx, dummyPassword)
	if err != nil {
		return nil, internalError("prepare timing-equalization hash", err)
	}
	svc.dummyHash = dummyHash
	ok = true
	return svc, nil
}

// Close releases the embedded database. It is called after the HTTP server has
// drained on graceful shutdown.
func (s *Service) Close() error {
	if s == nil || s.store == nil {
		return nil
	}
	return s.store.Close()
}

// EntryPath returns the configured single-segment panel entry path without
// slashes.
func (s *Service) EntryPath() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.entryPath
}

// Policy returns a copy of the persisted security policy.
func (s *Service) Policy() SecurityPolicy {
	if s == nil {
		return SecurityPolicy{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy
}

func getSetting(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key string) (string, error) {
	var value string
	if err := query.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value); err != nil {
		return "", err
	}
	return value, nil
}

func putSettingTx(ctx context.Context, tx *sql.Tx, key, value string, now time.Time) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, now.Unix())
	return err
}

func secureToken(byteCount int) (string, error) {
	raw := make([]byte, byteCount)
	if _, err := rand.Read(raw); err != nil {
		return "", errors.New("secure random source unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func hashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}
