package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	minHashMemoryKiB = 1024
	maxHashMemoryKiB = 65536
	maxHashTime      = 10
	maxHashThreads   = 8
)

// Argon2Params are the RFC 9106 Argon2id cost parameters. The production
// defaults follow OWASP's 19 MiB / 2 iterations / 1 lane recommendation.
type Argon2Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	SaltBytes uint32
	KeyBytes  uint32
}

// DefaultArgon2Params returns the production password-hashing cost.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{MemoryKiB: 19456, Time: 2, Threads: 1, SaltBytes: 16, KeyBytes: 32}
}

func (p Argon2Params) validate() error {
	if p.MemoryKiB < minHashMemoryKiB || p.MemoryKiB > maxHashMemoryKiB {
		return errors.New("Argon2 memory cost is outside the allowed range")
	}
	if p.Time < 1 || p.Time > maxHashTime {
		return errors.New("Argon2 time cost is outside the allowed range")
	}
	if p.Threads < 1 || p.Threads > maxHashThreads {
		return errors.New("Argon2 lane count is outside the allowed range")
	}
	if p.SaltBytes < 16 || p.SaltBytes > 64 {
		return errors.New("Argon2 salt length is outside the allowed range")
	}
	if p.KeyBytes < 32 || p.KeyBytes > 64 {
		return errors.New("Argon2 output length is outside the allowed range")
	}
	return nil
}

// Hasher generates and verifies Argon2id PHC strings. A small semaphore bounds
// aggregate memory use when several login attempts hash concurrently.
type Hasher struct {
	params Argon2Params
	sem    chan struct{}
}

// NewHasher builds a bounded password hasher. maxConcurrent is capped to at
// least one; production uses two, which caps concurrent Argon2 arenas at about
// 38 MiB for the default parameters.
func NewHasher(params Argon2Params, maxConcurrent int) (*Hasher, error) {
	if err := params.validate(); err != nil {
		return nil, err
	}
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if maxConcurrent > 4 {
		maxConcurrent = 4
	}
	return &Hasher{params: params, sem: make(chan struct{}, maxConcurrent)}, nil
}

// DefaultHasher returns the production hasher with at most two concurrent
// password derivations in this process.
func DefaultHasher() *Hasher {
	h, err := NewHasher(DefaultArgon2Params(), 2)
	if err != nil {
		panic("invalid built-in Argon2 parameters: " + err.Error())
	}
	return h
}

func (h *Hasher) acquire(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case h.sem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-h.sem
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash derives an Argon2id hash and encodes its parameters with the result.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	salt := make([]byte, h.params.SaltBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", errors.New("generate password salt")
	}
	passwordBytes := []byte(password)
	defer clear(passwordBytes)
	derived := argon2.IDKey(passwordBytes, salt, h.params.Time, h.params.MemoryKiB, h.params.Threads, h.params.KeyBytes)
	defer clear(derived)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		h.params.MemoryKiB,
		h.params.Time,
		h.params.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(derived),
	), nil
}

type parsedHash struct {
	params Argon2Params
	salt   []byte
	hash   []byte
}

func parseHash(encoded string) (parsedHash, error) {
	var parsed parsedHash
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return parsed, errors.New("unsupported password hash format")
	}
	costParts := strings.Split(parts[3], ",")
	if len(costParts) != 3 {
		return parsed, errors.New("invalid Argon2 cost parameters")
	}
	var seenMemory, seenTime, seenThreads bool
	for _, item := range costParts {
		pair := strings.SplitN(item, "=", 2)
		if len(pair) != 2 || pair[1] == "" {
			return parsed, errors.New("invalid Argon2 cost parameter")
		}
		value, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return parsed, errors.New("invalid Argon2 cost value")
		}
		switch pair[0] {
		case "m":
			parsed.params.MemoryKiB = uint32(value)
			seenMemory = true
		case "t":
			parsed.params.Time = uint32(value)
			seenTime = true
		case "p":
			if value > 255 {
				return parsed, errors.New("invalid Argon2 lane count")
			}
			parsed.params.Threads = uint8(value)
			seenThreads = true
		default:
			return parsed, errors.New("unknown Argon2 cost parameter")
		}
	}
	if !seenMemory || !seenTime || !seenThreads {
		return parsed, errors.New("incomplete Argon2 cost parameters")
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		return parsed, errors.New("invalid Argon2 salt encoding")
	}
	hash, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil {
		return parsed, errors.New("invalid Argon2 digest encoding")
	}
	parsed.params.SaltBytes = uint32(len(salt))
	parsed.params.KeyBytes = uint32(len(hash))
	if err := parsed.params.validate(); err != nil {
		return parsed, err
	}
	parsed.salt = salt
	parsed.hash = hash
	return parsed, nil
}

// Verify checks a password against a stored PHC string with constant-time
// digest comparison. A malformed stored hash is an internal error, not a wrong
// password, so corrupted state cannot silently become an authentication bypass.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (bool, error) {
	parsed, err := parseHash(encoded)
	if err != nil {
		return false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()
	passwordBytes := []byte(password)
	defer clear(passwordBytes)
	derived := argon2.IDKey(passwordBytes, parsed.salt, parsed.params.Time, parsed.params.MemoryKiB, parsed.params.Threads, parsed.params.KeyBytes)
	defer clear(derived)
	return subtle.ConstantTimeCompare(derived, parsed.hash) == 1, nil
}

// NeedsRehash reports whether a stored hash uses weaker parameters than the
// current production defaults.
func NeedsRehash(encoded string, target Argon2Params) bool {
	parsed, err := parseHash(encoded)
	if err != nil {
		return true
	}
	return parsed.params.MemoryKiB < target.MemoryKiB ||
		parsed.params.Time < target.Time ||
		parsed.params.KeyBytes < target.KeyBytes
}
