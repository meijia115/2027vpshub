package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"unicode"
)

const (
	recoveryCodeCount      = 10
	recoveryPlaintextBytes = 20
	recoveryAlphabet       = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

type recoveryCode struct {
	plain  string
	digest []byte
}

func (c recoveryCode) display() string {
	var b strings.Builder
	for index, r := range c.plain {
		if index > 0 && index%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func recoveryDigest(v interface {
	MAC(string, ...[]byte) []byte
}, userID int64, normalized string) []byte {
	return v.MAC("recovery-code", []byte(strconv.FormatInt(userID, 10)), []byte(normalized))
}

func generateRecoveryCodes(userID int64, mac interface {
	MAC(string, ...[]byte) []byte
}) ([]recoveryCode, error) {
	codes := make([]recoveryCode, 0, recoveryCodeCount)
	seen := make(map[string]struct{}, recoveryCodeCount)
	raw := make([]byte, recoveryPlaintextBytes)
	for len(codes) < recoveryCodeCount {
		if _, err := rand.Read(raw); err != nil {
			return nil, errors.New("recovery-code random source unavailable")
		}
		plain := make([]byte, recoveryPlaintextBytes)
		for index, value := range raw {
			// The alphabet has exactly 32 symbols, so the low five bits are
			// uniformly distributed without modulo bias.
			plain[index] = recoveryAlphabet[value&31]
		}
		normalized := string(plain)
		if _, duplicate := seen[normalized]; duplicate {
			continue
		}
		seen[normalized] = struct{}{}
		codes = append(codes, recoveryCode{plain: normalized, digest: recoveryDigest(mac, userID, normalized)})
	}
	clear(raw)
	return codes, nil
}

func recoveryDisplayStrings(codes []recoveryCode) []string {
	display := make([]string, 0, len(codes))
	for _, code := range codes {
		display = append(display, code.display())
	}
	return display
}

func normalizeRecoveryCode(input string) (string, bool) {
	var normalized strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(input)) {
		if r == '-' || unicode.IsSpace(r) {
			continue
		}
		if !strings.ContainsRune(recoveryAlphabet, r) {
			return "", false
		}
		normalized.WriteRune(r)
	}
	if normalized.Len() != recoveryPlaintextBytes {
		return "", false
	}
	return normalized.String(), true
}

func isSixDigitCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

func consumeRecoveryCodeTx(ctx context.Context, tx *sql.Tx, mac interface {
	MAC(string, ...[]byte) []byte
}, userID int64, code string, nowUnix int64) (bool, int, error) {
	normalized, valid := normalizeRecoveryCode(code)
	if !valid {
		return false, 0, nil
	}
	result, err := tx.ExecContext(ctx,
		`UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
		nowUnix, userID, recoveryDigest(mac, userID, normalized))
	if err != nil {
		return false, 0, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, 0, err
	}
	if affected != 1 {
		return false, 0, nil
	}
	var remaining int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&remaining); err != nil {
		return false, 0, err
	}
	return true, remaining, nil
}

func remainingRecoveryCodes(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, userID int64) (int, error) {
	var remaining int
	err := query.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&remaining)
	return remaining, err
}
