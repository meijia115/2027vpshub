package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

const (
	generatedEntryBytes = 18
	minEntryLength      = 8
	maxEntryLength      = 64
)

// GenerateEntryPath returns a random 24-character URL-safe path segment
// (144 bits from a CSPRNG).
func GenerateEntryPath() (string, error) {
	raw := make([]byte, generatedEntryBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", errors.New("generate random entry path")
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// ValidateEntryPath accepts one URL-safe path segment. Callers should prefer
// the generated default; a custom value is allowed for local administration.
func ValidateEntryPath(entry string) error {
	if len(entry) < minEntryLength || len(entry) > maxEntryLength {
		return publicError(CodeInvalidEntryPath, "入口路径需为 8 到 64 个字符")
	}
	for _, r := range entry {
		allowed := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if !allowed {
			return publicError(CodeInvalidEntryPath, "入口路径只能包含字母、数字、下划线和短横线")
		}
	}
	switch strings.ToLower(entry) {
	case "assets", "healthz", "favicon.svg", "api":
		return publicError(CodeInvalidEntryPath, "这个入口路径与面板保留路径冲突，请换一个")
	}
	return nil
}

// NormalizeEntryPath accepts a user-supplied value with surrounding slashes but
// still rejects multiple path segments.
func NormalizeEntryPath(raw string) (string, error) {
	entry := strings.Trim(strings.TrimSpace(raw), "/")
	if err := ValidateEntryPath(entry); err != nil {
		return "", err
	}
	return entry, nil
}
