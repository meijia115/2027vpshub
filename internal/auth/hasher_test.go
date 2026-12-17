package auth

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestArgon2idHashVerifyAndFormat(t *testing.T) {
	ctx := context.Background()
	hasher := testHasher(t)
	first, err := hasher.Hash(ctx, testPassword)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	second, err := hasher.Hash(ctx, testPassword)
	if err != nil {
		t.Fatalf("Hash second: %v", err)
	}
	if first == second {
		t.Fatal("two Argon2id hashes reused a salt")
	}
	if !strings.HasPrefix(first, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("unexpected PHC prefix: %q", first)
	}
	if strings.Contains(first, testPassword) {
		t.Fatal("hash contains plaintext password")
	}
	ok, err := hasher.Verify(ctx, testPassword, first)
	if err != nil || !ok {
		t.Fatalf("Verify correct = %v, %v; want true, nil", ok, err)
	}
	ok, err = hasher.Verify(ctx, testPassword+"x", first)
	if err != nil || ok {
		t.Fatalf("Verify incorrect = %v, %v; want false, nil", ok, err)
	}
	if got := parseHashForTest(t, first).MemoryKiB; got != 1024 {
		t.Fatalf("parsed memory = %d", got)
	}
}

func parseHashForTest(t *testing.T, encoded string) Argon2Params {
	t.Helper()
	parsed, err := parseHash(encoded)
	if err != nil {
		t.Fatalf("parseHash: %v", err)
	}
	return parsed.params
}

func TestArgon2idRejectsMalformedOrOutOfRangeHashes(t *testing.T) {
	ctx := context.Background()
	hasher := testHasher(t)
	valid, err := hasher.Hash(ctx, testPassword)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	parts := strings.Split(valid, "$")
	cases := map[string]string{
		"empty":               "",
		"plaintext":           testPassword,
		"wrong-algorithm":     strings.Replace(valid, "argon2id", "argon2i", 1),
		"wrong-version":       strings.Replace(valid, "v=19", "v=16", 1),
		"missing-parameter":   strings.Join([]string{parts[0], parts[1], parts[2], "m=1024,t=1", parts[4], parts[5]}, "$"),
		"low-memory":          strings.Replace(valid, "m=1024", "m=8", 1),
		"high-memory":         strings.Replace(valid, "m=1024", "m=65537", 1),
		"trailing-field":      valid + "$extra",
		"bad-base64":          valid[:len(valid)-2] + "!!",
		"invalid-extra-costs": strings.Replace(valid, "m=1024,t=1,p=1", "m=1024,t=1,p=1,x=4", 1),
	}
	for name, encoded := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := hasher.Verify(ctx, testPassword, encoded); err == nil {
				t.Fatal("Verify accepted malformed stored hash")
			}
		})
	}
	// Flipping a digest bit is a well-formed hash that must simply fail to
	// verify, not be mistaken for the correct password or an internal error.
	parts = strings.Split(valid, "$")
	digestBytes, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		t.Fatalf("decode generated digest: %v", err)
	}
	digestBytes[len(digestBytes)-1] ^= 0x01
	parts[5] = base64.RawStdEncoding.EncodeToString(digestBytes)
	altered := strings.Join(parts, "$")
	if ok, err := hasher.Verify(ctx, testPassword, altered); err != nil || ok {
		t.Fatalf("altered digest Verify = %v, %v; want false, nil", ok, err)
	}
}

func TestProductionArgon2DefaultsAndRehashPolicy(t *testing.T) {
	ctx := context.Background()
	hasher := DefaultHasher()
	encoded, err := hasher.Hash(ctx, testPassword)
	if err != nil {
		t.Fatalf("DefaultHasher.Hash: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("production hash parameters are unexpected: %q", encoded)
	}
	ok, err := hasher.Verify(ctx, testPassword, encoded)
	if err != nil || !ok {
		t.Fatalf("production Verify = %v, %v", ok, err)
	}
	if NeedsRehash(encoded, DefaultArgon2Params()) {
		t.Fatal("current production hash reported as needing rehash")
	}
	if !NeedsRehash(encoded, Argon2Params{MemoryKiB: 32768, Time: 3, Threads: 1, SaltBytes: 16, KeyBytes: 32}) {
		t.Fatal("weaker hash was not reported as needing rehash against stronger target")
	}
	if !NeedsRehash("not-a-hash", DefaultArgon2Params()) {
		t.Fatal("malformed hash should need rehash")
	}
}

func TestPasswordPolicy(t *testing.T) {
	valid := []string{
		testPassword,
		"新的安全登录密码-Aa1!",
		"a-very-long-passphrase-with Upper1",
		"正确马电池订书钉Aa1!",
	}
	for _, password := range valid {
		if err := ValidatePassword(password, "administrator"); err != nil {
			t.Errorf("ValidatePassword(%q) = %v, want nil", password, err)
		}
	}
	invalid := map[string]string{
		"short":             "Aa1!short",
		"two-classes":       "abcdefghijkl1",
		"leading-space":     " Correct-Horse-42!",
		"trailing-space":    "Correct-Horse-42! ",
		"contains-username": "Admin-Correct-Horse-42!",
		"too-long":          strings.Repeat("Aa1!", 33),
		"too-few-distinct":  "Aa1!Aa1!Aa1!Aa1!",
		"empty":             "",
	}
	for name, password := range invalid {
		t.Run(name, func(t *testing.T) {
			err := ValidatePassword(password, "admin")
			if err == nil {
				t.Fatalf("ValidatePassword(%q) unexpectedly succeeded", password)
			}
			authErr, ok := err.(*Error)
			if !ok || authErr.Code != CodeWeakPassword || authErr.Message == "" {
				t.Fatalf("error = %#v, want weak_password with Chinese message", err)
			}
		})
	}
}

func TestEntryPathGenerationAndValidation(t *testing.T) {
	first, err := GenerateEntryPath()
	if err != nil {
		t.Fatalf("GenerateEntryPath: %v", err)
	}
	second, err := GenerateEntryPath()
	if err != nil {
		t.Fatalf("GenerateEntryPath second: %v", err)
	}
	if first == second {
		t.Fatal("two generated entry paths were identical")
	}
	for _, entry := range []string{first, second, testEntry, "custom_Entry-123"} {
		if err := ValidateEntryPath(entry); err != nil {
			t.Errorf("ValidateEntryPath(%q) = %v", entry, err)
		}
	}
	for _, entry := range []string{"short", "has/slash", "has space1", "assets", "healthz", "favicon.svg", "api", strings.Repeat("a", 65)} {
		if err := ValidateEntryPath(entry); err == nil {
			t.Errorf("ValidateEntryPath(%q) unexpectedly succeeded", entry)
		}
	}
	if normalized, err := NormalizeEntryPath(" /my-panel-123/ "); err != nil || normalized != "my-panel-123" {
		t.Fatalf("NormalizeEntryPath = %q, %v", normalized, err)
	}
	if _, err := NormalizeEntryPath("one/two/three"); err == nil {
		t.Fatal("NormalizeEntryPath accepted multiple segments")
	}
}

func TestPreauthTokenExpiryAndTamper(t *testing.T) {
	env := newTestEnv(t, nil)
	token, ttl, err := env.svc.IssuePreauthToken()
	if err != nil {
		t.Fatalf("IssuePreauthToken: %v", err)
	}
	if ttl != int(preauthTokenTTL/time.Second) || token == "" {
		t.Fatalf("unexpected token metadata: ttl=%d token-length=%d", ttl, len(token))
	}
	if !env.svc.ValidatePreauthToken(token) {
		t.Fatal("fresh pre-auth token failed validation")
	}
	// Changing the final base64url character can only alter unused padding
	// bits and decode to the same bytes (Go's decoder accepts non-canonical
	// trailing bits), making this tamper check flaky. Change the first
	// character so the decoded token bytes are guaranteed to differ.
	first := "A"
	if token[0] == 'A' {
		first = "B"
	}
	tampered := first + token[1:]
	if env.svc.ValidatePreauthToken(tampered) {
		t.Fatal("tampered pre-auth token validated")
	}
	env.clock.Advance(preauthTokenTTL + time.Second)
	if env.svc.ValidatePreauthToken(token) {
		t.Fatal("expired pre-auth token validated")
	}
}
