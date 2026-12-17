package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadPasswordLineDoesNotTrimValidPasswordOrTruncate(t *testing.T) {
	cases := map[string]struct {
		input string
		want  string
	}{
		"lf":          {"Correct-Horse-42!\n", "Correct-Horse-42!"},
		"crlf":        {"Correct-Horse-42!\r\n", "Correct-Horse-42!"},
		"inner-space": {"Correct Horse 42!", "Correct Horse 42!"},
		"no-newline":  {"Correct-Horse-42!", "Correct-Horse-42!"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := readPasswordLine(strings.NewReader(tc.input))
			if err != nil || got != tc.want {
				t.Fatalf("readPasswordLine(%q) = %q, %v; want %q", tc.input, got, err, tc.want)
			}
		})
	}
	for name, input := range map[string]string{
		"empty":          "",
		"only-newline":   "\n",
		"two-lines":      "first-line\nsecond-line",
		"contains-cr":    "bad\rinside",
		"contains-nul":   "bad\x00password",
		"over-max-input": strings.Repeat("a", maxPasswordInputBytes+10),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := readPasswordLine(strings.NewReader(input)); err == nil {
				t.Fatalf("readPasswordLine unexpectedly accepted input, got %q", got)
			}
		})
	}
}

func TestReadInitPasswordRequiresTerminalWithoutStdinFlag(t *testing.T) {
	if _, err := readInitPassword(strings.NewReader("pw\n"), &bytes.Buffer{}, false); err == nil {
		t.Fatal("non-terminal stdin accepted without --password-stdin")
	}
}

func TestCLIHelpAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"help"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "vpshub init") {
		t.Fatalf("help exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--version"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "vpshub") {
		t.Fatalf("version exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(nil, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "用法") {
		t.Fatalf("no-args exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestRunInitFromStdinCreatesNoDefaultAndNeverPrintsPassword(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "panel-data")
	password := "Cmd-Correct-Horse-42!"
	var stdout, stderr bytes.Buffer
	args := []string{
		"init", "--password-stdin", "--data-dir", dataDir, "--username", "admin",
		"--entry-path", "cmd-test-entry-path", "--idle-timeout", "5m", "--absolute-timeout", "1h",
		"--lockout-threshold", "5", "--lockout-duration", "15m", "--failure-window", "15m", "--max-otp-attempts", "5",
	}
	if code := run(args, strings.NewReader(password+"\n"), &stdout, &stderr); code != 0 {
		t.Fatalf("init exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "管理员初始化完成") || !strings.Contains(stdout.String(), "/cmd-test-entry-path/") {
		t.Fatalf("init output is missing expected local result fields: %q", stdout.String())
	}
	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, password) {
		t.Fatal("CLI output or error text printed the administrator password")
	}
	for _, name := range []string{"panel.db", "master.key"} {
		if info, err := os.Stat(filepath.Join(dataDir, name)); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("initialized file %s missing: %v", name, err)
		}
	}
	// Running init again is refused and does not overwrite or print secrets.
	stdout.Reset()
	stderr.Reset()
	if code := run(args, strings.NewReader("Another-Correct-Horse-88!\n"), &stdout, &stderr); code == 0 {
		t.Fatalf("second init succeeded unexpectedly: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "Another-Correct-Horse-88!") {
		t.Fatal("refused init printed the new password")
	}
}

func TestCLIRequiresExplicitDataDirForInitAndServe(t *testing.T) {
	var stdout, stderr bytes.Buffer
	password := "Cmd-Correct-Horse-42!"
	if code := run([]string{"init", "--password-stdin"}, strings.NewReader(password+"\n"), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "--data-dir") {
		t.Fatalf("init without data dir exit=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"serve"}, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "--data-dir") {
		t.Fatalf("serve without data dir exit=%d stderr=%q", code, stderr.String())
	}
}
