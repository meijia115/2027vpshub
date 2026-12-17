package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIHelpVersionAndRequiredVerifiedInputs(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"help"}} {
		var runOut, runErr bytes.Buffer
		if code := run(args, strings.NewReader(""), &runOut, &runErr); code != 0 {
			t.Errorf("run(%v) = %d, want 0", args, code)
		}
		if !strings.Contains(runOut.String(), "仅全新安装") || !strings.Contains(runOut.String(), "验签") {
			t.Errorf("help text lacks scope/verification description: %s", runOut.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run(nil, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Errorf("no arguments exit=%d, want 2", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"version"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "vpshub-installer") {
		t.Errorf("version exit=%d stdout=%q", code, stdout.String())
	}
	for _, args := range [][]string{
		{"install"},
		{"install", "--binary", "/tmp/x"},
		{"install", "--binary", "/tmp/x", "--binary-sha256", "abc"},
		{"install", "--binary", "/tmp/x", "--binary-sha256", "abc", "--version", "v", "extra"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := run(args, strings.NewReader(""), &stdout, &stderr); code != 2 {
			t.Errorf("run(%v) exit=%d, want 2 (stderr=%s)", args, code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "缺少") {
			t.Errorf("run(%v) stderr=%q, want missing-input explanation", args, stderr.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"update"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Errorf("unsupported install action exit=%d, want 2", code)
	}
}
