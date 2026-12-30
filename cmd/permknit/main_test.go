package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIDemoGenerateAudit(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "permknit v") {
		t.Fatalf("version failed: code=%d", code)
	}
	out.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "permknit audit") {
		t.Fatalf("help failed: code=%d", code)
	}
	out.Reset()
	if code := run([]string{"demo"}, &out, &errBuf); code != 0 {
		t.Fatalf("demo failed: code=%d err=%q", code, errBuf.String())
	}
	for _, want := range []string{"PM001", "PM003", "PM004", "PM005", "100/100 (Grade A)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("demo missing %q:\n%s", want, out.String())
		}
	}

	// Generate hardened Claude config -> audit -> 100/100 PASS
	out.Reset()
	if code := run([]string{"generate", "--target", "claude", "--profile", "dev"}, &out, &errBuf); code != 0 {
		t.Fatalf("generate claude failed: code=%d err=%q", code, errBuf.String())
	}
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(goodPath, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"audit", goodPath, "--format", "json", "--fail-on", "low"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"health_score": 100`) {
		t.Fatalf("audit hardened failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Unsafe Codex TOML -> SARIF exit 1
	badPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(badPath, []byte("approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"audit", badPath, "--format", "sarif", "--fail-on", "high"}, &out, &errBuf); code != 1 || !strings.Contains(out.String(), `"PM003"`) {
		t.Fatalf("expected sarif exit 1 on unsafe codex, got code=%d out=%s", code, out.String())
	}

	// Error codes
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on empty args, got %d", code)
	}
	if code := run([]string{"audit"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing path, got %d", code)
	}
	if code := run([]string{"unknown"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown command, got %d", code)
	}
	if code := run([]string{"audit", goodPath, "--format", "xml"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on bad format, got %d", code)
	}
	if code := run([]string{"audit", goodPath, "--fail-on", "bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on bad fail-on, got %d", code)
	}
	if code := run([]string{"generate", "--target", "bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on bad target, got %d", code)
	}
}
