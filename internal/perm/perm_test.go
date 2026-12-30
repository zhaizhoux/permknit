package perm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditUnsafeAndHardenedPolicies(t *testing.T) {
	// 1) Over-permissive Claude Code config triggering PM001-PM008
	badClaude := `{
		"permissions": {
			"defaultMode": "bypassPermissions",
			"allow": [
				"Bash(*)",
				"Bash(curl:*)",
				"mcp__github__*",
				"Read(./.env)",
				"WebFetch(*)"
			],
			"deny": []
		}
	}`
	polBad, err := ParsePolicy(".claude/settings.json", []byte(badClaude))
	if err != nil {
		t.Fatalf("ParsePolicy bad claude: %v", err)
	}
	repBad := Audit(polBad)
	got := map[string]bool{}
	for _, f := range repBad.Findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"PM001", "PM002", "PM003", "PM004", "PM005", "PM007", "PM008"} {
		if !got[want] {
			t.Errorf("expected rule %s to trigger, findings=%+v", want, repBad.Findings)
		}
	}
	if repBad.Grade != "F" {
		t.Errorf("expected Grade F, got %s (%d)", repBad.Grade, repBad.HealthScore)
	}
	if !strings.Contains(FormatTable(repBad), "PM001") {
		t.Errorf("table missing PM001")
	}
	sarif, err := FormatSARIF(repBad)
	if err != nil || !strings.Contains(string(sarif), `"version": "2.1.0"`) || !strings.Contains(string(sarif), `"PM001"`) {
		t.Errorf("unexpected SARIF: err=%v", err)
	}

	// PM006 allow/deny conflict test
	conflict := `{"permissions":{"allow":["Bash(git status)"],"deny":["Bash(git status)","Read(./.env)","Read(~/.ssh/**)"]}}`
	polConf, _ := ParsePolicy(".claude/settings.json", []byte(conflict))
	repConf := Audit(polConf)
	foundPM006 := false
	for _, f := range repConf.Findings {
		if f.RuleID == "PM006" {
			foundPM006 = true
		}
	}
	if !foundPM006 {
		t.Errorf("expected PM006 on allow/deny conflict, got %+v", repConf.Findings)
	}

	// 2) Generated Claude & Codex profiles pass 100/100 Grade A
	for _, tc := range []struct {
		target, profile, fname string
	}{
		{"claude", "dev", ".claude/settings.json"},
		{"claude", "readonly", ".claude/settings.json"},
		{"claude", "ci", ".claude/settings.json"},
		{"codex", "dev", ".codex/config.toml"},
		{"codex", "readonly", ".codex/config.toml"},
	} {
		out, err := GenerateProfile(tc.target, tc.profile)
		if err != nil {
			t.Fatalf("GenerateProfile(%s,%s): %v", tc.target, tc.profile, err)
		}
		pol, err := ParsePolicy(tc.fname, []byte(out))
		if err != nil {
			t.Fatalf("ParsePolicy generated %s: %v", tc.fname, err)
		}
		rep := Audit(pol)
		if len(rep.Findings) != 0 || rep.HealthScore != 100 || rep.Grade != "A" {
			t.Errorf("generated %s/%s expected 100/100, got score=%d findings=%+v", tc.target, tc.profile, rep.HealthScore, rep.Findings)
		}
	}
}

func TestCodexUnsafeAndFileErrors(t *testing.T) {
	dir := t.TempDir()
	codexPath := filepath.Join(dir, "config.toml")
	raw := "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\nnetwork_access = true\n"
	if err := os.WriteFile(codexPath, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	pol, err := LoadPolicy(codexPath)
	if err != nil {
		t.Fatalf("LoadPolicy codex: %v", err)
	}
	rep := Audit(pol)
	if rep.HighCount < 2 || rep.MediumCount < 1 {
		t.Fatalf("expected HIGH+MEDIUM findings for unsafe codex config, got %+v", rep.Findings)
	}
	if _, err := FormatJSON(rep); err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	if _, err := LoadPolicy("/nonexistent/settings.json"); err == nil {
		t.Error("expected missing file error")
	}
	if _, err := ParsePolicy("empty.json", []byte("  ")); err == nil {
		t.Error("expected empty file error")
	}
	if _, err := ParsePolicy("bad.json", []byte("{bad")); err == nil {
		t.Error("expected bad json error")
	}
	if _, err := GenerateProfile("unknown", "dev"); err == nil {
		t.Error("expected unsupported target error")
	}
	if _, err := GenerateProfile("claude", "godmode"); err == nil {
		t.Error("expected unsupported profile error")
	}
}
