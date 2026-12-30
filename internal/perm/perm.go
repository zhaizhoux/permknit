package perm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Policy is a normalized cross-agent permission & sandbox model parsed from Claude Code, Codex, or Cursor configs.
type Policy struct {
	Agent          string   `json:"agent"` // claude-code, codex, cursor
	Source         string   `json:"source"`
	DefaultMode    string   `json:"default_mode,omitempty"`
	ApprovalPolicy string   `json:"approval_policy,omitempty"`
	SandboxMode    string   `json:"sandbox_mode,omitempty"`
	NetworkAccess  bool     `json:"network_access,omitempty"`
	AutoRun        bool     `json:"auto_run,omitempty"`
	Allow          []string `json:"allow,omitempty"`
	Deny           []string `json:"deny,omitempty"`
	Ask            []string `json:"ask,omitempty"`
}

// Finding describes one agent permission or sandbox security issue (PM001-PM008).
type Finding struct {
	RuleID     string `json:"rule_id"`
	Kind       string `json:"kind"`
	Severity   string `json:"severity"` // HIGH, MEDIUM, LOW
	Entry      string `json:"entry"`
	Detail     string `json:"detail"`
	Suggestion string `json:"suggestion"`
}

// AuditReport aggregates the normalized policy and PM001-PM008 audit results.
type AuditReport struct {
	Policy      Policy    `json:"policy"`
	HighCount   int       `json:"high_count"`
	MediumCount int       `json:"medium_count"`
	LowCount    int       `json:"low_count"`
	HealthScore int       `json:"health_score"`
	Grade       string    `json:"grade"`
	Findings    []Finding `json:"findings"`
}

// LoadPolicy loads and auto-detects Claude Code (.json), Cursor (.json), or Codex (.toml) agent configs.
func LoadPolicy(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %s: %w", path, err)
	}
	return ParsePolicy(path, b)
}

// ParsePolicy parses JSON (Claude Code / Cursor) or TOML (Codex) agent permission config bytes.
func ParsePolicy(path string, raw []byte) (*Policy, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("empty policy file %s", path)
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".toml" || !strings.HasPrefix(trimmed, "{") {
		return parseCodexTOML(path, trimmed), nil
	}
	return parseAgentJSON(path, trimmed)
}

func parseAgentJSON(path, text string) (*Policy, error) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		return nil, fmt.Errorf("parse json %s: %w", path, err)
	}
	pol := &Policy{
		Agent:  "claude-code",
		Source: path,
	}
	if strings.Contains(strings.ToLower(path), "cursor") {
		pol.Agent = "cursor"
	}
	if v, ok := raw["autoRun"].(bool); ok && v {
		pol.AutoRun = true
		pol.Agent = "cursor"
	}
	if v, ok := raw["yoloMode"].(bool); ok && v {
		pol.AutoRun = true
		pol.Agent = "cursor"
	}
	if perms, ok := raw["permissions"].(map[string]any); ok {
		if dm, ok := perms["defaultMode"].(string); ok {
			pol.DefaultMode = dm
		}
		pol.Allow = extractStrSlice(perms["allow"])
		pol.Deny = extractStrSlice(perms["deny"])
		pol.Ask = extractStrSlice(perms["ask"])
	}
	// Fallback top-level allow/deny (Cursor cli.json)
	if len(pol.Allow) == 0 {
		pol.Allow = extractStrSlice(raw["allow"])
	}
	if len(pol.Deny) == 0 {
		pol.Deny = extractStrSlice(raw["deny"])
	}
	return pol, nil
}

func extractStrSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func parseCodexTOML(path, text string) *Policy {
	pol := &Policy{
		Agent:  "codex",
		Source: path,
	}
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		unq := strings.Trim(val, `"'`)

		switch key {
		case "approval_policy":
			pol.ApprovalPolicy = strings.ToLower(unq)
		case "sandbox_mode":
			pol.SandboxMode = strings.ToLower(unq)
		case "network_access":
			pol.NetworkAccess = strings.EqualFold(unq, "true")
		case "allow", "allowed_commands":
			pol.Allow = append(pol.Allow, parseTOMLArray(val)...)
		case "deny", "denied_commands", "protected_paths":
			pol.Deny = append(pol.Deny, parseTOMLArray(val)...)
		}
	}
	return pol
}

func parseTOMLArray(val string) []string {
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		return nil
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
	var out []string
	for _, part := range strings.Split(inner, ",") {
		p := strings.Trim(strings.TrimSpace(part), `"'`)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

var dangerousShellPatterns = []string{
	"rm ", "rm:", "rm(", "curl", "wget", "sudo", "chmod", "chown",
	"nc ", "nc:", "netcat", "ssh", "scp", "dd ", "mkfs",
	"git push --force", "git push -f", "git reset --hard",
}

// Audit evaluates a normalized Policy against 8 least-privilege coding-agent rules (PM001-PM008).
func Audit(pol *Policy) *AuditReport {
	rep := &AuditReport{Policy: *pol}
	add := func(rule, kind, sev, entry, detail, sug string) {
		rep.Findings = append(rep.Findings, Finding{
			RuleID:     rule,
			Kind:       kind,
			Severity:   sev,
			Entry:      entry,
			Detail:     detail,
			Suggestion: sug,
		})
		switch sev {
		case "HIGH":
			rep.HighCount++
		case "MEDIUM":
			rep.MediumCount++
		case "LOW":
			rep.LowCount++
		}
	}

	denySet := map[string]bool{}
	hasEnvDeny := false
	hasSecretPathDeny := false
	for _, d := range pol.Deny {
		dl := strings.ToLower(strings.TrimSpace(d))
		denySet[dl] = true
		if strings.Contains(dl, ".env") {
			hasEnvDeny = true
		}
		if strings.Contains(dl, ".ssh") || strings.Contains(dl, ".pem") || strings.Contains(dl, "secret") || strings.Contains(dl, ".aws") {
			hasSecretPathDeny = true
		}
	}

	// PM003: Sandbox or approval bypass
	if strings.EqualFold(pol.DefaultMode, "bypassPermissions") {
		add("PM003", "SANDBOX_OR_APPROVAL_BYPASS", "HIGH", "defaultMode=bypassPermissions",
			"Claude Code defaultMode is set to `bypassPermissions` (disables all interactive tool confirmations).",
			"Switch defaultMode to `default` or `acceptEdits` and allow only narrow read/test commands.")
	}
	if pol.SandboxMode == "danger-full-access" {
		add("PM003", "SANDBOX_OR_APPROVAL_BYPASS", "HIGH", "sandbox_mode=danger-full-access",
			"Codex sandbox_mode is set to `danger-full-access` (full host filesystem & network access).",
			"Restrict sandbox_mode to `workspace-write` or `read-only`.")
	}
	if pol.ApprovalPolicy == "never" {
		add("PM003", "SANDBOX_OR_APPROVAL_BYPASS", "HIGH", "approval_policy=never",
			"Codex approval_policy is set to `never` (executes escalated actions without human approval).",
			"Set approval_policy = \"on-request\" or \"untrusted\".")
	}
	if pol.AutoRun {
		add("PM003", "SANDBOX_OR_APPROVAL_BYPASS", "HIGH", "autoRun/yoloMode=true",
			"Cursor autoRun/yoloMode is enabled (auto-executes terminal commands without confirmation).",
			"Disable yoloMode/autoRun or scope an explicit command allowlist + denylist.")
	}

	for _, a := range pol.Allow {
		al := strings.ToLower(strings.TrimSpace(a))

		// PM001: Wildcard shell execution
		if al == "bash" || al == "bash(*)" || al == "bash(:*)" || al == "bash(*:*)" ||
			al == "shell" || al == "shell(*)" || al == "terminal(*)" || al == "*" {
			add("PM001", "WILDCARD_SHELL_ALLOW", "HIGH", a,
				fmt.Sprintf("Allow rule %q grants unrestricted arbitrary shell execution.", a),
				"Replace wildcard shell rules with explicit read/test allow entries like `Bash(go test:*)` or `Bash(git status)`.")
			continue
		}

		// PM002: Dangerous / exfil shell commands
		if strings.HasPrefix(al, "bash(") || strings.HasPrefix(al, "shell(") || pol.Agent == "codex" {
			for _, pat := range dangerousShellPatterns {
				if strings.Contains(al, pat) {
					add("PM002", "DANGEROUS_SHELL_CMD", "HIGH", a,
						fmt.Sprintf("Allow rule %q permits destructive or network-exfiltration command (%q).", a, strings.TrimSpace(pat)),
						"Remove destructive/exfil commands from allow and add explicit `deny` guardrails.")
					break
				}
			}
		}

		// PM004: Unrestricted MCP wildcard
		if strings.HasPrefix(al, "mcp__") && strings.HasSuffix(al, "*") {
			add("PM004", "UNRESTRICTED_MCP_WILDCARD", "HIGH", a,
				fmt.Sprintf("Allow rule %q auto-approves all MCP tools matching wildcard (including write/delete tools).", a),
				"Pin individual read-only MCP tools (e.g. `mcp__github__get_issue`) instead of wildcarding.")
		}

		// PM005: Explicitly allows sensitive secret paths
		if strings.Contains(al, ".env") || strings.Contains(al, ".ssh") || strings.Contains(al, ".aws") || strings.Contains(al, ".pem") {
			add("PM005", "SENSITIVE_PATH_EXPOSED", "HIGH", a,
				fmt.Sprintf("Allow rule %q explicitly grants access to sensitive credential/secret paths.", a),
				"Move `.env*`, `~/.ssh/**`, and `**/*.pem` into `deny`.")
		}

		// PM006: Allow/Deny shadowing conflict
		if denySet[al] {
			add("PM006", "ALLOW_DENY_CONFLICT", "MEDIUM", a,
				fmt.Sprintf("Rule %q appears in both `allow` and `deny` lists (conflicting policy).", a),
				"Remove the duplicate rule from `allow` so `deny` intent is unambiguous.")
		}

		// PM007: Unrestricted web fetch
		if al == "webfetch" || al == "webfetch(*)" || al == "webfetch(domain:*)" {
			add("PM007", "UNRESTRICTED_NETWORK_FETCH", "MEDIUM", a,
				fmt.Sprintf("Allow rule %q allows unrestricted outbound HTTP fetches to any domain.", a),
				"Scope `WebFetch` to trusted documentation domains (e.g. `WebFetch(domain:pkg.go.dev)`).")
		}
	}

	if pol.NetworkAccess && (pol.SandboxMode == "danger-full-access" || pol.ApprovalPolicy == "never") {
		add("PM007", "UNRESTRICTED_NETWORK_FETCH", "MEDIUM", "network_access=true",
			"Codex enables `network_access = true` alongside permissive sandbox/approval settings.",
			"Disable `network_access = false` by default unless specific package registries are required.")
	}

	// PM005 (baseline): Missing deny rules for .env / private keys when config has allow rules or non-readonly mode
	if !hasEnvDeny || !hasSecretPathDeny {
		if !(pol.Agent == "codex" && pol.SandboxMode == "read-only" && hasEnvDeny) {
			add("PM005", "SENSITIVE_PATH_EXPOSED", "HIGH", "permissions.deny",
				"Policy lacks explicit `deny` protection for `.env*` and private key/credential paths (`~/.ssh/**`, `**/*.pem`).",
				"Add `Read(./.env*)`, `Read(~/.ssh/**)`, and `Read(**/*.pem)` to `deny`.")
		}
	}

	// PM008: Zero deny rules configured
	if len(pol.Deny) == 0 {
		add("PM008", "MISSING_DENY_BASELINE", "LOW", "permissions.deny",
			"Policy defines 0 explicit `deny` guardrails.",
			"Add baseline `deny` entries blocking `.env*`, credential paths, `rm -rf`, and `curl`/`wget` exfiltration.")
	}

	// Deterministic ordering by RuleID then Entry
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].RuleID != rep.Findings[j].RuleID {
			return rep.Findings[i].RuleID < rep.Findings[j].RuleID
		}
		return rep.Findings[i].Entry < rep.Findings[j].Entry
	})

	score := 100 - rep.HighCount*20 - rep.MediumCount*10 - rep.LowCount*5
	if score < 0 {
		score = 0
	}
	rep.HealthScore = score
	switch {
	case score >= 90:
		rep.Grade = "A"
	case score >= 80:
		rep.Grade = "B"
	case score >= 70:
		rep.Grade = "C"
	case score >= 55:
		rep.Grade = "D"
	default:
		rep.Grade = "F"
	}
	return rep
}

// GenerateProfile returns a hardened least-privilege config string for target ("claude"|"codex") and profile ("readonly"|"dev"|"ci").
func GenerateProfile(target, profile string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(target))
	p := strings.ToLower(strings.TrimSpace(profile))
	if p == "" {
		p = "dev"
	}
	if p != "readonly" && p != "dev" && p != "ci" {
		return "", fmt.Errorf("unsupported profile %q (use readonly, dev, or ci)", profile)
	}

	denyList := []string{
		"Read(./.env)",
		"Read(./.env.*)",
		"Read(~/.ssh/**)",
		"Read(~/.aws/**)",
		"Read(**/*.pem)",
		"Bash(rm -rf:*)",
		"Bash(curl:*)",
		"Bash(wget:*)",
		"Bash(git push --force:*)",
	}

	switch t {
	case "claude", "claude-code":
		allowList := []string{"Read", "Glob", "Grep", "Bash(git status)", "Bash(git diff:*)"}
		defaultMode := "default"
		switch p {
		case "dev":
			allowList = append(allowList, "Bash(go test:*)", "Bash(npm test:*)", "Bash(pytest:*)")
			defaultMode = "acceptEdits"
		case "ci":
			allowList = append(allowList, "Bash(go test:*)", "Bash(go vet:*)")
		}
		doc := map[string]any{
			"permissions": map[string]any{
				"defaultMode": defaultMode,
				"allow":       allowList,
				"deny":        denyList,
			},
		}
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil

	case "codex":
		sandbox := "workspace-write"
		approval := "on-request"
		if p == "readonly" {
			sandbox = "read-only"
			approval = "untrusted"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# Hardened OpenAI Codex least-privilege profile (%s)\n", p)
		fmt.Fprintf(&b, "approval_policy = %q\n", approval)
		fmt.Fprintf(&b, "sandbox_mode = %q\n", sandbox)
		fmt.Fprintf(&b, "network_access = false\n")
		fmt.Fprintf(&b, "protected_paths = [\".env\", \".env.*\", \"~/.ssh/**\", \"**/*.pem\"]\n")
		return b.String(), nil

	default:
		return "", fmt.Errorf("unsupported target %q (use claude or codex)", target)
	}
}
