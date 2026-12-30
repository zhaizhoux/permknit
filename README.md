# permknit

> **Zero-dependency cross-agent permission & sandbox policy linter (`PM001`–`PM008`) and least-privilege generator for Claude Code (`.claude/settings*.json`), OpenAI Codex (`.codex/config.toml`), and Cursor.**

Teams commit `.claude/settings.json` and `.codex/config.toml` into repositories to share coding-agent defaults—often sneaking in `Bash(*)`, `bypassPermissions`, `danger-full-access`, `mcp__github__*`, or zero `.env`/`~/.ssh` deny rules. `permknit` audits agent permission policies offline in milliseconds, emits Table / JSON / **SARIF 2.1.0** for GitHub Code Scanning, and generates hardened `readonly`, `dev`, and `ci` least-privilege configs that score **100/100** out of the box.

---

## Why `permknit`?

| Pain Point | Manual Code Review of Agent Settings | `permknit` |
|---|---|---|
| `Bash(*)`, `curl`, `rm -rf`, or `bypassPermissions` committed to repo | Easy to overlook inside JSON/TOML dotfiles | **8 deterministic security rules (`PM001`–`PM008`) + CI `--fail-on` gate** |
| Wildcard `mcp__github__*` silently auto-approves delete/write tools | Hidden blast radius on connected MCP servers | **`PM004` flags every wildcard MCP grant** |
| Missing `.env*` / `~/.ssh/**` / `**/*.pem` deny guardrails | Agent can read and leak local secrets | **`PM005` enforces explicit credential-path deny baselines** |
| Different config formats across Claude Code, Codex, and Cursor | Separate checklists per IDE/CLI | **Single zero-dep Go binary + `permknit generate` + SARIF 2.1.0** |

---

## Quick Start

### Install

```bash
go install github.com/zhaizhoux/permknit/cmd/permknit@latest
```

### Run Offline Demo

```bash
permknit demo
```

Real captured output:

```text
=== 1) Auditing Over-Permissive Claude Code Config (`permknit audit`) ===
permknit — Zero-Dep Cross-Agent Permission & Sandbox Policy Auditor
====================================================================
Target       : demo/.claude/settings.unsafe.json (agent=claude-code | allow=5, deny=0)
Modes        : defaultMode="bypassPermissions" sandbox="" approval=""
Health Score : 0/100 (Grade F) | HIGH=6 MEDIUM=1 LOW=1

Findings
--------------------------------------------------------------------
  [HIGH  ] PM001 WILDCARD_SHELL_ALLOW        entry=Bash(*)
          Allow rule "Bash(*)" grants unrestricted arbitrary shell execution.
          Fix: Replace wildcard shell rules with explicit read/test allow entries like `Bash(go test:*)` or `Bash(git status)`.
  [HIGH  ] PM002 DANGEROUS_SHELL_CMD         entry=Bash(curl:*)
          Allow rule "Bash(curl:*)" permits destructive or network-exfiltration command ("curl").
          Fix: Remove destructive/exfil commands from allow and add explicit `deny` guardrails.
  [HIGH  ] PM003 SANDBOX_OR_APPROVAL_BYPASS  entry=defaultMode=bypassPermissions
          Claude Code defaultMode is set to `bypassPermissions` (disables all interactive tool confirmations).
          Fix: Switch defaultMode to `default` or `acceptEdits` and allow only narrow read/test commands.
  [HIGH  ] PM004 UNRESTRICTED_MCP_WILDCARD   entry=mcp__github__*
          Allow rule "mcp__github__*" auto-approves all MCP tools matching wildcard (including write/delete tools).
          Fix: Pin individual read-only MCP tools (e.g. `mcp__github__get_issue`) instead of wildcarding.
  [HIGH  ] PM005 SENSITIVE_PATH_EXPOSED      entry=Read(./.env)
          Allow rule "Read(./.env)" explicitly grants access to sensitive credential/secret paths.
          Fix: Move `.env*`, `~/.ssh/**`, and `**/*.pem` into `deny`.
  [HIGH  ] PM005 SENSITIVE_PATH_EXPOSED      entry=permissions.deny
          Policy lacks explicit `deny` protection for `.env*` and private key/credential paths (`~/.ssh/**`, `**/*.pem`).
          Fix: Add `Read(./.env*)`, `Read(~/.ssh/**)`, and `Read(**/*.pem)` to `deny`.
  [MEDIUM] PM007 UNRESTRICTED_NETWORK_FETCH  entry=WebFetch(*)
          Allow rule "WebFetch(*)" allows unrestricted outbound HTTP fetches to any domain.
          Fix: Scope `WebFetch` to trusted documentation domains (e.g. `WebFetch(domain:pkg.go.dev)`).
  [LOW   ] PM008 MISSING_DENY_BASELINE       entry=permissions.deny
          Policy defines 0 explicit `deny` guardrails.
          Fix: Add baseline `deny` entries blocking `.env*`, credential paths, `rm -rf`, and `curl`/`wget` exfiltration.

=== 2) Auditing `permknit generate --target claude --profile dev` Output ===
permknit — Zero-Dep Cross-Agent Permission & Sandbox Policy Auditor
====================================================================
Target       : demo/.claude/settings.hardened.json (agent=claude-code | allow=8, deny=9)
Modes        : defaultMode="acceptEdits" sandbox="" approval=""
Health Score : 100/100 (Grade A) | HIGH=0 MEDIUM=0 LOW=0

PASS — agent permissions and sandbox guardrails satisfy least-privilege rules.
```

---

## CLI Usage

```bash
# Audit Claude Code or Codex permissions in CI
permknit audit .claude/settings.json --fail-on high
permknit audit .codex/config.toml --format sarif > permknit.sarif

# Generate a least-privilege profile (passes 100/100 out of the box)
permknit generate --target claude --profile dev > .claude/settings.json
permknit generate --target codex  --profile readonly > .codex/config.toml
```

### Audit Rules (`PM001`–`PM008`)

| Rule ID | Severity | Check |
|---|---|---|
| `PM001` | `HIGH` | Wildcard shell execution (`Bash(*)`, `Bash`, `Shell(*)`, `*`) |
| `PM002` | `HIGH` | Dangerous/exfiltration commands in allowlist (`rm`, `curl`, `wget`, `sudo`, `git push --force`, `nc`) |
| `PM003` | `HIGH` | Sandbox/approval bypass (`bypassPermissions`, `danger-full-access`, `approval_policy="never"`, `yoloMode`) |
| `PM004` | `HIGH` | Wildcard MCP tool auto-approval (`mcp__*`, `mcp__<server>__*`) |
| `PM005` | `HIGH` | Exposed or unprotected sensitive paths (`.env*`, `~/.ssh/**`, `**/*.pem`, `~/.aws/**`) |
| `PM006` | `MEDIUM` | Conflicting rule present in both `allow` and `deny` |
| `PM007` | `MEDIUM` | Unrestricted outbound network fetch (`WebFetch(*)`, permissive `network_access = true`) |
| `PM008` | `LOW` | Missing explicit `deny` baseline guardrails |

---

## License

MIT License — see [LICENSE](LICENSE).
