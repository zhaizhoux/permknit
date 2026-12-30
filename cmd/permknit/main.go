package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/permknit/internal/perm"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "generate", "gen":
		return runGenerate(args[1:], stdout, stderr)
	case "demo":
		return runDemo(stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "permknit v%s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "permknit: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `permknit — Zero-dep cross-agent permission & sandbox policy auditor (Claude Code / Codex / Cursor)

Usage:
  permknit audit    <settings.json|config.toml> [--format table|json|sarif] [--fail-on high|medium|low|none]
  permknit generate [--target claude|codex] [--profile readonly|dev|ci]
  permknit demo
  permknit version
`)
}

func splitFlagsAndPositional(args []string, valueFlags map[string]bool) ([]string, []string) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return flags, pos
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table, json, or sarif")
	failOn := fs.String("fail-on", "high", "exit non-zero threshold: high, medium, low, or none")

	flagArgs, posArgs := splitFlagsAndPositional(args, map[string]bool{
		"--format": true, "-format": true,
		"--fail-on": true, "-fail-on": true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(posArgs) == 0 {
		fmt.Fprintln(stderr, "permknit: missing policy file path")
		return 2
	}

	pol, err := perm.LoadPolicy(posArgs[0])
	if err != nil {
		fmt.Fprintf(stderr, "permknit: %v\n", err)
		return 2
	}
	rep := perm.Audit(pol)

	switch strings.ToLower(*format) {
	case "table":
		fmt.Fprint(stdout, perm.FormatTable(rep))
	case "json":
		b, err := perm.FormatJSON(rep)
		if err != nil {
			fmt.Fprintf(stderr, "permknit: marshal json: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(b))
	case "sarif":
		b, err := perm.FormatSARIF(rep)
		if err != nil {
			fmt.Fprintf(stderr, "permknit: marshal sarif: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(b))
	default:
		fmt.Fprintf(stderr, "permknit: unsupported format %q\n", *format)
		return 2
	}

	switch strings.ToLower(*failOn) {
	case "none":
		return 0
	case "high":
		if rep.HighCount > 0 {
			return 1
		}
	case "medium":
		if rep.HighCount > 0 || rep.MediumCount > 0 {
			return 1
		}
	case "low":
		if len(rep.Findings) > 0 {
			return 1
		}
	default:
		fmt.Fprintf(stderr, "permknit: unsupported --fail-on %q\n", *failOn)
		return 2
	}
	return 0
}

func runGenerate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.String("target", "claude", "agent target: claude or codex")
	profile := fs.String("profile", "dev", "least-privilege profile: readonly, dev, or ci")

	flagArgs, _ := splitFlagsAndPositional(args, map[string]bool{
		"--target": true, "-target": true,
		"--profile": true, "-profile": true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}

	out, err := perm.GenerateProfile(*target, *profile)
	if err != nil {
		fmt.Fprintf(stderr, "permknit: %v\n", err)
		return 2
	}
	fmt.Fprint(stdout, out)
	return 0
}

func runDemo(stdout, _ io.Writer) int {
	badRaw := `{
  "permissions": {
    "defaultMode": "bypassPermissions",
    "allow": ["Bash(*)", "Bash(curl:*)", "mcp__github__*", "Read(./.env)", "WebFetch(*)"],
    "deny": []
  }
}`
	badPol, _ := perm.ParsePolicy("demo/.claude/settings.unsafe.json", []byte(badRaw))
	fmt.Fprintln(stdout, "=== 1) Auditing Over-Permissive Claude Code Config (`permknit audit`) ===")
	fmt.Fprintln(stdout, perm.FormatTable(perm.Audit(badPol)))

	hardenedRaw, _ := perm.GenerateProfile("claude", "dev")
	goodPol, _ := perm.ParsePolicy("demo/.claude/settings.hardened.json", []byte(hardenedRaw))
	fmt.Fprintln(stdout, "=== 2) Auditing `permknit generate --target claude --profile dev` Output ===")
	fmt.Fprint(stdout, perm.FormatTable(perm.Audit(goodPol)))
	return 0
}
