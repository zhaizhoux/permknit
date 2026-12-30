package perm

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FormatTable renders a crisp terminal permission audit summary.
func FormatTable(r *AuditReport) string {
	var b strings.Builder
	p := r.Policy
	fmt.Fprintf(&b, "permknit — Zero-Dep Cross-Agent Permission & Sandbox Policy Auditor\n")
	fmt.Fprintf(&b, "====================================================================\n")
	fmt.Fprintf(&b, "Target       : %s (agent=%s | allow=%d, deny=%d)\n", p.Source, p.Agent, len(p.Allow), len(p.Deny))
	if p.DefaultMode != "" || p.SandboxMode != "" || p.ApprovalPolicy != "" {
		fmt.Fprintf(&b, "Modes        : defaultMode=%q sandbox=%q approval=%q\n", p.DefaultMode, p.SandboxMode, p.ApprovalPolicy)
	}
	fmt.Fprintf(&b, "Health Score : %d/100 (Grade %s) | HIGH=%d MEDIUM=%d LOW=%d\n",
		r.HealthScore, r.Grade, r.HighCount, r.MediumCount, r.LowCount)

	if len(r.Findings) == 0 {
		b.WriteString("\nPASS — agent permissions and sandbox guardrails satisfy least-privilege rules.\n")
		return b.String()
	}

	b.WriteString("\nFindings\n--------------------------------------------------------------------\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  [%-6s] %-5s %-27s entry=%s\n", f.Severity, f.RuleID, f.Kind, f.Entry)
		fmt.Fprintf(&b, "          %s\n", f.Detail)
		fmt.Fprintf(&b, "          Fix: %s\n", f.Suggestion)
	}
	return b.String()
}

// FormatSARIF emits SARIF 2.1.0 JSON for GitHub Code Scanning / Security tab integration.
func FormatSARIF(r *AuditReport) ([]byte, error) {
	results := make([]map[string]any, 0, len(r.Findings))
	for _, f := range r.Findings {
		level := "note"
		switch f.Severity {
		case "HIGH":
			level = "error"
		case "MEDIUM":
			level = "warning"
		}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   level,
			"message": map[string]any{"text": fmt.Sprintf("[%s] %s Fix: %s", f.Kind, f.Detail, f.Suggestion)},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": r.Policy.Source},
				},
			}},
		})
	}
	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":    "permknit",
					"version": "0.1.0",
				},
			},
			"results": results,
		}},
	}
	return json.MarshalIndent(sarif, "", "  ")
}

// FormatJSON marshals any struct to indented JSON.
func FormatJSON(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}
