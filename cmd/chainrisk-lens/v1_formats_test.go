package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk-lens/internal/agent"
	"github.com/Chain-Risk/chainrisk-lens/internal/investigation"
)

func TestAnalyzeAllowDanglingReportsSkippedCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dangling.json")
	raw := `{
		"bomFormat": "CycloneDX",
		"metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1.0"}},
		"components": [{"bom-ref": "lib", "name": "lib", "version": "2.0"}],
		"dependencies": [{"ref": "app", "dependsOn": ["lib", "ghost"]}]
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := run([]string{"analyze", path, "--target", "lib", "--format", "json"}, &out); err == nil {
		t.Fatal("expected strict analyze to fail on dangling ref")
	}

	out.Reset()
	if err := run([]string{"analyze", path, "--target", "lib", "--allow-dangling", "--format", "json"}, &out); err != nil {
		t.Fatalf("analyze --allow-dangling error = %v", err)
	}
	var rep jsonReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.DanglingSkipped != 1 || len(rep.Impacts) != 1 || rep.Impacts[0].BOMRef != "app" {
		t.Errorf("unexpected report: %#v", rep)
	}
}

func TestInvestigateJSONAndMarkdownFormats(t *testing.T) {
	res := investigation.Result{
		Summary: "Impact reaches app.",
		Findings: []investigation.Finding{{
			Statement: "Affected | via dep\x1b[31m",
			Evidence:  []investigation.EvidenceRef{{BOMRefs: []string{"library@2.3.4", "app@1.0.0"}, CVEIDs: []string{"CVE-2026-0001"}}},
		}},
		Uncertainty: []string{"Exploitability unknown."},
		NextSteps:   []string{"Upgrade library."},
	}
	path := filepath.Join(t.TempDir(), "vuln.json")
	raw := `{
		"bomFormat": "CycloneDX",
		"components": [
			{"bom-ref": "library@2.3.4", "name": "library", "version": "2.3.4"},
			{"bom-ref": "app@1.0.0", "name": "app", "version": "1.0.0"}
		],
		"dependencies": [{"ref": "app@1.0.0", "dependsOn": ["library@2.3.4"]}],
		"vulnerabilities": [{"id": "CVE-2026-0001", "severity": "high", "affects": [{"ref": "library@2.3.4"}]}]
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	fake := &fakeInvestigator{result: res}
	factory := func(agent.ProviderConfig, *agent.ProviderConfig) (investigation.Investigator, error) {
		return fake, nil
	}

	var jsonOut bytes.Buffer
	if err := runWithProviderFactory(context.Background(), []string{
		"investigate", path, "--target", "library@2.3.4", "--question", "Impact?", "--format", "json", "--max-prompt-impacts", "10",
	}, &jsonOut, factory); err != nil {
		t.Fatalf("investigate json error = %v", err)
	}
	var jrep investigationJSONReport
	if err := json.Unmarshal(jsonOut.Bytes(), &jrep); err != nil {
		t.Fatalf("invalid json report: %v\n%s", err, jsonOut.String())
	}
	if jrep.SchemaVersion != "v1" || len(jrep.Findings) != 1 || len(jrep.Findings[0].Evidence[0].CVEIDs) != 1 {
		t.Errorf("unexpected json report: %#v", jrep)
	}

	var mdOut bytes.Buffer
	if err := runWithProviderFactory(context.Background(), []string{
		"investigate", path, "--target", "library@2.3.4", "--question", "Impact?", "--format", "markdown",
	}, &mdOut, factory); err != nil {
		t.Fatalf("investigate markdown error = %v", err)
	}
	md := mdOut.String()
	if strings.Contains(md, "\x1b") {
		t.Errorf("markdown leaked ANSI escape: %q", md)
	}
	for _, want := range []string{"## ChainRisk Lens Investigation", "| # | Finding | BOM Refs | CVEs |", "CVE-2026-0001", "\\|"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}
