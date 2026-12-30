package investigation

import (
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk-lens/internal/analysis"
	"github.com/Chain-Risk/chainrisk-lens/internal/graph"
	"github.com/Chain-Risk/chainrisk-lens/internal/sbom"
)

func TestFromAnalysisWithVulnsAndCVEValidation(t *testing.T) {
	doc := sbom.SBOM{
		Components: []sbom.Component{
			{BOMRef: "lib", Name: "lib", Version: "1.0", PURL: "pkg:npm/lib@1.0"},
			{BOMRef: "app", Name: "app", Version: "2.0"},
			{BOMRef: "unrelated", Name: "unrelated", Version: "3.0"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "app", DependsOn: []string{"lib"}},
		},
		Vulnerabilities: []sbom.Vulnerability{
			{ID: "CVE-2026-0001", Severity: "high", Description: "In lib", Affects: []string{"lib"}},
			{ID: "CVE-2026-9999", Severity: "low", Description: "Unrelated", Affects: []string{"unrelated"}},
		},
	}

	g, err := graph.New(doc)
	if err != nil {
		t.Fatal(err)
	}
	res, err := analysis.Analyze(g, "lib")
	if err != nil {
		t.Fatal(err)
	}
	ev, err := FromAnalysisWithVulns(res, doc.Vulnerabilities)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Vulnerabilities) != 1 || ev.Vulnerabilities[0].ID != "CVE-2026-0001" {
		t.Fatalf("expected only reachable CVE-2026-0001, got %#v", ev.Vulnerabilities)
	}

	valid := Result{
		Summary: "s",
		Findings: []Finding{{
			Statement: "Affected by CVE-2026-0001",
			Evidence:  []EvidenceRef{{BOMRefs: []string{"lib", "app"}, CVEIDs: []string{"CVE-2026-0001"}}},
		}},
	}
	if valErr := valid.Validate(ev); valErr != nil {
		t.Fatalf("valid CVE citation rejected: %v", valErr)
	}

	hallucinated := Result{
		Summary: "s",
		Findings: []Finding{{
			Statement: "Fake CVE",
			Evidence:  []EvidenceRef{{BOMRefs: []string{"lib"}, CVEIDs: []string{"CVE-2026-9999"}}},
		}},
	}
	if valErr := hallucinated.Validate(ev); valErr == nil || !strings.Contains(valErr.Error(), "CVE-2026-9999") {
		t.Fatalf("expected rejection of ungrounded CVE, got %v", valErr)
	}
}
