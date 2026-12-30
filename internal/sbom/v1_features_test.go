package sbom

import (
	"reflect"
	"testing"
)

func TestParseMetadataIdentityAndVulnerabilities(t *testing.T) {
	raw := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"metadata": {
			"component": {
				"bom-ref": "app-root",
				"name": "checkout-api",
				"version": "3.1.0",
				"group": "com.acme",
				"purl": "pkg:golang/github.com/acme/checkout-api@3.1.0"
			}
		},
		"components": [
			{
				"bom-ref": "lib-ref",
				"name": "libfoo",
				"version": "1.2.3",
				"group": "org.example",
				"purl": "pkg:npm/%40example/libfoo@1.2.3",
				"cpe": "cpe:2.3:a:example:libfoo:1.2.3:*:*:*:*:*:*:*",
				"scope": "required"
			}
		],
		"dependencies": [
			{"ref": "app-root", "dependsOn": ["lib-ref"]}
		],
		"vulnerabilities": [
			{
				"id": "CVE-2026-1234",
				"description": "Remote code execution in libfoo parser.",
				"ratings": [{"severity": "critical"}],
				"affects": [{"ref": "lib-ref"}]
			}
		]
	}`

	doc, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(doc.Components) != 2 {
		t.Fatalf("components = %d, want 2 (including metadata.component)", len(doc.Components))
	}
	if doc.Components[0].BOMRef != "app-root" || doc.Components[0].Group != "com.acme" {
		t.Errorf("metadata.component = %#v", doc.Components[0])
	}
	lib := doc.Components[1]
	if lib.PURL != "pkg:npm/%40example/libfoo@1.2.3" || lib.CPE == "" || lib.Scope != "required" {
		t.Errorf("component identity fields lost: %#v", lib)
	}
	wantVulns := []Vulnerability{{
		ID:          "CVE-2026-1234",
		Severity:    "critical",
		Description: "Remote code execution in libfoo parser.",
		Affects:     []string{"lib-ref"},
	}}
	if !reflect.DeepEqual(doc.Vulnerabilities, wantVulns) {
		t.Errorf("vulnerabilities = %#v, want %#v", doc.Vulnerabilities, wantVulns)
	}
}

func TestParseRejectsDuplicateKeysInMetadataAndVulns(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"dup metadata key", `{"bomFormat":"CycloneDX","metadata":{"component":{"bom-ref":"a"},"component":{"bom-ref":"b"}}}`},
		{"dup vuln key", `{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-1","id":"CVE-2"}]}`},
		{"dup affects key", `{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"a","ref":"b"}]}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.raw)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
