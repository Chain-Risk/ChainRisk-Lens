package graph

import (
	"testing"

	"github.com/Chain-Risk/chainrisk-lens/internal/sbom"
)

func TestNewWithOptionsAllowDanglingAndMetadata(t *testing.T) {
	doc := sbom.SBOM{
		Components: []sbom.Component{
			{BOMRef: "app", Name: "app", Version: "1.0", Group: "com.acme", PURL: "pkg:npm/app@1.0", Scope: "required"},
			{BOMRef: "lib", Name: "lib", Version: "2.0"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "app", DependsOn: []string{"lib", "missing-dep"}},
			{Ref: "missing-root", DependsOn: []string{"lib"}},
		},
	}

	if _, err := New(doc); err == nil {
		t.Fatal("strict New() should reject dangling references")
	}

	g, err := NewWithOptions(doc, Options{AllowDangling: true})
	if err != nil {
		t.Fatalf("NewWithOptions(AllowDangling) error = %v", err)
	}
	if g.DanglingCount() != 2 {
		t.Errorf("DanglingCount() = %d, want 2", g.DanglingCount())
	}
	node, ok := g.Lookup("app")
	if !ok || node.PURL != "pkg:npm/app@1.0" || node.Group != "com.acme" || node.Scope != "required" {
		t.Errorf("node metadata = %#v, ok=%t", node, ok)
	}
	deps, _ := g.DirectDependencies("app")
	if len(deps) != 1 || deps[0].BOMRef != "lib" {
		t.Errorf("DirectDependencies(app) = %#v, want [lib]", deps)
	}
}
