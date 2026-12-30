package graph

import (
	"testing"

	"github.com/Chain-Risk/chainrisk-lens/internal/sbom"
)

func FuzzBuildGraph(f *testing.F) {
	f.Add("app", "lib", "1.0", "app", "lib")
	f.Add("a", "b", "2.0", "b", "a")
	f.Add("a", "b", "1.0", "ghost", "missing")

	f.Fuzz(func(_ *testing.T, r1, r2, ver, from, to string) {
		doc := sbom.SBOM{
			Components: []sbom.Component{
				{BOMRef: r1, Name: r1, Version: ver},
				{BOMRef: r2, Name: r2, Version: ver},
			},
			Dependencies: []sbom.Dependency{
				{Ref: from, DependsOn: []string{to}},
			},
		}
		_, _ = New(doc)
		if g, err := NewWithOptions(doc, Options{AllowDangling: true}); err == nil && r1 != "" {
			_, _ = g.BlastRadius(r1)
		}
	})
}
