package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk-lens/internal/agent"
	"github.com/Chain-Risk/chainrisk-lens/internal/investigation"
	"github.com/Chain-Risk/chainrisk-lens/internal/sbom"
)

func TestCLIAlignmentExitCodesStdinOutputAndSanitization(t *testing.T) {
	// Help exits 0 and writes to stderr.
	var stdout, stderr bytes.Buffer
	if err := executeWithInput(context.Background(), []string{"--help"}, strings.NewReader(""), &stdout, &stderr, defaultInvestigatorFactory); err != nil {
		t.Fatalf("--help error = %v", err)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "Exit Codes:") {
		t.Errorf("unexpected --help output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// Version subcommand.
	stdout.Reset()
	stderr.Reset()
	if err := executeWithInput(context.Background(), []string{"version"}, strings.NewReader(""), &stdout, &stderr, defaultInvestigatorFactory); err != nil {
		t.Fatalf("version error = %v", err)
	}
	if !strings.Contains(stdout.String(), "chainrisk-lens "+Version) {
		t.Errorf("unexpected version output: %q", stdout.String())
	}

	// Usage error maps to ExitUsage (2).
	stdout.Reset()
	stderr.Reset()
	err := executeWithInput(context.Background(), []string{"analyze"}, strings.NewReader(""), &stdout, &stderr, defaultInvestigatorFactory)
	if code := exitCodeForError(err); code != ExitUsage {
		t.Errorf("usage exit = %d, want %d (err=%v)", code, ExitUsage, err)
	}

	// Limit exceeded maps to ExitLimitExceeded (4).
	sample, err := os.ReadFile(fixtureSBOMPath(t))
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	err = executeWithInput(context.Background(), []string{"analyze", "-", "--target=library@2.3.4", "--max-file-size=8"}, bytes.NewReader(sample), &stdout, &stderr, defaultInvestigatorFactory)
	if code := exitCodeForError(err); code != ExitLimitExceeded {
		t.Errorf("limit exit = %d, want %d (err=%v)", code, ExitLimitExceeded, err)
	}

	// Stdin "-" succeeds on valid CycloneDX JSON and emits schemaVersion v1 in JSON mode.
	stdout.Reset()
	stderr.Reset()
	if err := executeWithInput(context.Background(), []string{"analyze", "-", "--target=library@2.3.4", "--format=json"}, bytes.NewReader(sample), &stdout, &stderr, defaultInvestigatorFactory); err != nil {
		t.Fatalf("stdin json analyze error = %v", err)
	}
	var report jsonReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != "v1" {
		t.Errorf("schemaVersion = %q, want v1", report.SchemaVersion)
	}

	// --fail-on-impact maps to ExitPolicyFailed (3).
	stdout.Reset()
	stderr.Reset()
	err = executeWithInput(context.Background(), []string{"analyze", "-", "--target=library@2.3.4", "--fail-on-impact=1"}, bytes.NewReader(sample), &stdout, &stderr, defaultInvestigatorFactory)
	if code := exitCodeForError(err); code != ExitPolicyFailed {
		t.Errorf("policy exit = %d, want %d (err=%v)", code, ExitPolicyFailed, err)
	}

	// --output atomic write and symlink refusal.
	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.json")
	stdout.Reset()
	stderr.Reset()
	if err := executeWithInput(context.Background(), []string{"analyze", fixtureSBOMPath(t), "--target=library@2.3.4", "--format=json", "--output=" + outPath}, strings.NewReader(""), &stdout, &stderr, defaultInvestigatorFactory); err != nil {
		t.Fatalf("--output failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(outPath, link); err != nil {
			t.Fatal(err)
		}
		if err := executeWithInput(context.Background(), []string{"analyze", fixtureSBOMPath(t), "--target=library@2.3.4", "--output=" + link}, strings.NewReader(""), &stdout, &stderr, defaultInvestigatorFactory); err == nil {
			t.Error("expected symlink refusal on --output")
		}
	}

	// Plain-text output sanitizes ANSI/bidi/CRLF while JSON preserves raw values.
	evilPath := writeSBOM(t, sbom.SBOM{
		Components: []sbom.Component{
			{BOMRef: "t", Name: "lib\x1b[31m\r\n\u202e", Version: "1.0"},
			{BOMRef: "a", Name: "app\x1b]0;title\x07", Version: "2.0"},
		},
		Dependencies: []sbom.Dependency{{Ref: "a", DependsOn: []string{"t"}}},
	})
	stdout.Reset()
	stderr.Reset()
	if err := run([]string{"analyze", evilPath, "--target=t"}, &stdout); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\x1b", "\x07", "\r", "\u202e"} {
		if strings.Contains(stdout.String(), bad) {
			t.Errorf("human report leaked %q: %q", bad, stdout.String())
		}
	}
	stdout.Reset()
	if err := run([]string{"analyze", evilPath, "--target=t", "--format=json"}, &stdout); err != nil {
		t.Fatal(err)
	}
	var evilJSON jsonReport
	if err := json.Unmarshal(stdout.Bytes(), &evilJSON); err != nil {
		t.Fatal(err)
	}
	if evilJSON.Target.Name != "lib\x1b[31m\r\n\u202e" {
		t.Errorf("JSON did not preserve raw target name: %q", evilJSON.Target.Name)
	}

	// Investigation report sanitizes untrusted LLM prose too.
	fake := &fakeInvestigator{result: investigation.Result{
		Summary:     "sum\x1b[31m\r\n",
		Findings:    []investigation.Finding{{Statement: "stmt\u202e", Evidence: []investigation.EvidenceRef{{BOMRefs: []string{"library@2.3.4"}}}}},
		Uncertainty: []string{"unc\x1b]0;x\x07"},
		NextSteps:   []string{"next\u009b31m"},
	}}
	stdout.Reset()
	if err := runWithInvestigatorFactory(context.Background(), []string{"investigate", fixtureSBOMPath(t), "--target=library@2.3.4", "--question=q\x1b[32m"}, &stdout, func(agent.OllamaConfig) (investigation.Investigator, error) {
		return fake, nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\x1b", "\x07", "\r", "\u202e", "\u009b"} {
		if strings.Contains(stdout.String(), bad) {
			t.Errorf("investigation report leaked %q: %q", bad, stdout.String())
		}
	}
}
