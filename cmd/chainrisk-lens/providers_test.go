package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk-lens/internal/agent"
	"github.com/Chain-Risk/chainrisk-lens/internal/investigation"
)

func TestParseInvestigateMultiProviderAndFallbackFlags(t *testing.T) {
	opts, err := parseInvestigateArgs([]string{
		"sbom.json",
		"--target", "library@2.3.4",
		"--question", "What is affected?",
		"--provider", "local",
		"--model", "chainrisk-lens-ft:v1",
		"--max-tokens", "768",
		"--fallback-provider", "anthropic",
		"--fallback-model", "claude-sonnet-4-5",
		"--fallback-api-key-env", "MY_CLAUDE_KEY",
		"--allow-remote",
	})
	if err != nil {
		t.Fatalf("parseInvestigateArgs() error = %v", err)
	}
	if opts.primary.Provider != agent.ProviderOllama || opts.primary.Model != "chainrisk-lens-ft:v1" || opts.primary.MaxTokens != 768 {
		t.Errorf("unexpected primary config: %#v", opts.primary)
	}
	if !opts.primary.AllowRemote {
		t.Errorf("expected AllowRemote=true on primary")
	}
	if opts.fallback == nil || opts.fallback.Provider != agent.ProviderClaude || opts.fallback.Model != "claude-sonnet-4-5" || opts.fallback.APIKeyEnv != "MY_CLAUDE_KEY" || !opts.fallback.AllowRemote {
		t.Errorf("unexpected fallback config: %#v", opts.fallback)
	}
}

func TestParseInvestigateRejectsUnsafeProviderFlags(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "raw api-key flag rejected",
			args:    []string{"sbom.json", "--target", "t", "--question", "q", "--api-key", "secret"},
			wantErr: "--api-key is not supported",
		},
		{
			name:    "raw fallback-api-key flag rejected",
			args:    []string{"sbom.json", "--target", "t", "--question", "q", "--fallback-api-key=secret"},
			wantErr: "--fallback-api-key is not supported",
		},
		{
			name:    "both api-url and ollama-url",
			args:    []string{"sbom.json", "--target", "t", "--question", "q", "--api-url", "http://127.0.0.1:8000", "--ollama-url", "http://127.0.0.1:11434"},
			wantErr: "specify only one of --api-url or --ollama-url",
		},
		{
			name:    "ollama-url with claude provider",
			args:    []string{"sbom.json", "--target", "t", "--question", "q", "--provider", "claude", "--ollama-url", "https://api.anthropic.com"},
			wantErr: "--ollama-url is only valid with --provider ollama",
		},
		{
			name:    "fallback sub-option without fallback-provider",
			args:    []string{"sbom.json", "--target", "t", "--question", "q", "--fallback-model", "gpt-4o-mini"},
			wantErr: "require --fallback-provider",
		},
		{
			name:    "unsupported provider",
			args:    []string{"sbom.json", "--target", "t", "--question", "q", "--provider", "unknown"},
			wantErr: "unsupported provider",
		},
		{
			name:    "invalid max-tokens",
			args:    []string{"sbom.json", "--target", "t", "--question", "q", "--max-tokens", "0"},
			wantErr: "--max-tokens must be a positive integer",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseInvestigateArgs(tc.args); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("parseInvestigateArgs() err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestRunInvestigatePassesProviderAndFallbackConfigs(t *testing.T) {
	fake := &fakeInvestigator{result: fakeInvestigationResult()}
	var gotPrimary agent.ProviderConfig
	var gotFallback *agent.ProviderConfig
	var out bytes.Buffer

	err := runWithProviderFactory(context.Background(), []string{
		"investigate", fixtureSBOMPath(t),
		"--target", "library@2.3.4",
		"--question", "Explain impact.",
		"--provider", "gpt",
		"--fallback-provider", "grok",
		"--allow-remote",
	}, &out, func(primary agent.ProviderConfig, fallback *agent.ProviderConfig) (investigation.Investigator, error) {
		gotPrimary = primary
		gotFallback = fallback
		return fake, nil
	})
	if err != nil {
		t.Fatalf("runWithProviderFactory() error = %v", err)
	}
	if gotPrimary.Provider != agent.ProviderOpenAI || gotPrimary.BaseURL != agent.DefaultOpenAIBaseURL {
		t.Errorf("primary = %#v", gotPrimary)
	}
	if gotFallback == nil || gotFallback.Provider != agent.ProviderGrok || gotFallback.BaseURL != agent.DefaultGrokBaseURL {
		t.Errorf("fallback = %#v", gotFallback)
	}
}

func TestSetupCloudProviderNeverPrintsSecretValue(t *testing.T) {
	const secret = "super-secret-do-not-print"
	probes := setupProbes{
		goos:   "linux",
		goarch: "amd64",
		getenv: func(key string) string {
			if key == "ANTHROPIC_API_KEY" {
				return secret
			}
			return ""
		},
		readFile: func(string) ([]byte, error) { return []byte("linux"), nil },
	}
	var out bytes.Buffer
	if err := runSetup([]string{"--provider", "claude"}, &out, defaultOllamaConfig(), probes); err != nil {
		t.Fatalf("runSetup() error = %v", err)
	}
	text := out.String()
	if strings.Contains(text, secret) {
		t.Fatalf("setup output leaked secret value: %q", text)
	}
	for _, want := range []string{
		"Provider: claude",
		"API key env (ANTHROPIC_API_KEY): set",
		"requires --allow-remote",
		"Remote probe: skipped",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("setup output missing %q:\n%s", want, text)
		}
	}
}

func TestSetupRejectsRawAPIKeyFlag(t *testing.T) {
	var out bytes.Buffer
	err := runSetup([]string{"--provider", "gemini", "--api-key", "nope"}, &out, defaultOllamaConfig(), setupProbes{})
	if err == nil || !strings.Contains(err.Error(), "--api-key is not supported") {
		t.Fatalf("expected --api-key rejection, got %v", err)
	}
}
