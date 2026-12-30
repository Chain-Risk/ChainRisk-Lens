package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk-lens/internal/agent"
	"github.com/Chain-Risk/chainrisk-lens/internal/auth"
)

func TestAuthLoginStatusLogoutNeverLeaksSecrets(t *testing.T) {
	const secret = "sk-ant-top-secret-value-999"
	store := auth.NewStore(filepath.Join(t.TempDir(), "credentials.json"))
	deps := authDeps{
		store:  store,
		getenv: func(string) string { return "" },
		stderr: &bytes.Buffer{},
	}

	var out bytes.Buffer
	if err := runAuth([]string{"login", "--provider", "ollama"}, strings.NewReader(""), &out, &bytes.Buffer{}, deps); err != nil {
		t.Fatalf("ollama login error = %v", err)
	}
	if !strings.Contains(out.String(), "does not require account login") {
		t.Errorf("unexpected ollama login output: %q", out.String())
	}

	out.Reset()
	if err := runAuth([]string{"login", "--provider", "claude", "--from-stdin"}, strings.NewReader(secret+"\n"), &out, &bytes.Buffer{}, deps); err != nil {
		t.Fatalf("claude login error = %v", err)
	}
	if strings.Contains(out.String(), secret) {
		t.Fatalf("login output leaked secret: %q", out.String())
	}

	out.Reset()
	if err := runAuth([]string{"status"}, strings.NewReader(""), &out, &bytes.Buffer{}, deps); err != nil {
		t.Fatalf("status error = %v", err)
	}
	statusText := out.String()
	if strings.Contains(statusText, secret) {
		t.Fatalf("status output leaked secret: %q", statusText)
	}
	if !strings.Contains(statusText, "claude") || !strings.Contains(statusText, "present (0600)") {
		t.Errorf("unexpected status output:\n%s", statusText)
	}

	out.Reset()
	if err := runAuth([]string{"logout", "--provider", "claude"}, strings.NewReader(""), &out, &bytes.Buffer{}, deps); err != nil {
		t.Fatalf("logout error = %v", err)
	}
	if _, err := store.Get("claude"); err == nil {
		t.Fatal("expected stored credential to be removed after logout")
	}
}

func TestAuthLoginRejectsRawAPIKeyFlag(t *testing.T) {
	deps := authDeps{store: auth.NewStore(filepath.Join(t.TempDir(), "credentials.json"))}
	err := runAuth([]string{"login", "--provider", "gpt", "--api-key", "nope"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, deps)
	if err == nil || !strings.Contains(err.Error(), "--api-key is not supported") {
		t.Fatalf("expected --api-key rejection, got %v", err)
	}
}

func TestResolveProviderModelChecksAllowRemoteBeforePrompting(t *testing.T) {
	promptCalls := 0
	deps := authDeps{
		store:         auth.NewStore(filepath.Join(t.TempDir(), "credentials.json")),
		getenv:        func(string) string { return "" },
		stderr:        &bytes.Buffer{},
		isInteractive: func() bool { return true },
		readSecret: func(string) (string, error) {
			promptCalls++
			return "secret", nil
		},
	}

	_, err := resolveProviderModel(agent.ProviderConfig{Provider: "claude", AllowRemote: false}, deps)
	if err == nil || !strings.Contains(err.Error(), "--allow-remote") {
		t.Fatalf("expected --allow-remote error, got %v", err)
	}
	if promptCalls != 0 {
		t.Fatalf("prompted for credentials before checking --allow-remote")
	}
}

func TestResolveProviderModelInteractivePromptAndOptionalSave(t *testing.T) {
	const secret = "session-only-secret-123"
	var stderr bytes.Buffer
	store := auth.NewStore(filepath.Join(t.TempDir(), "credentials.json"))
	promptCalls := 0
	saveAnswer := "n"
	deps := authDeps{
		store:         store,
		getenv:        func(string) string { return "" },
		stderr:        &stderr,
		isInteractive: func() bool { return true },
		readSecret: func(prompt string) (string, error) {
			promptCalls++
			if !strings.Contains(prompt, "input hidden") {
				t.Errorf("prompt missing hidden hint: %q", prompt)
			}
			return secret, nil
		},
		readLine: func(string) (string, error) { return saveAnswer, nil },
	}

	var gotKey string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-api-key")
		_, _ = w.Write([]byte(`{"content":[{"type":"tool_use","name":"emit_investigation","input":{"summary":"ok","findings":[],"uncertainty":[],"nextSteps":[]}}]}`))
	}))
	defer server.Close()

	// Session-only login ("n"): does not persist to disk and does not mutate process env.
	model, err := resolveProviderModel(agent.ProviderConfig{
		Provider:    "claude",
		BaseURL:     server.URL,
		AllowRemote: true,
	}, deps)
	if err != nil {
		t.Fatalf("resolveProviderModel(session) error = %v", err)
	}
	if _, err := model.Generate(context.Background(), "hi"); err != nil {
		t.Fatalf("model.Generate error = %v", err)
	}
	if gotKey != secret {
		t.Fatalf("request did not use prompted credential")
	}
	if os.Getenv("ANTHROPIC_API_KEY") == secret {
		t.Fatal("credential leaked into process environment")
	}
	if _, err := store.Get("claude"); err == nil {
		t.Fatal("session-only login should not have saved credential")
	}
	if !strings.Contains(stderr.String(), "console.anthropic.com") {
		t.Errorf("expected login URL hint on stderr, got %q", stderr.String())
	}

	// Saved login ("y"): persists at 0600 and avoids re-prompting on next run.
	saveAnswer = "y"
	if _, err := resolveProviderModel(agent.ProviderConfig{
		Provider:    "claude",
		BaseURL:     server.URL,
		AllowRemote: true,
	}, deps); err != nil {
		t.Fatalf("resolveProviderModel(save) error = %v", err)
	}
	prevCalls := promptCalls
	if _, err := resolveProviderModel(agent.ProviderConfig{
		Provider:    "claude",
		BaseURL:     server.URL,
		AllowRemote: true,
	}, deps); err != nil {
		t.Fatalf("resolveProviderModel(from-store) error = %v", err)
	}
	if promptCalls != prevCalls {
		t.Fatalf("expected stored credential to prevent re-prompting")
	}
}

func TestResolveProviderModelNonInteractiveFailsFastAndSkipsLocal(t *testing.T) {
	store := auth.NewStore(filepath.Join(t.TempDir(), "credentials.json"))
	deps := authDeps{
		store:         store,
		getenv:        func(string) string { return "" },
		stderr:        &bytes.Buffer{},
		isInteractive: func() bool { return false },
	}

	// Local ollama and loopback openai-compat require zero credentials.
	if _, err := resolveProviderModel(agent.ProviderConfig{Provider: "ollama", Model: "chainrisk-lens-ft:v1"}, deps); err != nil {
		t.Fatalf("ollama should not require login: %v", err)
	}
	if _, err := resolveProviderModel(agent.ProviderConfig{Provider: "openai-compat", BaseURL: "http://127.0.0.1:8000/v1", Model: "ft"}, deps); err != nil {
		t.Fatalf("loopback openai-compat should not require login: %v", err)
	}

	// Cloud provider without env/store in non-TTY fails fast with auth login hint.
	_, err := resolveProviderModel(agent.ProviderConfig{Provider: "gpt", AllowRemote: true}, deps)
	if err == nil || !strings.Contains(err.Error(), "auth login --provider openai") {
		t.Fatalf("expected auth login hint error, got %v", err)
	}
}
