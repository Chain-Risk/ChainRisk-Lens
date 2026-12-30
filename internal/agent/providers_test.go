package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Chain-Risk/chainrisk-lens/internal/investigation"
)

type fakeStructuredModel struct {
	req      PromptRequest
	response string
	err      error
	calls    int
}

func (m *fakeStructuredModel) Generate(ctx context.Context, prompt string) (string, error) {
	return m.GenerateStructured(ctx, promptPartsFromLegacy(prompt))
}

func (m *fakeStructuredModel) GenerateStructured(ctx context.Context, req PromptRequest) (string, error) {
	m.calls++
	m.req = req
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if m.err != nil {
		return "", m.err
	}
	return m.response, nil
}

func TestInvestigatorPrefersStructuredModelWithSystemAndUserSplit(t *testing.T) {
	model := &fakeStructuredModel{response: validResponse}
	inv, err := NewWithOptions(model, 512)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inv.Investigate(context.Background(), testRequest, testEvidence()); err != nil {
		t.Fatalf("Investigate() error = %v", err)
	}
	if model.calls != 1 {
		t.Fatalf("calls = %d, want 1", model.calls)
	}
	if model.req.System != promptInstructions {
		t.Errorf("system prompt did not match promptInstructions")
	}
	if strings.Contains(model.req.User, promptInstructions) {
		t.Errorf("user prompt unexpectedly duplicated system instructions")
	}
	if !strings.Contains(model.req.User, `"bomRef": "target-ref"`) {
		t.Errorf("user prompt missing evidence JSON")
	}
	if model.req.Temperature != 0 || model.req.MaxTokens != 512 {
		t.Errorf("decoding options = temp %v max %d, want 0/512", model.req.Temperature, model.req.MaxTokens)
	}
}

func TestOllamaGenerateStructuredSendsSystemAndDeterministicOptions(t *testing.T) {
	var got ollamaChatRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode request: %v", err)
		}
		_, _ = w.Write([]byte(`{"message":{"content":` + mustJSON(t, validResponse) + `}}`))
	}))
	defer server.Close()

	model := newTestOllamaModel(t, server.URL, "chainrisk-lens-ft:v1", time.Second)
	res, err := model.GenerateStructured(context.Background(), PromptRequest{
		System:      "sys",
		User:        "usr",
		Schema:      json.RawMessage(investigationSchemaJSON),
		Temperature: 0,
		MaxTokens:   256,
	})
	if err != nil {
		t.Fatalf("GenerateStructured() error = %v", err)
	}
	if res != validResponse {
		t.Fatalf("result = %q, want %q", res, validResponse)
	}
	if len(got.Messages) != 2 || got.Messages[0].Role != "system" || got.Messages[0].Content != "sys" || got.Messages[1].Role != "user" || got.Messages[1].Content != "usr" {
		t.Errorf("messages = %#v, want system + user", got.Messages)
	}
	if got.Options == nil || got.Options.Temperature == nil || *got.Options.Temperature != 0 || got.Options.NumPredict != 256 {
		t.Errorf("options = %#v, want temperature=0 num_predict=256", got.Options)
	}
}

func TestOpenAICompatGenerateStructured(t *testing.T) {
	var (
		gotPath string
		gotAuth string
		gotReq  openAIChatRequest
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":` + mustJSON(t, validResponse) + `}}]}`))
	}))
	defer server.Close()

	model, err := NewOpenAICompatModel(OpenAICompatConfig{
		Label:   "openai",
		BaseURL: server.URL + "/v1",
		Model:   "gpt-4o-mini",
		APIKey:  "sk-test-secret",
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := model.GenerateStructured(context.Background(), PromptRequest{
		System:      "sys",
		User:        "usr",
		Schema:      json.RawMessage(investigationSchemaJSON),
		Temperature: 0,
		MaxTokens:   300,
	})
	if err != nil {
		t.Fatalf("GenerateStructured() error = %v", err)
	}
	if out != validResponse {
		t.Fatalf("out = %q, want %q", out, validResponse)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("path = %q, want /v1/chat/completions", gotPath)
	}
	if gotAuth != "Bearer sk-test-secret" {
		t.Errorf("Authorization header mismatch")
	}
	if gotReq.Model != "gpt-4o-mini" || gotReq.MaxTokens != 300 || gotReq.Temperature == nil || *gotReq.Temperature != 0 {
		t.Errorf("unexpected request fields: %#v", gotReq)
	}
	if gotReq.ResponseFormat == nil || gotReq.ResponseFormat.Type != "json_schema" || gotReq.ResponseFormat.JSONSchema == nil || !gotReq.ResponseFormat.JSONSchema.Strict {
		t.Errorf("response_format = %#v, want strict json_schema", gotReq.ResponseFormat)
	}
}

func TestOpenAICompatRejectsNonLoopbackHTTPAndRedirects(t *testing.T) {
	if _, err := NewOpenAICompatModel(OpenAICompatConfig{
		Label:   "grok",
		BaseURL: "http://api.x.ai/v1",
		Model:   "grok-3-mini",
	}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https requirement error, got %v", err)
	}

	targetCalled := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalled = true
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{}"}}]}`))
	}))
	defer target.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	model, err := NewOpenAICompatModel(OpenAICompatConfig{
		Label:   "openai-compat",
		BaseURL: redir.URL,
		Model:   "local-ft",
		APIKey:  "secret-token",
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := model.Generate(context.Background(), "hi"); err == nil {
		t.Fatal("expected redirect error")
	}
	if targetCalled {
		t.Fatal("client followed redirect and could leak Authorization header")
	}
}

func TestOpenAIChatEndpointNormalization(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"https://api.openai.com", "https://api.openai.com/v1/chat/completions"},
		{"https://api.openai.com/v1", "https://api.openai.com/v1/chat/completions"},
		{"https://api.x.ai/v1/", "https://api.x.ai/v1/chat/completions"},
		{"http://127.0.0.1:8000/v1/chat/completions", "http://127.0.0.1:8000/v1/chat/completions"},
		{"https://proxy.example/custom/openai", "https://proxy.example/custom/openai/chat/completions"},
	}
	for _, tc := range tests {
		if got := openAIChatEndpoint(tc.in); got != tc.want {
			t.Errorf("openAIChatEndpoint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAnthropicGenerateStructuredToolUse(t *testing.T) {
	var (
		gotKey     string
		gotVersion string
		gotReq     anthropicMessagesRequest
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Errorf("path = %q, want /v1/messages", r.URL.Path)
		}
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		_, _ = w.Write([]byte(`{"content":[{"type":"tool_use","name":"emit_investigation","input":` + validResponse + `}]}`))
	}))
	defer server.Close()

	model, err := NewAnthropicModel(AnthropicConfig{
		BaseURL: server.URL,
		Model:   DefaultClaudeModel,
		APIKey:  "ant-secret",
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := model.GenerateStructured(context.Background(), PromptRequest{
		System:      "sys",
		User:        "usr",
		Temperature: 0,
		MaxTokens:   400,
	})
	if err != nil {
		t.Fatalf("GenerateStructured() error = %v", err)
	}
	if gotKey != "ant-secret" || gotVersion != anthropicAPIVersion {
		t.Errorf("headers mismatch: version=%q keySet=%t", gotVersion, gotKey != "")
	}
	if gotReq.System != "sys" || gotReq.MaxTokens != 400 || gotReq.ToolChoice == nil || gotReq.ToolChoice.Name != anthropicToolName {
		t.Errorf("unexpected claude request: %#v", gotReq)
	}
	if _, err := decodeResult(out); err != nil {
		t.Fatalf("claude output failed decodeResult: %v (%q)", err, out)
	}
}

func TestGeminiGenerateStructuredUsesHeaderAndSchema(t *testing.T) {
	var (
		gotPath  string
		gotQuery string
		gotKey   string
		gotReq   geminiRequest
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotKey = r.Header.Get("x-goog-api-key")
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":` + mustJSON(t, validResponse) + `}]}}]}`))
	}))
	defer server.Close()

	model, err := NewGeminiModel(GeminiConfig{
		BaseURL: server.URL,
		Model:   DefaultGeminiModel,
		APIKey:  "gem-secret",
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := model.GenerateStructured(context.Background(), PromptRequest{
		System:      "sys",
		User:        "usr",
		Temperature: 0,
		MaxTokens:   350,
	})
	if err != nil {
		t.Fatalf("GenerateStructured() error = %v", err)
	}
	if out != validResponse {
		t.Fatalf("out = %q, want %q", out, validResponse)
	}
	if gotPath != "/v1beta/models/"+DefaultGeminiModel+":generateContent" {
		t.Errorf("path = %q", gotPath)
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty (key must be sent via header)", gotQuery)
	}
	if gotKey != "gem-secret" {
		t.Errorf("missing x-goog-api-key header")
	}
	if gotReq.SystemInstruction == nil || len(gotReq.SystemInstruction.Parts) != 1 || gotReq.SystemInstruction.Parts[0].Text != "sys" {
		t.Errorf("systemInstruction = %#v", gotReq.SystemInstruction)
	}
	if gotReq.GenerationConfig.ResponseMimeType != "application/json" || gotReq.GenerationConfig.MaxOutputTokens != 350 {
		t.Errorf("generationConfig = %#v", gotReq.GenerationConfig)
	}
	if _, err := NewGeminiModel(GeminiConfig{BaseURL: server.URL, Model: "../bad", APIKey: "x"}); err == nil {
		t.Error("expected error for invalid model path characters")
	}
}

func TestProviderRegistryAliasesAndRemoteGuards(t *testing.T) {
	aliases := map[string]string{
		"":              ProviderOllama,
		"local":         ProviderOllama,
		"ollama":        ProviderOllama,
		"gpt":           ProviderOpenAI,
		"openai":        ProviderOpenAI,
		"grok":          ProviderGrok,
		"xai":           ProviderGrok,
		"claude":        ProviderClaude,
		"anthropic":     ProviderClaude,
		"gemini":        ProviderGemini,
		"google":        ProviderGemini,
		"openai-compat": ProviderOpenAICompat,
		"vllm":          ProviderOpenAICompat,
		"llama.cpp":     ProviderOpenAICompat,
	}
	for in, want := range aliases {
		got, err := NormalizeProvider(in)
		if err != nil || got != want {
			t.Errorf("NormalizeProvider(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	if _, err := NewModel(ProviderConfig{Provider: "claude"}, func(string) string { return "secret" }); err == nil || !strings.Contains(err.Error(), "--allow-remote") {
		t.Fatalf("expected --allow-remote error for cloud provider, got %v", err)
	}
	if _, err := NewModel(ProviderConfig{Provider: "claude", AllowRemote: true}, func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "ANTHROPIC_API_KEY") {
		t.Fatalf("expected missing env var error, got %v", err)
	}
	if _, err := NewModel(ProviderConfig{Provider: "openai-compat", BaseURL: "http://127.0.0.1:8000/v1", Model: "ft-local"}, func(string) string { return "" }); err != nil {
		t.Fatalf("expected loopback openai-compat to work without --allow-remote or API key, got %v", err)
	}
	if _, err := NewModel(ProviderConfig{Provider: "openai-compat", BaseURL: "https://vllm.example.com/v1", Model: "ft"}, func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "--allow-remote") {
		t.Fatalf("expected --allow-remote error for remote openai-compat, got %v", err)
	}
}

func TestFallbackInvestigatorBehavior(t *testing.T) {
	ev := testEvidence()
	valid := investigation.Result{
		Summary:     "ok",
		Findings:    []investigation.Finding{{Statement: "s", Evidence: []investigation.EvidenceRef{{BOMRefs: []string{"target-ref"}}}}},
		Uncertainty: []string{},
		NextSteps:   []string{},
	}
	invalid := investigation.Result{
		Summary:     "bad",
		Findings:    []investigation.Finding{{Statement: "s", Evidence: []investigation.EvidenceRef{{BOMRefs: []string{"hallucinated-ref"}}}}},
		Uncertainty: []string{},
		NextSteps:   []string{},
	}

	t.Run("primary valid skips fallback", func(t *testing.T) {
		p := &stubInv{result: valid}
		fb := &stubInv{result: valid}
		h, _ := NewFallback(p, fb)
		res, err := h.Investigate(context.Background(), testRequest, ev)
		if err != nil || res.Summary != "ok" || p.calls != 1 || fb.calls != 0 {
			t.Fatalf("got res=%#v err=%v p=%d fb=%d", res, err, p.calls, fb.calls)
		}
	})

	t.Run("primary error escalates to fallback", func(t *testing.T) {
		p := &stubInv{err: errors.New("local model down")}
		fb := &stubInv{result: valid}
		h, _ := NewFallback(p, fb)
		res, err := h.Investigate(context.Background(), testRequest, ev)
		if err != nil || res.Summary != "ok" || p.calls != 1 || fb.calls != 1 {
			t.Fatalf("got res=%#v err=%v p=%d fb=%d", res, err, p.calls, fb.calls)
		}
	})

	t.Run("primary validation failure escalates to fallback", func(t *testing.T) {
		p := &stubInv{result: invalid}
		fb := &stubInv{result: valid}
		h, _ := NewFallback(p, fb)
		res, err := h.Investigate(context.Background(), testRequest, ev)
		if err != nil || res.Summary != "ok" || p.calls != 1 || fb.calls != 1 {
			t.Fatalf("got res=%#v err=%v p=%d fb=%d", res, err, p.calls, fb.calls)
		}
	})

	t.Run("caller cancel never calls fallback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		p := &stubInv{onCall: cancel, err: context.Canceled}
		fb := &stubInv{result: valid}
		h, _ := NewFallback(p, fb)
		if _, err := h.Investigate(ctx, testRequest, ev); !errors.Is(err, context.Canceled) {
			t.Fatalf("got err=%v, want context.Canceled", err)
		}
		if fb.calls != 0 {
			t.Fatalf("fallback called %d times after cancel", fb.calls)
		}
	})

	t.Run("both fail returns combined error", func(t *testing.T) {
		p := &stubInv{err: errors.New("p boom")}
		fb := &stubInv{err: errors.New("fb boom")}
		h, _ := NewFallback(p, fb)
		_, err := h.Investigate(context.Background(), testRequest, ev)
		if err == nil || !strings.Contains(err.Error(), "p boom") || !strings.Contains(err.Error(), "fb boom") {
			t.Fatalf("expected combined error, got %v", err)
		}
	})
}

type stubInv struct {
	result investigation.Result
	err    error
	calls  int
	onCall func()
}

func (s *stubInv) Investigate(_ context.Context, _ investigation.Request, _ investigation.Evidence) (investigation.Result, error) {
	s.calls++
	if s.onCall != nil {
		s.onCall()
	}
	return s.result, s.err
}
