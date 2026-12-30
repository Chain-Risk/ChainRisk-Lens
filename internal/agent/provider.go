package agent

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Canonical provider identifiers.
const (
	ProviderOllama       = "ollama"
	ProviderOpenAI       = "openai"
	ProviderGrok         = "grok"
	ProviderClaude       = "claude"
	ProviderGemini       = "gemini"
	ProviderOpenAICompat = "openai-compat"
)

// Default endpoints, models, and environment variable names per provider.
const (
	DefaultOpenAIBaseURL = "https://api.openai.com/v1"
	DefaultOpenAIModel   = "gpt-4o-mini"
	DefaultOpenAIKeyEnv  = "OPENAI_API_KEY"

	DefaultGrokBaseURL = "https://api.x.ai/v1"
	DefaultGrokModel   = "grok-3-mini"
	DefaultGrokKeyEnv  = "XAI_API_KEY"

	DefaultClaudeBaseURL = "https://api.anthropic.com"
	DefaultClaudeModel   = "claude-sonnet-4-5"
	DefaultClaudeKeyEnv  = "ANTHROPIC_API_KEY"

	DefaultGeminiBaseURL = "https://generativelanguage.googleapis.com"
	DefaultGeminiModel   = "gemini-2.5-flash"
	DefaultGeminiKeyEnv  = "GEMINI_API_KEY"
)

// ProviderSpec describes static defaults for a supported AI provider.
type ProviderSpec struct {
	ID             string
	DefaultBaseURL string
	DefaultModel   string
	DefaultKeyEnv  string
	LoginURL       string
	RequiresKey    bool
	CloudByDefault bool
}

// ProviderConfig configures any supported local or cloud AI backend.
// API keys are always read from the environment variable named by APIKeyEnv
// and are never accepted as raw values on the CLI.
type ProviderConfig struct {
	Provider    string
	BaseURL     string
	Model       string
	APIKeyEnv   string
	AllowRemote bool
	Timeout     time.Duration
	MaxTokens   int
}

// NormalizeProvider maps provider aliases to canonical provider IDs.
func NormalizeProvider(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "ollama", "local":
		return ProviderOllama, nil
	case "openai", "gpt":
		return ProviderOpenAI, nil
	case "grok", "xai":
		return ProviderGrok, nil
	case "claude", "anthropic":
		return ProviderClaude, nil
	case "gemini", "google":
		return ProviderGemini, nil
	case "openai-compat", "vllm", "llamacpp", "llama.cpp":
		return ProviderOpenAICompat, nil
	default:
		return "", fmt.Errorf("unsupported provider %q (allowed: ollama, openai, gpt, grok, claude, gemini, openai-compat)", name)
	}
}

// LookupProviderSpec returns default settings for a provider ID or alias.
func LookupProviderSpec(name string) (ProviderSpec, error) {
	id, err := NormalizeProvider(name)
	if err != nil {
		return ProviderSpec{}, err
	}
	switch id {
	case ProviderOllama:
		return ProviderSpec{
			ID:             ProviderOllama,
			DefaultBaseURL: defaultOllamaBaseURL,
			DefaultModel:   "gemma4:e2b",
		}, nil
	case ProviderOpenAI:
		return ProviderSpec{
			ID:             ProviderOpenAI,
			DefaultBaseURL: DefaultOpenAIBaseURL,
			DefaultModel:   DefaultOpenAIModel,
			DefaultKeyEnv:  DefaultOpenAIKeyEnv,
			LoginURL:       "https://platform.openai.com/api-keys",
			RequiresKey:    true,
			CloudByDefault: true,
		}, nil
	case ProviderGrok:
		return ProviderSpec{
			ID:             ProviderGrok,
			DefaultBaseURL: DefaultGrokBaseURL,
			DefaultModel:   DefaultGrokModel,
			DefaultKeyEnv:  DefaultGrokKeyEnv,
			LoginURL:       "https://console.x.ai/",
			RequiresKey:    true,
			CloudByDefault: true,
		}, nil
	case ProviderClaude:
		return ProviderSpec{
			ID:             ProviderClaude,
			DefaultBaseURL: DefaultClaudeBaseURL,
			DefaultModel:   DefaultClaudeModel,
			DefaultKeyEnv:  DefaultClaudeKeyEnv,
			LoginURL:       "https://console.anthropic.com/settings/keys",
			RequiresKey:    true,
			CloudByDefault: true,
		}, nil
	case ProviderGemini:
		return ProviderSpec{
			ID:             ProviderGemini,
			DefaultBaseURL: DefaultGeminiBaseURL,
			DefaultModel:   DefaultGeminiModel,
			DefaultKeyEnv:  DefaultGeminiKeyEnv,
			LoginURL:       "https://aistudio.google.com/apikey",
			RequiresKey:    true,
			CloudByDefault: true,
		}, nil
	case ProviderOpenAICompat:
		return ProviderSpec{
			ID: ProviderOpenAICompat,
		}, nil
	default:
		return ProviderSpec{}, fmt.Errorf("unsupported provider %q", name)
	}
}

// ResolveProviderConfig applies canonical defaults without reading secret values.
func ResolveProviderConfig(cfg ProviderConfig) (ProviderConfig, ProviderSpec, error) {
	spec, err := LookupProviderSpec(cfg.Provider)
	if err != nil {
		return ProviderConfig{}, ProviderSpec{}, err
	}
	resolved := cfg
	resolved.Provider = spec.ID
	resolved.BaseURL = strings.TrimSpace(cfg.BaseURL)
	if resolved.BaseURL == "" {
		resolved.BaseURL = spec.DefaultBaseURL
	}
	resolved.Model = strings.TrimSpace(cfg.Model)
	if resolved.Model == "" {
		resolved.Model = spec.DefaultModel
	}
	resolved.APIKeyEnv = strings.TrimSpace(cfg.APIKeyEnv)
	if resolved.APIKeyEnv == "" {
		resolved.APIKeyEnv = spec.DefaultKeyEnv
	}
	return resolved, spec, nil
}

// IsRemoteEndpoint reports whether rawURL points to a non-loopback host.
func IsRemoteEndpoint(rawURL string) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return false
	}
	return !isLoopbackHost(parsed.Hostname())
}

// NewModel constructs the configured local or cloud Model adapter.
// Cloud providers and non-loopback openai-compat endpoints require AllowRemote.
func NewModel(cfg ProviderConfig, getenv func(string) string) (Model, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	resolved, spec, err := ResolveProviderConfig(cfg)
	if err != nil {
		return nil, err
	}
	if resolved.BaseURL == "" {
		return nil, fmt.Errorf("provider %q requires --api-url", resolved.Provider)
	}
	if resolved.Model == "" {
		return nil, fmt.Errorf("provider %q requires --model", resolved.Provider)
	}

	// Cloud providers and non-loopback openai-compat endpoints require explicit opt-in.
	if (spec.CloudByDefault || resolved.Provider == ProviderOpenAICompat) && IsRemoteEndpoint(resolved.BaseURL) && !resolved.AllowRemote {
		return nil, fmt.Errorf("remote provider %q (%s) requires --allow-remote to send SBOM evidence off this machine", resolved.Provider, resolved.BaseURL)
	}

	apiKey := ""
	if resolved.APIKeyEnv != "" {
		apiKey = getenv(resolved.APIKeyEnv)
	}
	if spec.RequiresKey && strings.TrimSpace(apiKey) == "" {
		return nil, fmt.Errorf("provider %q requires authentication: run 'chainrisk-lens auth login --provider %s' or set %s", resolved.Provider, resolved.Provider, resolved.APIKeyEnv)
	}

	switch resolved.Provider {
	case ProviderOllama:
		return NewOllamaModel(OllamaConfig{
			BaseURL:   resolved.BaseURL,
			Model:     resolved.Model,
			Timeout:   resolved.Timeout,
			MaxTokens: resolved.MaxTokens,
		})
	case ProviderOpenAI, ProviderGrok, ProviderOpenAICompat:
		return NewOpenAICompatModel(OpenAICompatConfig{
			Label:     resolved.Provider,
			BaseURL:   resolved.BaseURL,
			Model:     resolved.Model,
			APIKey:    apiKey,
			Timeout:   resolved.Timeout,
			MaxTokens: resolved.MaxTokens,
		})
	case ProviderClaude:
		return NewAnthropicModel(AnthropicConfig{
			BaseURL:   resolved.BaseURL,
			Model:     resolved.Model,
			APIKey:    apiKey,
			Timeout:   resolved.Timeout,
			MaxTokens: resolved.MaxTokens,
		})
	case ProviderGemini:
		return NewGeminiModel(GeminiConfig{
			BaseURL:   resolved.BaseURL,
			Model:     resolved.Model,
			APIKey:    apiKey,
			Timeout:   resolved.Timeout,
			MaxTokens: resolved.MaxTokens,
		})
	default:
		return nil, errors.New("unsupported provider")
	}
}
