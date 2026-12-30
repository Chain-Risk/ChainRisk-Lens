package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// OpenAICompatConfig configures any OpenAI-compatible chat completions backend,
// including OpenAI (GPT), xAI (Grok), vLLM, llama.cpp server, or LM Studio.
type OpenAICompatConfig struct {
	Label          string // Display/error label (e.g., "openai", "grok", "openai-compat").
	BaseURL        string
	Model          string
	APIKey         string // Read from environment by caller; never logged or returned in errors.
	Timeout        time.Duration
	MaxTokens      int
	JSONObjectMode bool // Fallback to {"type":"json_object"} for servers without json_schema.
}

// OpenAICompatModel implements Model and StructuredModel over the OpenAI-style
// /chat/completions API.
type OpenAICompatModel struct {
	label          string
	endpoint       string
	model          string
	apiKey         string
	maxTokens      int
	jsonObjectMode bool
	client         *http.Client
}

// NewOpenAICompatModel constructs a hardened OpenAI-compatible chat client.
// Non-loopback endpoints must use https://.
func NewOpenAICompatModel(config OpenAICompatConfig) (*OpenAICompatModel, error) {
	label := strings.TrimSpace(config.Label)
	if label == "" {
		label = "openai-compat"
	}
	baseURL := strings.TrimSpace(config.BaseURL)
	if baseURL == "" {
		return nil, fmt.Errorf("%s base URL is empty", label)
	}
	parsed, err := validateEndpointURL(baseURL, true, false, label)
	if err != nil {
		return nil, err
	}
	modelName := strings.TrimSpace(config.Model)
	if modelName == "" {
		return nil, fmt.Errorf("%s model name is empty", label)
	}
	timeout, err := resolveTimeout(config.Timeout, defaultProviderTimeout)
	if err != nil {
		return nil, fmt.Errorf("%s %w", label, err)
	}

	endpoint := openAIChatEndpoint(parsed.String())
	disableProxy := isLoopbackHost(parsed.Hostname())

	return &OpenAICompatModel{
		label:          label,
		endpoint:       endpoint,
		model:          modelName,
		apiKey:         config.APIKey,
		maxTokens:      config.MaxTokens,
		jsonObjectMode: config.JSONObjectMode,
		client:         newHardenedHTTPClient(timeout, disableProxy),
	}, nil
}

// Generate sends prompt as a single user message.
func (m *OpenAICompatModel) Generate(ctx context.Context, prompt string) (string, error) {
	return m.GenerateStructured(ctx, promptPartsFromLegacy(prompt))
}

// GenerateStructured sends separated system/user messages with JSON schema
// enforcement and deterministic temperature to /chat/completions.
func (m *OpenAICompatModel) GenerateStructured(ctx context.Context, req PromptRequest) (string, error) {
	messages := make([]openAIMessage, 0, 2)
	if req.System != "" {
		messages = append(messages, openAIMessage{Role: "system", Content: req.System})
	}
	messages = append(messages, openAIMessage{Role: "user", Content: req.User})

	var respFormat *openAIResponseFormat
	if m.jsonObjectMode {
		respFormat = &openAIResponseFormat{Type: "json_object"}
	} else {
		schema := req.Schema
		if len(schema) == 0 {
			schema = json.RawMessage(investigationSchemaJSON)
		}
		respFormat = &openAIResponseFormat{
			Type: "json_schema",
			JSONSchema: &openAIJSONSchemaSpec{
				Name:   "chainrisk_lens_investigation",
				Strict: true,
				Schema: schema,
			},
		}
	}

	temp := req.Temperature
	headers := map[string]string{}
	if m.apiKey != "" {
		headers["Authorization"] = "Bearer " + m.apiKey
	}

	body, err := postJSON(ctx, m.client, m.endpoint, headers, openAIChatRequest{
		Model:          m.model,
		Messages:       messages,
		Temperature:    &temp,
		MaxTokens:      resolveMaxTokens(req.MaxTokens, m.maxTokens),
		ResponseFormat: respFormat,
	}, m.label+" chat")
	if err != nil {
		return "", err
	}

	var envelope openAIChatResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", fmt.Errorf("decode %s chat response: %w", m.label, err)
	}
	if len(envelope.Choices) == 0 || envelope.Choices[0].Message == nil || strings.TrimSpace(envelope.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("%s chat response is missing choices[0].message.content", m.label)
	}
	return envelope.Choices[0].Message.Content, nil
}

func openAIChatEndpoint(base string) string {
	trimmed := strings.TrimRight(base, "/")
	if strings.HasSuffix(trimmed, "/chat/completions") {
		return trimmed
	}
	if strings.HasSuffix(trimmed, "/v1") {
		return trimmed + "/chat/completions"
	}
	if _, after, ok := strings.Cut(trimmed, "://"); ok && strings.Contains(after, "/") {
		return trimmed + "/chat/completions"
	}
	return trimmed + "/v1/chat/completions"
}

type openAIChatRequest struct {
	Model          string                `json:"model"`
	Messages       []openAIMessage       `json:"messages"`
	Temperature    *float64              `json:"temperature,omitempty"`
	MaxTokens      int                   `json:"max_tokens,omitempty"`
	ResponseFormat *openAIResponseFormat `json:"response_format,omitempty"`
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIResponseFormat struct {
	Type       string                `json:"type"`
	JSONSchema *openAIJSONSchemaSpec `json:"json_schema,omitempty"`
}

type openAIJSONSchemaSpec struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

type openAIChatResponse struct {
	Choices []openAIChoice `json:"choices"`
}

type openAIChoice struct {
	Message *openAIMessage `json:"message"`
}
