package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	defaultAnthropicBaseURL = "https://api.anthropic.com"
	anthropicAPIVersion     = "2023-06-01"
	anthropicToolName       = "emit_investigation"
)

// AnthropicConfig configures Anthropic's Claude Messages API.
type AnthropicConfig struct {
	BaseURL   string
	Model     string
	APIKey    string // Read from environment by caller; never logged or returned in errors.
	Timeout   time.Duration
	MaxTokens int
}

// AnthropicModel implements Model and StructuredModel using Claude's /v1/messages
// API with forced tool output to guarantee structured JSON matching the schema.
type AnthropicModel struct {
	endpoint  string
	model     string
	apiKey    string
	maxTokens int
	client    *http.Client
}

// NewAnthropicModel constructs a hardened Claude Messages API client.
// Non-loopback endpoints must use https://.
func NewAnthropicModel(config AnthropicConfig) (*AnthropicModel, error) {
	baseURL := strings.TrimSpace(config.BaseURL)
	if baseURL == "" {
		baseURL = defaultAnthropicBaseURL
	}
	parsed, err := validateEndpointURL(baseURL, true, false, "claude")
	if err != nil {
		return nil, err
	}
	modelName := strings.TrimSpace(config.Model)
	if modelName == "" {
		return nil, errors.New("claude model name is empty")
	}
	if strings.TrimSpace(config.APIKey) == "" {
		return nil, errors.New("claude API key is empty")
	}
	timeout, err := resolveTimeout(config.Timeout, defaultProviderTimeout)
	if err != nil {
		return nil, fmt.Errorf("claude %w", err)
	}

	endpoint := strings.TrimRight(parsed.String(), "/")
	if !strings.HasSuffix(endpoint, "/v1/messages") {
		endpoint += "/v1/messages"
	}

	return &AnthropicModel{
		endpoint:  endpoint,
		model:     modelName,
		apiKey:    config.APIKey,
		maxTokens: config.MaxTokens,
		client:    newHardenedHTTPClient(timeout, isLoopbackHost(parsed.Hostname())),
	}, nil
}

// Generate sends prompt as a single user message.
func (m *AnthropicModel) Generate(ctx context.Context, prompt string) (string, error) {
	return m.GenerateStructured(ctx, promptPartsFromLegacy(prompt))
}

// GenerateStructured calls Claude /v1/messages with separated system prompt and
// forced tool schema output.
func (m *AnthropicModel) GenerateStructured(ctx context.Context, req PromptRequest) (string, error) {
	schema := req.Schema
	if len(schema) == 0 {
		schema = json.RawMessage(investigationSchemaJSON)
	}
	temp := req.Temperature

	headers := map[string]string{
		"x-api-key":         m.apiKey,
		"anthropic-version": anthropicAPIVersion,
	}

	payload := anthropicMessagesRequest{
		Model:       m.model,
		MaxTokens:   resolveMaxTokens(req.MaxTokens, m.maxTokens),
		Temperature: &temp,
		System:      req.System,
		Messages:    []anthropicMessage{{Role: "user", Content: req.User}},
		Tools: []anthropicTool{{
			Name:        anthropicToolName,
			Description: "Return the structured investigation JSON grounded strictly in supplied evidence.",
			InputSchema: schema,
		}},
		ToolChoice: &anthropicToolChoice{
			Type: "tool",
			Name: anthropicToolName,
		},
	}

	body, err := postJSON(ctx, m.client, m.endpoint, headers, payload, "claude messages")
	if err != nil {
		return "", err
	}

	var envelope anthropicMessagesResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", fmt.Errorf("decode claude messages response: %w", err)
	}
	for _, block := range envelope.Content {
		if block.Type == "tool_use" && block.Name == anthropicToolName && len(block.Input) > 0 {
			return string(block.Input), nil
		}
	}
	for _, block := range envelope.Content {
		if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
			return block.Text, nil
		}
	}
	return "", errors.New("claude messages response is missing structured output")
}

type anthropicMessagesRequest struct {
	Model       string               `json:"model"`
	MaxTokens   int                  `json:"max_tokens"`
	Temperature *float64             `json:"temperature,omitempty"`
	System      string               `json:"system,omitempty"`
	Messages    []anthropicMessage   `json:"messages"`
	Tools       []anthropicTool      `json:"tools,omitempty"`
	ToolChoice  *anthropicToolChoice `json:"tool_choice,omitempty"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type anthropicToolChoice struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type anthropicMessagesResponse struct {
	Content []anthropicContentBlock `json:"content"`
}

type anthropicContentBlock struct {
	Type  string          `json:"type"`
	Name  string          `json:"name,omitempty"`
	Text  string          `json:"text,omitempty"`
	Input json.RawMessage `json:"input,omitempty"`
}
