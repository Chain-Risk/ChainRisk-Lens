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
	defaultOllamaBaseURL = "http://127.0.0.1:11434"
	defaultOllamaTimeout = 5 * time.Minute
)

// OllamaConfig configures the local Ollama chat endpoint and request timeout.
type OllamaConfig struct {
	BaseURL   string
	Model     string
	Timeout   time.Duration
	MaxTokens int
}

// OllamaModel implements Model and StructuredModel using Ollama's local,
// non-streaming chat API.
type OllamaModel struct {
	endpoint  string
	model     string
	maxTokens int
	client    *http.Client
}

// NewOllamaModel creates an Ollama-backed model. Model installation and
// downloading are not performed.
func NewOllamaModel(config OllamaConfig) (*OllamaModel, error) {
	baseURL := config.BaseURL
	if baseURL == "" {
		baseURL = defaultOllamaBaseURL
	}
	endpoint, err := ollamaChatEndpoint(baseURL)
	if err != nil {
		return nil, err
	}

	modelName := strings.TrimSpace(config.Model)
	if modelName == "" {
		return nil, errors.New("ollama model name is empty")
	}

	timeout, err := resolveTimeout(config.Timeout, defaultOllamaTimeout)
	if err != nil {
		return nil, errors.New("ollama timeout must be positive")
	}

	return &OllamaModel{
		endpoint:  endpoint,
		model:     modelName,
		maxTokens: config.MaxTokens,
		client:    newHardenedHTTPClient(timeout, true),
	}, nil
}

// Generate sends prompt unchanged as a user message and returns only the
// assistant message content for Investigator's structured-result validation.
func (model *OllamaModel) Generate(ctx context.Context, prompt string) (string, error) {
	return model.GenerateStructured(ctx, promptPartsFromLegacy(prompt))
}

// GenerateStructured sends separated system/user messages, JSON schema format,
// and deterministic decoding options to Ollama's /api/chat endpoint.
func (model *OllamaModel) GenerateStructured(ctx context.Context, req PromptRequest) (string, error) {
	messages := make([]ollamaMessage, 0, 2)
	if req.System != "" {
		messages = append(messages, ollamaMessage{Role: "system", Content: req.System})
	}
	messages = append(messages, ollamaMessage{Role: "user", Content: req.User})

	schema := req.Schema
	if len(schema) == 0 {
		schema = json.RawMessage(investigationSchemaJSON)
	}

	temp := req.Temperature
	options := &ollamaOptions{Temperature: &temp}
	if req.MaxTokens > 0 {
		options.NumPredict = req.MaxTokens
	} else if model.maxTokens > 0 {
		options.NumPredict = model.maxTokens
	}

	body, err := postJSON(ctx, model.client, model.endpoint, nil, ollamaChatRequest{
		Model:    model.model,
		Messages: messages,
		Stream:   false,
		Format:   schema,
		Options:  options,
	}, "ollama chat")
	if err != nil {
		return "", err
	}

	var envelope ollamaChatResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", fmt.Errorf("decode Ollama chat response: %w", err)
	}
	if envelope.Message == nil || envelope.Message.Content == nil || strings.TrimSpace(*envelope.Message.Content) == "" {
		return "", errors.New("ollama chat response is missing message.content")
	}
	return *envelope.Message.Content, nil
}

func ollamaChatEndpoint(baseURL string) (string, error) {
	parsed, err := validateEndpointURL(baseURL, false, true, "ollama")
	if err != nil {
		return "", err
	}
	return strings.TrimRight(parsed.String(), "/") + "/api/chat", nil
}

type ollamaChatRequest struct {
	Model    string          `json:"model"`
	Messages []ollamaMessage `json:"messages"`
	Stream   bool            `json:"stream"`
	Format   json.RawMessage `json:"format"`
	Options  *ollamaOptions  `json:"options,omitempty"`
}

type ollamaOptions struct {
	Temperature *float64 `json:"temperature,omitempty"`
	NumPredict  int      `json:"num_predict,omitempty"`
}

type ollamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaChatResponse struct {
	Message *ollamaResponseMessage `json:"message"`
}

type ollamaResponseMessage struct {
	Content  *string `json:"content"`
	Thinking string  `json:"thinking"`
}
