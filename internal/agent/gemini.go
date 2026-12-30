package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultGeminiBaseURL = "https://generativelanguage.googleapis.com"

// GeminiConfig configures Google's Gemini generateContent REST API.
type GeminiConfig struct {
	BaseURL   string
	Model     string
	APIKey    string // Sent via x-goog-api-key header, never query param or logs.
	Timeout   time.Duration
	MaxTokens int
}

// GeminiModel implements Model and StructuredModel using Gemini's native
// generateContent endpoint with systemInstruction and responseSchema.
type GeminiModel struct {
	endpoint  string
	apiKey    string
	maxTokens int
	client    *http.Client
}

// NewGeminiModel constructs a hardened Google Gemini REST client.
// Non-loopback endpoints must use https://.
func NewGeminiModel(config GeminiConfig) (*GeminiModel, error) {
	baseURL := strings.TrimSpace(config.BaseURL)
	if baseURL == "" {
		baseURL = defaultGeminiBaseURL
	}
	parsed, err := validateEndpointURL(baseURL, true, false, "gemini")
	if err != nil {
		return nil, err
	}
	modelName := strings.TrimSpace(config.Model)
	if modelName == "" {
		return nil, errors.New("gemini model name is empty")
	}
	if strings.ContainsAny(modelName, "/?#") {
		return nil, errors.New("gemini model name contains invalid path characters")
	}
	if strings.TrimSpace(config.APIKey) == "" {
		return nil, errors.New("gemini API key is empty")
	}
	timeout, err := resolveTimeout(config.Timeout, defaultProviderTimeout)
	if err != nil {
		return nil, fmt.Errorf("gemini %w", err)
	}

	endpoint := strings.TrimRight(parsed.String(), "/") + "/v1beta/models/" + url.PathEscape(modelName) + ":generateContent"

	return &GeminiModel{
		endpoint:  endpoint,
		apiKey:    config.APIKey,
		maxTokens: config.MaxTokens,
		client:    newHardenedHTTPClient(timeout, isLoopbackHost(parsed.Hostname())),
	}, nil
}

// Generate sends prompt as a single user message.
func (m *GeminiModel) Generate(ctx context.Context, prompt string) (string, error) {
	return m.GenerateStructured(ctx, promptPartsFromLegacy(prompt))
}

// GenerateStructured calls Gemini generateContent with separated
// systemInstruction, JSON MIME type, responseSchema, and temperature=0.
func (m *GeminiModel) GenerateStructured(ctx context.Context, req PromptRequest) (string, error) {
	temp := req.Temperature
	payload := geminiRequest{
		Contents: []geminiContent{{
			Role:  "user",
			Parts: []geminiPart{{Text: req.User}},
		}},
		GenerationConfig: geminiGenerationConfig{
			Temperature:      &temp,
			MaxOutputTokens:  resolveMaxTokens(req.MaxTokens, m.maxTokens),
			ResponseMimeType: "application/json",
			ResponseSchema:   json.RawMessage(geminiInvestigationSchemaJSON),
		},
	}
	if req.System != "" {
		payload.SystemInstruction = &geminiContent{
			Parts: []geminiPart{{Text: req.System}},
		}
	}

	headers := map[string]string{
		"x-goog-api-key": m.apiKey,
	}
	body, err := postJSON(ctx, m.client, m.endpoint, headers, payload, "gemini")
	if err != nil {
		return "", err
	}

	var envelope geminiResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", fmt.Errorf("decode gemini response: %w", err)
	}
	if len(envelope.Candidates) == 0 {
		return "", errors.New("gemini response contains no candidates")
	}
	candidate := envelope.Candidates[0]
	if candidate.Content == nil || len(candidate.Content.Parts) == 0 || strings.TrimSpace(candidate.Content.Parts[0].Text) == "" {
		if candidate.FinishReason != "" {
			return "", fmt.Errorf("gemini response is missing text (finishReason=%s)", candidate.FinishReason)
		}
		return "", errors.New("gemini response is missing candidate text")
	}
	return candidate.Content.Parts[0].Text, nil
}

type geminiRequest struct {
	SystemInstruction *geminiContent         `json:"systemInstruction,omitempty"`
	Contents          []geminiContent        `json:"contents"`
	GenerationConfig  geminiGenerationConfig `json:"generationConfig"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiGenerationConfig struct {
	Temperature      *float64        `json:"temperature,omitempty"`
	MaxOutputTokens  int             `json:"maxOutputTokens,omitempty"`
	ResponseMimeType string          `json:"responseMimeType"`
	ResponseSchema   json.RawMessage `json:"responseSchema,omitempty"`
}

type geminiResponse struct {
	Candidates []geminiCandidate `json:"candidates"`
}

type geminiCandidate struct {
	Content      *geminiContent `json:"content"`
	FinishReason string         `json:"finishReason,omitempty"`
}
