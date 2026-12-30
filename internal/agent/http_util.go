package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultProviderTimeout = 2 * time.Minute
	defaultMaxOutputTokens = 1024
	maxProviderResponse    = 4 << 20
	maxProviderErrorBody   = 4 << 10
)

// investigationSchemaJSON is the canonical closed JSON Schema for structured
// investigation results across providers that support standard JSON Schema.
const investigationSchemaJSON = `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "statement": {"type": "string"},
          "evidence": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "bomRefs": {"type": "array", "items": {"type": "string"}}
              },
              "required": ["bomRefs"],
              "additionalProperties": false
            }
          }
        },
        "required": ["statement", "evidence"],
        "additionalProperties": false
      }
    },
    "uncertainty": {"type": "array", "items": {"type": "string"}},
    "nextSteps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "findings", "uncertainty", "nextSteps"],
  "additionalProperties": false
}`

// investigationVulnSchemaJSON extends investigationSchemaJSON with required
// cveIds arrays when grounded vulnerability evidence is supplied.
const investigationVulnSchemaJSON = `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "statement": {"type": "string"},
          "evidence": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "bomRefs": {"type": "array", "items": {"type": "string"}},
                "cveIds": {"type": "array", "items": {"type": "string"}}
              },
              "required": ["bomRefs", "cveIds"],
              "additionalProperties": false
            }
          }
        },
        "required": ["statement", "evidence"],
        "additionalProperties": false
      }
    },
    "uncertainty": {"type": "array", "items": {"type": "string"}},
    "nextSteps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "findings", "uncertainty", "nextSteps"],
  "additionalProperties": false
}`

// geminiInvestigationSchemaJSON omits additionalProperties for broad
// compatibility with Gemini's OpenAPI-subset responseSchema validator.
// Strict unknown-field rejection is still enforced by decodeResult.
const geminiInvestigationSchemaJSON = `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "statement": {"type": "string"},
          "evidence": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "bomRefs": {"type": "array", "items": {"type": "string"}}
              },
              "required": ["bomRefs"]
            }
          }
        },
        "required": ["statement", "evidence"]
      }
    },
    "uncertainty": {"type": "array", "items": {"type": "string"}},
    "nextSteps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "findings", "uncertainty", "nextSteps"]
}`

func newHardenedHTTPClient(timeout time.Duration, disableProxy bool) *http.Client {
	transport := &http.Transport{
		Proxy: nil,
	}
	if !disableProxy {
		transport.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateEndpointURL(rawURL string, allowPath bool, allowHTTPNonLoopback bool, label string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("parse %s base URL: %w", label, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Opaque != "" || parsed.Host == "" {
		return nil, fmt.Errorf("%s base URL must be an absolute http or https URL", label)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("%s base URL must not contain credentials, query, or fragment", label)
	}
	if !allowPath && parsed.Path != "" && parsed.Path != "/" {
		return nil, fmt.Errorf("%s base URL must not contain a path", label)
	}
	if parsed.Scheme == "http" && !allowHTTPNonLoopback && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("%s base URL must use https for non-loopback hosts", label)
	}
	return parsed, nil
}

func postJSON(ctx context.Context, client *http.Client, endpoint string, headers map[string]string, payload any, label string) ([]byte, error) {
	requestBody, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal %s request: %w", label, err)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(requestBody))
	if err != nil {
		return nil, fmt.Errorf("construct %s request: %w", label, err)
	}
	request.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		if v != "" {
			request.Header.Set(k, v)
		}
	}

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("send %s request: %w", label, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		body, readErr := io.ReadAll(io.LimitReader(response.Body, maxProviderErrorBody))
		if readErr != nil {
			return nil, fmt.Errorf("%s returned %s (read error body: %w)", label, response.Status, readErr)
		}
		return nil, fmt.Errorf("%s returned %s: %s", label, response.Status, strings.TrimSpace(string(body)))
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxProviderResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", label, err)
	}
	if len(body) > maxProviderResponse {
		return nil, fmt.Errorf("%s response exceeds %d bytes", label, maxProviderResponse)
	}
	return body, nil
}

func resolveTimeout(timeout, fallback time.Duration) (time.Duration, error) {
	if timeout == 0 {
		return fallback, nil
	}
	if timeout < 0 {
		return 0, errors.New("timeout must be positive")
	}
	return timeout, nil
}

func resolveMaxTokens(reqMax, cfgMax int) int {
	if reqMax > 0 {
		return reqMax
	}
	if cfgMax > 0 {
		return cfgMax
	}
	return defaultMaxOutputTokens
}

func promptPartsFromLegacy(prompt string) PromptRequest {
	return PromptRequest{
		User:        prompt,
		Schema:      json.RawMessage(investigationSchemaJSON),
		Temperature: 0,
	}
}
