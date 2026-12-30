package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Chain-Risk/chainrisk-lens/internal/agent"
	"github.com/Chain-Risk/chainrisk-lens/internal/auth"
	"github.com/Chain-Risk/chainrisk-lens/internal/sanitize"
)

const (
	setupHTTPTimeout = 2 * time.Second
	setupMaxBody     = 1 << 20
)

type setupProbes struct {
	goos       string
	goarch     string
	lookupExec func(string) (string, error)
	getenv     func(string) string
	readFile   func(string) ([]byte, error)
	httpClient *http.Client
}

type setupStatus struct {
	goos               string
	goarch             string
	wsl                string
	ollamaURL          string
	remote             bool
	configurationError string
	executable         string
	api                string
	model              string
	modelPullCommand   string
}

type ollamaTagsResponse struct {
	Models json.RawMessage `json:"models"`
}

type ollamaTag struct {
	Name  string `json:"name"`
	Model string `json:"model"`
}

func defaultSetupHTTPClient() *http.Client {
	return &http.Client{
		Timeout: setupHTTPTimeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func defaultSetupProbes() setupProbes {
	return setupProbes{
		goos:       runtime.GOOS,
		goarch:     runtime.GOARCH,
		lookupExec: exec.LookPath,
		getenv:     os.Getenv,
		readFile:   os.ReadFile,
		httpClient: defaultSetupHTTPClient(),
	}
}

func runSetup(args []string, output io.Writer, config agent.OllamaConfig, probes setupProbes) error {
	if len(args) == 0 {
		status := detectSetupStatus(config, probes)
		if _, err := io.WriteString(output, formatSetupStatus(status)); err != nil {
			return fmt.Errorf("write setup status: %w", err)
		}
		return nil
	}

	opts, err := parseSetupArgs(args, config)
	if err != nil {
		return err
	}
	if opts.Provider == agent.ProviderOllama {
		status := detectSetupStatus(agent.OllamaConfig{
			BaseURL: opts.BaseURL,
			Model:   opts.Model,
		}, probes)
		if _, err := io.WriteString(output, formatSetupStatus(status)); err != nil {
			return fmt.Errorf("write setup status: %w", err)
		}
		return nil
	}

	status := detectProviderSetupStatus(opts, probes)
	if _, err := io.WriteString(output, formatProviderSetupStatus(status)); err != nil {
		return fmt.Errorf("write setup status: %w", err)
	}
	return nil
}

func parseSetupArgs(args []string, ollamaDefault agent.OllamaConfig) (agent.ProviderConfig, error) {
	cfg := agent.ProviderConfig{Provider: agent.ProviderOllama}
	seen := make(map[string]bool)
	ollamaURLSet := false
	apiURLSet := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			return agent.ProviderConfig{}, errShowHelp
		case arg == "--api-key" || strings.HasPrefix(arg, "--api-key="):
			return agent.ProviderConfig{}, errors.New("--api-key is not supported; pass credentials via environment variables and --api-key-env")
		case arg == "--provider" || strings.HasPrefix(arg, "--provider="):
			p := seen["provider"]
			val, ni, err := parseFlagValue(args, i, "--provider", &p, "--provider requires a provider name")
			if err != nil {
				return agent.ProviderConfig{}, err
			}
			seen["provider"] = true
			if strings.TrimSpace(val) == "" {
				return agent.ProviderConfig{}, errors.New("--provider requires a non-empty provider name")
			}
			cfg.Provider = strings.TrimSpace(val)
			i = ni
		case arg == "--model" || strings.HasPrefix(arg, "--model="):
			p := seen["model"]
			val, ni, err := parseFlagValue(args, i, "--model", &p, "--model requires a non-empty model name")
			if err != nil {
				return agent.ProviderConfig{}, err
			}
			seen["model"] = true
			if strings.TrimSpace(val) == "" {
				return agent.ProviderConfig{}, errors.New("--model requires a non-empty model name")
			}
			cfg.Model = strings.TrimSpace(val)
			i = ni
		case arg == "--api-url" || strings.HasPrefix(arg, "--api-url="):
			p := seen["api-url"]
			val, ni, err := parseFlagValue(args, i, "--api-url", &p, "--api-url requires a non-empty URL")
			if err != nil {
				return agent.ProviderConfig{}, err
			}
			seen["api-url"] = true
			if strings.TrimSpace(val) == "" {
				return agent.ProviderConfig{}, errors.New("--api-url requires a non-empty URL")
			}
			apiURLSet = true
			cfg.BaseURL = strings.TrimSpace(val)
			i = ni
		case arg == "--ollama-url" || strings.HasPrefix(arg, "--ollama-url="):
			p := seen["ollama-url"]
			val, ni, err := parseFlagValue(args, i, "--ollama-url", &p, "--ollama-url requires a non-empty URL")
			if err != nil {
				return agent.ProviderConfig{}, err
			}
			seen["ollama-url"] = true
			if strings.TrimSpace(val) == "" {
				return agent.ProviderConfig{}, errors.New("--ollama-url requires a non-empty URL")
			}
			ollamaURLSet = true
			cfg.BaseURL = strings.TrimSpace(val)
			i = ni
		case arg == "--api-key-env" || strings.HasPrefix(arg, "--api-key-env="):
			p := seen["api-key-env"]
			val, ni, err := parseFlagValue(args, i, "--api-key-env", &p, "--api-key-env requires an environment variable name")
			if err != nil {
				return agent.ProviderConfig{}, err
			}
			seen["api-key-env"] = true
			if strings.TrimSpace(val) == "" {
				return agent.ProviderConfig{}, errors.New("--api-key-env requires a non-empty environment variable name")
			}
			cfg.APIKeyEnv = strings.TrimSpace(val)
			i = ni
		default:
			return agent.ProviderConfig{}, errors.New("usage: chainrisk-lens setup [--provider <name>] [--model <tag>] [--api-url <url>] [--api-key-env <VAR>]")
		}
	}

	if apiURLSet && ollamaURLSet {
		return agent.ProviderConfig{}, errors.New("specify only one of --api-url or --ollama-url")
	}

	resolved, _, err := agent.ResolveProviderConfig(cfg)
	if err != nil {
		return agent.ProviderConfig{}, err
	}
	if ollamaURLSet && resolved.Provider != agent.ProviderOllama {
		return agent.ProviderConfig{}, fmt.Errorf("--ollama-url is only valid with --provider ollama; use --api-url for %s", resolved.Provider)
	}
	if resolved.Provider == agent.ProviderOllama {
		if !apiURLSet && !ollamaURLSet {
			resolved.BaseURL = ollamaDefault.BaseURL
		}
		if !seen["model"] {
			resolved.Model = ollamaDefault.Model
		}
	}
	return resolved, nil
}

type providerSetupStatus struct {
	goos         string
	goarch       string
	wsl          string
	provider     string
	endpoint     string
	model        string
	remote       bool
	apiKeyEnv    string
	apiKeyStatus string
	storedStatus string
	loginURL     string
	requiresKey  bool
}

func detectProviderSetupStatus(cfg agent.ProviderConfig, probes setupProbes) providerSetupStatus {
	if probes.goos == "" {
		probes.goos = runtime.GOOS
	}
	if probes.goarch == "" {
		probes.goarch = runtime.GOARCH
	}
	if probes.getenv == nil {
		probes.getenv = os.Getenv
	}
	if probes.readFile == nil {
		probes.readFile = os.ReadFile
	}

	resolved, spec, _ := agent.ResolveProviderConfig(cfg)
	status := providerSetupStatus{
		goos:        probes.goos,
		goarch:      probes.goarch,
		provider:    resolved.Provider,
		endpoint:    resolved.BaseURL,
		model:       resolved.Model,
		remote:      spec.CloudByDefault || agent.IsRemoteEndpoint(resolved.BaseURL),
		apiKeyEnv:   resolved.APIKeyEnv,
		loginURL:    spec.LoginURL,
		requiresKey: spec.RequiresKey,
	}
	if probes.goos == "linux" {
		status.wsl = detectWSL(probes.getenv, probes.readFile)
	} else {
		status.wsl = "not applicable"
	}

	if resolved.APIKeyEnv == "" {
		status.apiKeyStatus = "not configured"
	} else if strings.TrimSpace(probes.getenv(resolved.APIKeyEnv)) != "" {
		status.apiKeyStatus = "set"
	} else {
		status.apiKeyStatus = "missing"
	}
	status.storedStatus = "missing"
	if store, err := auth.DefaultStore(); err == nil {
		if _, getErr := store.Get(resolved.Provider); getErr == nil {
			status.storedStatus = "present (0600)"
		} else if !errors.Is(getErr, auth.ErrNotFound) {
			status.storedStatus = "error (" + getErr.Error() + ")"
		}
	}
	return status
}

func formatProviderSetupStatus(status providerSetupStatus) string {
	var report strings.Builder
	fmt.Fprintln(&report, "ChainRisk Lens Setup Status")
	fmt.Fprintf(&report, "OS: %s\n", status.goos)
	fmt.Fprintf(&report, "CPU architecture: %s\n", status.goarch)
	fmt.Fprintf(&report, "WSL: %s\n", status.wsl)
	fmt.Fprintln(&report, "Core analysis: ready (no AI provider, model, or network required)")
	fmt.Fprintln(&report, "AI investigation: optional")
	fmt.Fprintf(&report, "Provider: %s\n", sanitize.Terminal(status.provider))
	if status.endpoint != "" {
		endpointType := "local"
		if status.remote {
			endpointType = "remote (requires --allow-remote)"
		}
		fmt.Fprintf(&report, "Endpoint: %s (%s)\n", sanitize.Terminal(status.endpoint), endpointType)
	} else {
		fmt.Fprintln(&report, "Endpoint: missing (set --api-url)")
	}
	if status.model != "" {
		fmt.Fprintf(&report, "Configured model: %s\n", sanitize.Terminal(status.model))
	} else {
		fmt.Fprintln(&report, "Configured model: missing (set --model)")
	}
	if status.apiKeyEnv != "" {
		fmt.Fprintf(&report, "API key env (%s): %s\n", sanitize.Terminal(status.apiKeyEnv), status.apiKeyStatus)
	} else if !status.requiresKey {
		fmt.Fprintln(&report, "API key: optional")
	}
	fmt.Fprintf(&report, "Stored credential: %s\n", sanitize.Terminal(status.storedStatus))
	if status.requiresKey && status.apiKeyStatus != "set" && status.storedStatus != "present (0600)" {
		fmt.Fprintf(&report, "To authenticate, run: chainrisk-lens auth login --provider %s\n", sanitize.Terminal(status.provider))
		if status.loginURL != "" {
			fmt.Fprintf(&report, "Account portal: %s\n", sanitize.Terminal(status.loginURL))
		}
	}
	fmt.Fprintln(&report, "Remote probe: skipped (read-only setup does not call paid APIs)")
	return report.String()
}

func detectSetupStatus(config agent.OllamaConfig, probes setupProbes) setupStatus {
	if probes.goos == "" {
		probes.goos = runtime.GOOS
	}
	if probes.goarch == "" {
		probes.goarch = runtime.GOARCH
	}
	if probes.lookupExec == nil {
		probes.lookupExec = exec.LookPath
	}
	if probes.getenv == nil {
		probes.getenv = os.Getenv
	}
	if probes.readFile == nil {
		probes.readFile = os.ReadFile
	}
	if probes.httpClient == nil {
		probes.httpClient = defaultSetupHTTPClient()
	}

	status := setupStatus{
		goos:   probes.goos,
		goarch: probes.goarch,
	}
	if probes.goos == "linux" {
		status.wsl = detectWSL(probes.getenv, probes.readFile)
	} else {
		status.wsl = "not applicable"
	}

	if config.BaseURL == "" {
		config.BaseURL = defaultOllamaBaseURL
	}
	if strings.TrimSpace(config.Model) == "" {
		status.configurationError = "configured Ollama model is empty"
		status.executable = "not checked (invalid configuration)"
		status.api = "not checked (invalid configuration)"
		status.model = "not checked (invalid configuration)"
		return status
	}

	if _, err := agent.NewOllamaModel(config); err != nil {
		status.configurationError = err.Error()
		status.executable = "not checked (invalid configuration)"
		status.api = "not checked (invalid configuration)"
		status.model = "not checked (invalid configuration)"
		return status
	}

	parsedURL, _ := url.Parse(config.BaseURL)
	status.ollamaURL = config.BaseURL
	status.remote = !isLoopbackHost(parsedURL.Hostname())
	configuredModel := strings.TrimSpace(config.Model)
	status.modelPullCommand = "ollama pull " + configuredModel

	if status.remote {
		status.executable = "not required (remote endpoint)"
	} else if path, err := probes.lookupExec("ollama"); err != nil {
		status.executable = "not found"
	} else {
		status.executable = "available (" + path + ")"
	}

	endpoint := strings.TrimRight(config.BaseURL, "/") + "/api/tags"
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		status.api = "unavailable (invalid request URL)"
		status.model = "unknown (API unavailable)"
		return status
	}
	response, err := probes.httpClient.Do(request)
	if err != nil {
		status.api = "unavailable (" + err.Error() + ")"
		status.model = "unknown (API unavailable)"
		return status
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		status.api = fmt.Sprintf("unavailable (HTTP %d)", response.StatusCode)
		status.model = "unknown (API unavailable)"
		return status
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, setupMaxBody+1))
	if err != nil || len(body) > setupMaxBody {
		status.api = "unavailable (invalid response body)"
		status.model = "unknown (API unavailable)"
		return status
	}
	var tags ollamaTagsResponse
	if err := json.Unmarshal(body, &tags); err != nil {
		status.api = "unavailable (malformed response)"
		status.model = "unknown (API unavailable)"
		return status
	}
	if len(tags.Models) == 0 {
		status.api = "unavailable (response is missing models)"
		status.model = "unknown (API unavailable)"
		return status
	}
	var models []ollamaTag
	if err := json.Unmarshal(tags.Models, &models); err != nil || models == nil {
		status.api = "unavailable (malformed models list)"
		status.model = "unknown (API unavailable)"
		return status
	}

	status.api = "available"
	for _, model := range models {
		if model.Name == configuredModel || model.Model == configuredModel {
			status.model = "available"
			return status
		}
	}
	status.model = "missing"
	return status
}

func detectWSL(getenv func(string) string, readFile func(string) ([]byte, error)) string {
	if getenv("WSL_INTEROP") != "" || getenv("WSL_DISTRO_NAME") != "" {
		return "yes"
	}
	data, err := readFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	kernel := strings.ToLower(string(data))
	if strings.Contains(kernel, "microsoft") || strings.Contains(kernel, "wsl") {
		return "yes"
	}
	return "no"
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func formatSetupStatus(status setupStatus) string {
	var report strings.Builder
	fmt.Fprintln(&report, "ChainRisk Lens Setup Status")
	fmt.Fprintf(&report, "OS: %s\n", status.goos)
	fmt.Fprintf(&report, "CPU architecture: %s\n", status.goarch)
	fmt.Fprintf(&report, "WSL: %s\n", status.wsl)
	fmt.Fprintln(&report, "Core analysis: ready (no Ollama, model, or network required)")
	fmt.Fprintln(&report, "AI investigation: optional")

	if status.configurationError != "" {
		fmt.Fprintf(&report, "Ollama configuration: invalid (%s)\n", sanitize.Terminal(status.configurationError))
		fmt.Fprintf(&report, "Ollama executable: %s\n", sanitize.Terminal(status.executable))
		fmt.Fprintf(&report, "Ollama API: %s\n", sanitize.Terminal(status.api))
		fmt.Fprintf(&report, "Configured model: %s\n", sanitize.Terminal(status.model))
		return report.String()
	}

	endpointType := "local"
	if status.remote {
		endpointType = "remote"
	}
	fmt.Fprintf(&report, "Ollama endpoint: %s (%s)\n", sanitize.Terminal(status.ollamaURL), endpointType)
	fmt.Fprintf(&report, "Ollama executable: %s\n", sanitize.Terminal(status.executable))
	fmt.Fprintf(&report, "Ollama API: %s\n", sanitize.Terminal(status.api))
	fmt.Fprintf(&report, "Configured model: %s\n", sanitize.Terminal(status.model))
	if status.model == "missing" {
		if status.remote {
			fmt.Fprintf(&report, "To add it on the Ollama host, run manually: %s\n", sanitize.Terminal(status.modelPullCommand))
		} else {
			fmt.Fprintf(&report, "To add it, run manually: %s\n", sanitize.Terminal(status.modelPullCommand))
		}
	}
	return report.String()
}
