package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Chain-Risk/chainrisk-lens/internal/agent"
	"github.com/Chain-Risk/chainrisk-lens/internal/auth"
	"github.com/Chain-Risk/chainrisk-lens/internal/sanitize"
)

const maxStdinSecretBytes = 4096

type authDeps struct {
	store         *auth.Store
	getenv        func(string) string
	stdin         *os.File
	stderr        io.Writer
	isInteractive func() bool
	readSecret    func(prompt string) (string, error)
	readLine      func(prompt string) (string, error)
}

func defaultAuthDeps() authDeps {
	store, _ := auth.DefaultStore()
	return authDeps{
		store:  store,
		getenv: os.Getenv,
		stdin:  os.Stdin,
		stderr: os.Stderr,
		isInteractive: func() bool {
			return auth.IsTTY(os.Stdin) && auth.IsTTY(os.Stderr)
		},
		readSecret: func(prompt string) (string, error) {
			return auth.ReadSecret(os.Stdin, os.Stderr, prompt)
		},
		readLine: func(prompt string) (string, error) {
			_, _ = io.WriteString(os.Stderr, prompt)
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			return strings.TrimSpace(line), nil
		},
	}
}

func runAuth(args []string, stdin io.Reader, output, errOutput io.Writer, deps authDeps) error {
	if deps.getenv == nil {
		deps.getenv = os.Getenv
	}
	if deps.store == nil {
		s, err := auth.DefaultStore()
		if err != nil {
			return err
		}
		deps.store = s
	}
	if deps.stderr == nil {
		deps.stderr = errOutput
	}
	if len(args) == 0 {
		return usageErrorf("usage: chainrisk-lens auth <login|status|logout> [options]")
	}
	switch args[0] {
	case "-h", "--help":
		return errShowHelp
	case "login":
		return runAuthLogin(args[1:], stdin, output, deps)
	case "status":
		return runAuthStatus(args[1:], output, deps)
	case "logout":
		return runAuthLogout(args[1:], output, deps)
	default:
		return usageErrorf("unknown auth subcommand %q (expected login, status, or logout)", args[0])
	}
}

func runAuthLogin(args []string, stdin io.Reader, output io.Writer, deps authDeps) error {
	var (
		provider   string
		fromStdin  bool
		seenProv   bool
		seenMethod bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			return errShowHelp
		case arg == "--api-key" || strings.HasPrefix(arg, "--api-key="):
			return usageErrorf("--api-key is not supported; enter credentials securely via hidden prompt or --from-stdin")
		case arg == "--from-stdin":
			if seenMethod {
				return usageErrorf("--from-stdin may only be specified once")
			}
			seenMethod = true
			fromStdin = true
		case arg == "--provider" || strings.HasPrefix(arg, "--provider="):
			val, ni, err := parseFlagValue(args, i, "--provider", &seenProv, "--provider requires a provider name")
			if err != nil {
				return err
			}
			provider = strings.TrimSpace(val)
			i = ni
		default:
			return usageErrorf("unknown auth login option %q", arg)
		}
	}
	if !seenProv || provider == "" {
		return usageErrorf("usage: chainrisk-lens auth login --provider <claude|gpt|grok|gemini|openai-compat> [--from-stdin]")
	}

	spec, err := agent.LookupProviderSpec(provider)
	if err != nil {
		return usageErrorf("%s", err.Error())
	}
	canonical := spec.ID
	if canonical == agent.ProviderOllama {
		_, err = fmt.Fprintln(output, "Local provider 'ollama' does not require account login or credentials.")
		return err
	}

	var secret string
	if fromStdin {
		secret, err = readBoundedSecret(stdin)
		if err != nil {
			return fmt.Errorf("read credential from stdin: %w", err)
		}
	} else {
		if deps.isInteractive == nil || !deps.isInteractive() {
			return fmt.Errorf("interactive login requires a terminal; run in a TTY, use --from-stdin, or set %s", spec.DefaultKeyEnv)
		}
		if spec.LoginURL != "" {
			_, _ = fmt.Fprintf(deps.stderr, "Sign in to your %s account and create an API key at: %s\n", canonical, spec.LoginURL)
		}
		secret, err = deps.readSecret(fmt.Sprintf("Enter your %s API key (input hidden): ", canonical))
		if err != nil {
			return fmt.Errorf("read %s credential: %w", canonical, err)
		}
	}

	if err = deps.store.Set(canonical, secret); err != nil {
		return fmt.Errorf("save %s credential: %w", canonical, err)
	}
	_, err = fmt.Fprintf(output, "Saved %s credentials securely at %s (mode 0600).\n", sanitize.Terminal(canonical), sanitize.Terminal(deps.store.Path()))
	return err
}

func runAuthStatus(args []string, output io.Writer, deps authDeps) error {
	if len(args) > 0 {
		if args[0] == "-h" || args[0] == "--help" {
			return errShowHelp
		}
		return usageErrorf("unexpected argument %q", args[0])
	}

	storedList, storeErr := deps.store.ListProviders()
	storedSet := make(map[string]bool, len(storedList))
	for _, id := range storedList {
		storedSet[id] = true
	}

	var b strings.Builder
	fmt.Fprintln(&b, "ChainRisk Lens AI Provider Auth Status")
	fmt.Fprintf(&b, "Credential store: %s\n", sanitize.Terminal(deps.store.Path()))
	if storeErr != nil {
		fmt.Fprintf(&b, "Store warning: %s\n", sanitize.Terminal(storeErr.Error()))
	}
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "Local (no login required):")
	fmt.Fprintln(&b, "  ollama (local)       free / local fine-tuned model")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "Account-backed providers:")
	for _, id := range []string{agent.ProviderOpenAI, agent.ProviderGrok, agent.ProviderClaude, agent.ProviderGemini} {
		spec, _ := agent.LookupProviderSpec(id)
		envState := "missing"
		if strings.TrimSpace(deps.getenv(spec.DefaultKeyEnv)) != "" {
			envState = "set"
		}
		storedState := "missing"
		if storedSet[id] {
			storedState = "present (0600)"
		}
		fmt.Fprintf(&b, "  %-18s env %s: %-7s  stored: %s\n", id, spec.DefaultKeyEnv, envState, storedState)
	}
	if storedSet[agent.ProviderOpenAICompat] {
		fmt.Fprintf(&b, "  %-18s stored: present (0600)\n", agent.ProviderOpenAICompat)
	}
	_, err := io.WriteString(output, b.String())
	return err
}

func runAuthLogout(args []string, output io.Writer, deps authDeps) error {
	var (
		provider string
		seenProv bool
		all      bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			return errShowHelp
		case arg == "--all":
			all = true
		case arg == "--provider" || strings.HasPrefix(arg, "--provider="):
			val, ni, err := parseFlagValue(args, i, "--provider", &seenProv, "--provider requires a provider name")
			if err != nil {
				return err
			}
			provider = strings.TrimSpace(val)
			i = ni
		default:
			return usageErrorf("unknown auth logout option %q", arg)
		}
	}
	if all && seenProv {
		return usageErrorf("specify either --provider or --all, not both")
	}
	if !all && !seenProv {
		return usageErrorf("usage: chainrisk-lens auth logout --provider <name> | --all")
	}
	if all {
		if err := deps.store.DeleteAll(); err != nil {
			return err
		}
		_, err := fmt.Fprintln(output, "Removed all stored provider credentials.")
		return err
	}

	spec, err := agent.LookupProviderSpec(provider)
	if err != nil {
		return usageErrorf("%s", err.Error())
	}
	canonical := spec.ID
	if err = deps.store.Delete(canonical); err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "Removed stored credentials for %s.\n", sanitize.Terminal(canonical))
	return err
}

func readBoundedSecret(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("stdin is nil")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxStdinSecretBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxStdinSecretBytes {
		return "", fmt.Errorf("credential exceeds max %d bytes", maxStdinSecretBytes)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", errors.New("credential must not be empty")
	}
	if strings.ContainsAny(secret, "\r\n\x00") {
		return "", errors.New("credential must be a single line without NUL bytes")
	}
	return secret, nil
}

// resolveProviderModel builds the configured agent.Model using the precedence:
// 1. Environment variable (cfg.APIKeyEnv)
// 2. Secure 0600 local credential store
// 3. Interactive hidden login prompt (TTY only, never for ollama/local)
// Secrets are injected via an in-memory closure and never written via os.Setenv.
func resolveProviderModel(cfg agent.ProviderConfig, deps authDeps) (agent.Model, error) {
	if deps.getenv == nil {
		deps.getenv = os.Getenv
	}
	resolved, spec, err := agent.ResolveProviderConfig(cfg)
	if err != nil {
		return nil, err
	}

	// Local Ollama never requires login or credentials.
	if resolved.Provider == agent.ProviderOllama {
		return agent.NewModel(resolved, deps.getenv)
	}

	// Enforce --allow-remote before asking for credentials or reading the store.
	if (spec.CloudByDefault || resolved.Provider == agent.ProviderOpenAICompat) && agent.IsRemoteEndpoint(resolved.BaseURL) && !resolved.AllowRemote {
		return nil, fmt.Errorf("remote provider %q (%s) requires --allow-remote to send SBOM evidence off this machine", resolved.Provider, resolved.BaseURL)
	}

	// Loopback openai-compat (e.g. local fine-tuned vLLM/llama.cpp) needs no login
	// unless the user explicitly configured an API key env var.
	if resolved.Provider == agent.ProviderOpenAICompat && !agent.IsRemoteEndpoint(resolved.BaseURL) && resolved.APIKeyEnv == "" {
		return agent.NewModel(resolved, deps.getenv)
	}

	lookup := deps.getenv
	envKey := resolved.APIKeyEnv
	secret := ""
	if envKey != "" {
		secret = strings.TrimSpace(deps.getenv(envKey))
	}
	if secret == "" && deps.store != nil {
		if stored, storeErr := deps.store.Get(resolved.Provider); storeErr == nil {
			secret = stored
		} else if !errors.Is(storeErr, auth.ErrNotFound) && spec.RequiresKey {
			return nil, fmt.Errorf("load %s credential: %w", resolved.Provider, storeErr)
		}
	}

	if secret == "" && spec.RequiresKey {
		if deps.isInteractive == nil || !deps.isInteractive() || deps.readSecret == nil {
			return nil, fmt.Errorf("provider %q requires authentication: run 'chainrisk-lens auth login --provider %s' or set %s", resolved.Provider, resolved.Provider, envKey)
		}
		if spec.LoginURL != "" {
			_, _ = fmt.Fprintf(deps.stderr, "Authentication required for %q. Sign in to your account and create an API key at: %s\n", resolved.Provider, spec.LoginURL)
		}
		prompted, promptErr := deps.readSecret(fmt.Sprintf("Enter your %s API key (input hidden): ", resolved.Provider))
		if promptErr != nil {
			return nil, fmt.Errorf("authenticate %s: %w", resolved.Provider, promptErr)
		}
		secret = prompted
		if deps.store != nil && deps.readLine != nil {
			if answer, ansErr := deps.readLine("Save credentials securely for future runs (mode 0600)? [y/N]: "); ansErr == nil {
				switch strings.ToLower(strings.TrimSpace(answer)) {
				case "y", "yes":
					if saveErr := deps.store.Set(resolved.Provider, secret); saveErr != nil {
						_, _ = fmt.Fprintf(deps.stderr, "Warning: could not save credential (%s); continuing for this session only.\n", sanitize.Terminal(saveErr.Error()))
					} else {
						_, _ = fmt.Fprintf(deps.stderr, "Saved %s credentials securely at %s (mode 0600).\n", resolved.Provider, sanitize.Terminal(deps.store.Path()))
					}
				}
			}
		}
	}

	if secret != "" {
		if envKey == "" {
			envKey = "CHAINRISK_LENS_STORED_KEY"
			resolved.APIKeyEnv = envKey
		}
		captured := secret
		lookup = func(k string) string {
			if k == envKey {
				return captured
			}
			return deps.getenv(k)
		}
	}

	return agent.NewModel(resolved, lookup)
}
