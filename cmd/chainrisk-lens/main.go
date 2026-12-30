package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"

	"github.com/Chain-Risk/chainrisk-lens/internal/agent"
	"github.com/Chain-Risk/chainrisk-lens/internal/analysis"
	"github.com/Chain-Risk/chainrisk-lens/internal/graph"
	"github.com/Chain-Risk/chainrisk-lens/internal/investigation"
	"github.com/Chain-Risk/chainrisk-lens/internal/safeout"
	"github.com/Chain-Risk/chainrisk-lens/internal/sanitize"
	"github.com/Chain-Risk/chainrisk-lens/internal/sbom"
)

// Build metadata injected via -ldflags at release time.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Process exit codes aligned with chainrisk CLI.
const (
	ExitOK            = 0 // Success
	ExitError         = 1 // Runtime, parse, or analysis error
	ExitUsage         = 2 // Invalid CLI usage or flags
	ExitPolicyFailed  = 3 // Policy threshold failed (--fail-on-impact >= N)
	ExitLimitExceeded = 4 // Configured resource limit exceeded
)

var (
	errUsage        = errors.New("invalid CLI usage")
	errPolicyFailed = errors.New("policy check failed")
	errShowHelp     = errors.New("help requested")
)

const (
	schemaVersion        = "v1"
	formatHuman          = "human"
	formatJSON           = "json"
	formatMarkdown       = "markdown"
	defaultOllamaBaseURL = "http://localhost:11434"
	defaultOllamaModel   = "gemma4:e2b"
)

func usageErrorf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, args...))
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := executeWithProviderInput(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, defaultProviderInvestigatorFactory)
	stop()
	if err != nil {
		os.Exit(exitCodeForError(err))
	}
}

func exitCodeForError(err error) int {
	switch {
	case err == nil, errors.Is(err, errShowHelp):
		return ExitOK
	case errors.Is(err, errUsage):
		return ExitUsage
	case errors.Is(err, errPolicyFailed):
		return ExitPolicyFailed
	case errors.Is(err, sbom.ErrLimitExceeded):
		return ExitLimitExceeded
	default:
		return ExitError
	}
}

func isColorDisabled(flagNoColor bool) bool {
	if flagNoColor {
		return true
	}
	val, ok := os.LookupEnv("NO_COLOR")
	return ok && val != ""
}

func run(args []string, output io.Writer) error {
	return runWithInvestigatorFactory(context.Background(), args, output, defaultInvestigatorFactory)
}

func defaultOllamaConfig() agent.OllamaConfig {
	return agent.OllamaConfig{BaseURL: defaultOllamaBaseURL, Model: defaultOllamaModel}
}

type (
	investigatorFactory         func(agent.OllamaConfig) (investigation.Investigator, error)
	providerInvestigatorFactory func(primary agent.ProviderConfig, fallback *agent.ProviderConfig) (investigation.Investigator, error)
)

func adaptLegacyFactory(factory investigatorFactory) providerInvestigatorFactory {
	if factory == nil {
		return nil
	}
	return func(primary agent.ProviderConfig, _ *agent.ProviderConfig) (investigation.Investigator, error) {
		return factory(agent.OllamaConfig{
			BaseURL:   primary.BaseURL,
			Model:     primary.Model,
			Timeout:   primary.Timeout,
			MaxTokens: primary.MaxTokens,
		})
	}
}

func execute(ctx context.Context, args []string, output, errorOutput io.Writer, factory investigatorFactory) error {
	return executeWithInput(ctx, args, os.Stdin, output, errorOutput, factory)
}

func executeWithInput(ctx context.Context, args []string, stdin io.Reader, output, errorOutput io.Writer, factory investigatorFactory) error {
	return executeWithProviderInput(ctx, args, stdin, output, errorOutput, adaptLegacyFactory(factory))
}

func executeWithProviderInput(ctx context.Context, args []string, stdin io.Reader, output, errorOutput io.Writer, factory providerInvestigatorFactory) error {
	err := runWithProviderIO(ctx, args, stdin, output, errorOutput, factory, defaultOllamaConfig(), defaultSetupProbes())
	if err != nil {
		if errors.Is(err, errShowHelp) {
			writeHelp(errorOutput)
			return nil
		}
		_, _ = fmt.Fprintln(errorOutput, "chainrisk-lens:", sanitize.Terminal(err.Error()))
	}
	return err
}

func runWithInvestigatorFactory(ctx context.Context, args []string, output io.Writer, factory investigatorFactory) error {
	return runWithSetupDependencies(ctx, args, output, factory, defaultOllamaConfig(), defaultSetupProbes())
}

func runWithProviderFactory(ctx context.Context, args []string, output io.Writer, factory providerInvestigatorFactory) error {
	return runWithProviderIO(ctx, args, strings.NewReader(""), output, io.Discard, factory, defaultOllamaConfig(), defaultSetupProbes())
}

func runWithSetupDependencies(ctx context.Context, args []string, output io.Writer, factory investigatorFactory, config agent.OllamaConfig, probes setupProbes) error {
	return runWithIO(ctx, args, strings.NewReader(""), output, io.Discard, factory, config, probes)
}

func runWithIO(ctx context.Context, args []string, stdin io.Reader, output, errorOutput io.Writer, factory investigatorFactory, config agent.OllamaConfig, probes setupProbes) error {
	return runWithProviderIO(ctx, args, stdin, output, errorOutput, adaptLegacyFactory(factory), config, probes)
}

func runWithProviderIO(ctx context.Context, args []string, stdin io.Reader, output, errorOutput io.Writer, factory providerInvestigatorFactory, config agent.OllamaConfig, probes setupProbes) error {
	_ = errorOutput
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "help":
			return errShowHelp
		case "version":
			if len(args) > 1 && (args[1] == "-h" || args[1] == "--help") {
				return errShowHelp
			}
			for _, a := range args[1:] {
				if a == "--no-color" {
					_ = isColorDisabled(true)
					continue
				}
				return usageErrorf("unexpected argument %q", a)
			}
			_, err := fmt.Fprintf(output, "chainrisk-lens %s (commit: %s, date: %s)\n",
				sanitize.Terminal(Version),
				sanitize.Terminal(Commit),
				sanitize.Terminal(Date),
			)
			return err
		case "setup":
			if len(args) > 1 && (args[1] == "-h" || args[1] == "--help") {
				return errShowHelp
			}
			if err := runSetup(args[1:], output, config, probes); err != nil {
				if errors.Is(err, errShowHelp) {
					return err
				}
				return usageErrorf("%s", err.Error())
			}
			return nil
		case "auth":
			return runAuth(args[1:], stdin, output, errorOutput, defaultAuthDeps())
		case "investigate":
			return runInvestigateWithIO(ctx, args[1:], stdin, output, factory)
		}
	}
	return runAnalyzeWithIO(args, stdin, output)
}

type commonIOOptions struct {
	rootDir       string
	noFollow      bool
	allowDangling bool
	maxFileBytes  int64
	outputPath    string
	noColor       bool
}

func (o commonIOOptions) parseOptions() sbom.ParseOptions {
	po := sbom.DefaultParseOptions()
	po.RootDir = o.rootDir
	po.NoFollow = o.noFollow
	if o.maxFileBytes > 0 {
		po.MaxFileBytes = o.maxFileBytes
	}
	return po
}

func loadCycloneDX(path string, stdin io.Reader, opts commonIOOptions) (sbom.SBOM, error) {
	po := opts.parseOptions()
	if path == "-" {
		return sbom.ParseReader(stdin, po)
	}
	return sbom.ParseFile(path, po)
}

func writeReportOutput(output io.Writer, data []byte, opts commonIOOptions) error {
	if opts.outputPath == "" || opts.outputPath == "-" {
		_, err := output.Write(data)
		return err
	}
	if err := safeout.WriteFile(opts.outputPath, data, safeout.WriteOptions{RootDir: opts.rootDir, Perm: 0o600}); err != nil {
		return fmt.Errorf("write output %s: %w", sanitize.Terminal(opts.outputPath), err)
	}
	return nil
}

func runAnalyzeWithIO(args []string, stdin io.Reader, output io.Writer) error {
	if len(args) == 0 || args[0] != "analyze" {
		return usageErrorf("usage: chainrisk-lens analyze <sbom-file|-> --target <BOM-REF> | investigate <sbom-file|-> --target <BOM-REF> --question <question> [--model <tag>] [--ollama-url <url>] | setup | version")
	}

	opts, err := parseAnalyzeOptions(args[1:])
	if err != nil {
		return err
	}
	_ = isColorDisabled(opts.io.noColor)

	document, err := loadCycloneDX(opts.sbomPath, stdin, opts.io)
	if err != nil {
		return fmt.Errorf("parse SBOM %s: %w", sanitize.Terminal(opts.sbomPath), err)
	}

	dependencyGraph, err := graph.NewWithOptions(document, graph.Options{AllowDangling: opts.io.allowDangling})
	if err != nil {
		return fmt.Errorf("build dependency graph: %w", err)
	}

	result, err := analysis.Analyze(dependencyGraph, opts.targetBOMRef)
	if err != nil {
		return fmt.Errorf("analyze target %s: %w", sanitize.Terminal(opts.targetBOMRef), err)
	}

	var data []byte
	if opts.outputFormat == formatJSON {
		report, fmtErr := formatJSONReport(result)
		if fmtErr != nil {
			return fmtErr
		}
		if dependencyGraph.DanglingCount() > 0 {
			report.DanglingSkipped = dependencyGraph.DanglingCount()
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if encErr := enc.Encode(report); encErr != nil {
			return fmt.Errorf("write analysis report: %w", encErr)
		}
		data = buf.Bytes()
	} else {
		report, fmtErr := formatReport(result)
		if fmtErr != nil {
			return fmtErr
		}
		data = []byte(report)
	}

	if writeErr := writeReportOutput(output, data, opts.io); writeErr != nil {
		return fmt.Errorf("write analysis report: %w", writeErr)
	}

	if opts.hasFailOnImpact && len(result.Impacts) >= opts.failOnImpact {
		return fmt.Errorf("%w: downstream impact %d >= threshold %d", errPolicyFailed, len(result.Impacts), opts.failOnImpact)
	}
	return nil
}

func runInvestigateWithIO(ctx context.Context, args []string, stdin io.Reader, output io.Writer, factory providerInvestigatorFactory) error {
	options, err := parseInvestigateArgs(args)
	if err != nil {
		return err
	}
	_ = isColorDisabled(options.io.noColor)

	document, err := loadCycloneDX(options.sbomPath, stdin, options.io)
	if err != nil {
		return fmt.Errorf("parse SBOM %s: %w", sanitize.Terminal(options.sbomPath), err)
	}

	dependencyGraph, err := graph.NewWithOptions(document, graph.Options{AllowDangling: options.io.allowDangling})
	if err != nil {
		return fmt.Errorf("build dependency graph: %w", err)
	}
	analysisResult, err := analysis.Analyze(dependencyGraph, options.targetBOMRef)
	if err != nil {
		return fmt.Errorf("analyze target %s: %w", sanitize.Terminal(options.targetBOMRef), err)
	}
	evidence, err := investigation.FromAnalysisWithVulns(analysisResult, document.Vulnerabilities)
	if err != nil {
		return fmt.Errorf("build investigation evidence: %w", err)
	}
	if factory == nil {
		return errors.New("investigator factory is nil")
	}
	investigator, err := factory(options.primary, options.fallback)
	if err != nil {
		return fmt.Errorf("create investigator: %w", err)
	}
	if investigator == nil {
		return errors.New("investigator factory returned nil")
	}
	if options.maxPromptImpacts > 0 {
		if setter, ok := investigator.(*agent.Investigator); ok {
			setter.SetMaxPromptImpacts(options.maxPromptImpacts)
		}
	}

	request := investigation.Request{Question: options.question}
	result, err := investigator.Investigate(ctx, request, evidence)
	if err != nil {
		return fmt.Errorf("investigate target %s: %w", sanitize.Terminal(options.targetBOMRef), err)
	}
	if valErr := result.Validate(evidence); valErr != nil {
		return fmt.Errorf("validate investigation result: %w", valErr)
	}

	var data []byte
	switch options.outputFormat {
	case formatJSON:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if encErr := enc.Encode(formatInvestigationJSONReport(request, evidence.Target, result)); encErr != nil {
			return fmt.Errorf("encode investigation report: %w", encErr)
		}
		data = buf.Bytes()
	case formatMarkdown:
		data = []byte(formatInvestigationMarkdownReport(request, evidence.Target, result))
	default:
		data = []byte(formatInvestigationReport(request, evidence.Target, result))
	}
	if writeErr := writeReportOutput(output, data, options.io); writeErr != nil {
		return fmt.Errorf("write investigation report: %w", writeErr)
	}
	return nil
}

func defaultInvestigatorFactory(config agent.OllamaConfig) (investigation.Investigator, error) {
	model, err := agent.NewOllamaModel(config)
	if err != nil {
		return nil, err
	}
	return agent.NewWithOptions(model, config.MaxTokens)
}

func defaultProviderInvestigatorFactory(primary agent.ProviderConfig, fallback *agent.ProviderConfig) (investigation.Investigator, error) {
	deps := defaultAuthDeps()
	primaryModel, err := resolveProviderModel(primary, deps)
	if err != nil {
		return nil, err
	}
	primaryInv, err := agent.NewWithOptions(primaryModel, primary.MaxTokens)
	if err != nil {
		return nil, err
	}
	if fallback == nil {
		return primaryInv, nil
	}
	fallbackModel, err := resolveProviderModel(*fallback, deps)
	if err != nil {
		return nil, fmt.Errorf("fallback provider: %w", err)
	}
	fallbackInv, err := agent.NewWithOptions(fallbackModel, fallback.MaxTokens)
	if err != nil {
		return nil, fmt.Errorf("fallback provider: %w", err)
	}
	return agent.NewFallback(primaryInv, fallbackInv)
}

type analyzeOptions struct {
	sbomPath        string
	targetBOMRef    string
	outputFormat    string
	hasFailOnImpact bool
	failOnImpact    int
	io              commonIOOptions
}

type investigateOptions struct {
	sbomPath         string
	targetBOMRef     string
	question         string
	outputFormat     string
	maxPromptImpacts int
	primary          agent.ProviderConfig
	fallback         *agent.ProviderConfig
	io               commonIOOptions
}

func parseFlagValue(args []string, i int, name string, provided *bool, errMsg string) (string, int, error) {
	arg := args[i]
	if arg == name {
		if *provided {
			return "", i, usageErrorf("%s may only be specified once", name)
		}
		if i+1 >= len(args) {
			return "", i, usageErrorf("%s", errMsg)
		}
		*provided = true
		return args[i+1], i + 1, nil
	}
	val := strings.TrimPrefix(arg, name+"=")
	if *provided {
		return "", i, usageErrorf("%s may only be specified once", name)
	}
	*provided = true
	return val, i, nil
}

func parseCommonIOFlag(args []string, i int, opts *commonIOOptions, seen map[string]bool) (bool, int, error) {
	arg := args[i]
	switch {
	case arg == "--no-color":
		opts.noColor = true
		return true, i, nil
	case arg == "--no-follow":
		opts.noFollow = true
		return true, i, nil
	case arg == "--allow-dangling":
		opts.allowDangling = true
		return true, i, nil
	case arg == "--root-dir" || strings.HasPrefix(arg, "--root-dir="):
		p := seen["root-dir"]
		val, ni, err := parseFlagValue(args, i, "--root-dir", &p, "--root-dir requires a directory path")
		if err != nil {
			return true, ni, err
		}
		seen["root-dir"] = true
		if val == "" {
			return true, ni, usageErrorf("--root-dir requires a non-empty path")
		}
		opts.rootDir = val
		return true, ni, nil
	case arg == "--output" || strings.HasPrefix(arg, "--output="):
		p := seen["output"]
		val, ni, err := parseFlagValue(args, i, "--output", &p, "--output requires a file path or '-'")
		if err != nil {
			return true, ni, err
		}
		seen["output"] = true
		if val == "" {
			return true, ni, usageErrorf("--output requires a non-empty path")
		}
		opts.outputPath = val
		return true, ni, nil
	case arg == "--max-file-size" || strings.HasPrefix(arg, "--max-file-size="):
		p := seen["max-file-size"]
		val, ni, err := parseFlagValue(args, i, "--max-file-size", &p, "--max-file-size requires a byte count")
		if err != nil {
			return true, ni, err
		}
		seen["max-file-size"] = true
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil || n < 0 {
			return true, ni, usageErrorf("--max-file-size must be a non-negative integer")
		}
		opts.maxFileBytes = n
		return true, ni, nil
	default:
		return false, i, nil
	}
}

func parseInvestigateArgs(args []string) (investigateOptions, error) {
	options := investigateOptions{
		outputFormat: formatHuman,
		primary: agent.ProviderConfig{
			Provider: agent.ProviderOllama,
		},
	}
	var (
		hasFallback       bool
		fallbackCfg       agent.ProviderConfig
		hasFallbackSubOpt bool
		ollamaURLSet      bool
		apiURLSet         bool
		allowRemote       bool
	)
	seen := make(map[string]bool)
	afterDash := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !afterDash {
			if arg == "-h" || arg == "--help" {
				return investigateOptions{}, errShowHelp
			}
			if arg == "--" {
				afterDash = true
				continue
			}
			if handled, ni, err := parseCommonIOFlag(args, i, &options.io, seen); handled {
				if err != nil {
					return investigateOptions{}, err
				}
				i = ni
				continue
			}
			switch {
			case arg == "--api-key" || strings.HasPrefix(arg, "--api-key="):
				return investigateOptions{}, usageErrorf("--api-key is not supported; pass credentials via environment variables and --api-key-env")
			case arg == "--fallback-api-key" || strings.HasPrefix(arg, "--fallback-api-key="):
				return investigateOptions{}, usageErrorf("--fallback-api-key is not supported; pass credentials via environment variables and --fallback-api-key-env")
			case arg == "--allow-remote":
				allowRemote = true
				continue
			case arg == "--target" || strings.HasPrefix(arg, "--target="):
				p := seen["target"]
				val, ni, err := parseFlagValue(args, i, "--target", &p, "--target requires a BOM-REF")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["target"] = true
				if val == "" {
					return investigateOptions{}, usageErrorf("--target requires a BOM-REF")
				}
				options.targetBOMRef = val
				i = ni
				continue
			case arg == "--question" || strings.HasPrefix(arg, "--question="):
				p := seen["question"]
				val, ni, err := parseFlagValue(args, i, "--question", &p, "--question requires a non-empty question")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["question"] = true
				if strings.TrimSpace(val) == "" {
					return investigateOptions{}, usageErrorf("--question requires a non-empty question")
				}
				options.question = val
				i = ni
				continue
			case arg == "--provider" || strings.HasPrefix(arg, "--provider="):
				p := seen["provider"]
				val, ni, err := parseFlagValue(args, i, "--provider", &p, "--provider requires a provider name")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["provider"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--provider requires a non-empty provider name")
				}
				options.primary.Provider = val
				i = ni
				continue
			case arg == "--model" || strings.HasPrefix(arg, "--model="):
				p := seen["model"]
				val, ni, err := parseFlagValue(args, i, "--model", &p, "--model requires a non-empty model name")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["model"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--model requires a non-empty model name")
				}
				options.primary.Model = val
				i = ni
				continue
			case arg == "--api-url" || strings.HasPrefix(arg, "--api-url="):
				p := seen["api-url"]
				val, ni, err := parseFlagValue(args, i, "--api-url", &p, "--api-url requires a non-empty URL")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["api-url"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--api-url requires a non-empty URL")
				}
				apiURLSet = true
				options.primary.BaseURL = val
				i = ni
				continue
			case arg == "--ollama-url" || strings.HasPrefix(arg, "--ollama-url="):
				p := seen["ollama-url"]
				val, ni, err := parseFlagValue(args, i, "--ollama-url", &p, "--ollama-url requires a non-empty URL")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["ollama-url"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--ollama-url requires a non-empty URL")
				}
				ollamaURLSet = true
				options.primary.BaseURL = val
				i = ni
				continue
			case arg == "--api-key-env" || strings.HasPrefix(arg, "--api-key-env="):
				p := seen["api-key-env"]
				val, ni, err := parseFlagValue(args, i, "--api-key-env", &p, "--api-key-env requires an environment variable name")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["api-key-env"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--api-key-env requires a non-empty environment variable name")
				}
				options.primary.APIKeyEnv = val
				i = ni
				continue
			case arg == "--max-tokens" || strings.HasPrefix(arg, "--max-tokens="):
				p := seen["max-tokens"]
				val, ni, err := parseFlagValue(args, i, "--max-tokens", &p, "--max-tokens requires a positive integer")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["max-tokens"] = true
				n, err := strconv.Atoi(val)
				if err != nil || n <= 0 {
					return investigateOptions{}, usageErrorf("--max-tokens must be a positive integer")
				}
				options.primary.MaxTokens = n
				i = ni
				continue
			case arg == "--format" || strings.HasPrefix(arg, "--format="):
				p := seen["format"]
				val, ni, err := parseFlagValue(args, i, "--format", &p, "--format requires a value: human, json, or markdown")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["format"] = true
				if val == "" {
					return investigateOptions{}, usageErrorf("--format requires a value: human, json, or markdown")
				}
				options.outputFormat = val
				i = ni
				continue
			case arg == "--max-prompt-impacts" || strings.HasPrefix(arg, "--max-prompt-impacts="):
				p := seen["max-prompt-impacts"]
				val, ni, err := parseFlagValue(args, i, "--max-prompt-impacts", &p, "--max-prompt-impacts requires a positive integer")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["max-prompt-impacts"] = true
				n, err := strconv.Atoi(val)
				if err != nil || n <= 0 {
					return investigateOptions{}, usageErrorf("--max-prompt-impacts must be a positive integer")
				}
				options.maxPromptImpacts = n
				i = ni
				continue
			case arg == "--fallback-provider" || strings.HasPrefix(arg, "--fallback-provider="):
				p := seen["fallback-provider"]
				val, ni, err := parseFlagValue(args, i, "--fallback-provider", &p, "--fallback-provider requires a provider name")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["fallback-provider"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--fallback-provider requires a non-empty provider name")
				}
				hasFallback = true
				fallbackCfg.Provider = val
				i = ni
				continue
			case arg == "--fallback-model" || strings.HasPrefix(arg, "--fallback-model="):
				p := seen["fallback-model"]
				val, ni, err := parseFlagValue(args, i, "--fallback-model", &p, "--fallback-model requires a model name")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["fallback-model"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--fallback-model requires a non-empty model name")
				}
				hasFallbackSubOpt = true
				fallbackCfg.Model = val
				i = ni
				continue
			case arg == "--fallback-api-url" || strings.HasPrefix(arg, "--fallback-api-url="):
				p := seen["fallback-api-url"]
				val, ni, err := parseFlagValue(args, i, "--fallback-api-url", &p, "--fallback-api-url requires a URL")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["fallback-api-url"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--fallback-api-url requires a non-empty URL")
				}
				hasFallbackSubOpt = true
				fallbackCfg.BaseURL = val
				i = ni
				continue
			case arg == "--fallback-api-key-env" || strings.HasPrefix(arg, "--fallback-api-key-env="):
				p := seen["fallback-api-key-env"]
				val, ni, err := parseFlagValue(args, i, "--fallback-api-key-env", &p, "--fallback-api-key-env requires an environment variable name")
				if err != nil {
					return investigateOptions{}, err
				}
				seen["fallback-api-key-env"] = true
				val = strings.TrimSpace(val)
				if val == "" {
					return investigateOptions{}, usageErrorf("--fallback-api-key-env requires a non-empty environment variable name")
				}
				hasFallbackSubOpt = true
				fallbackCfg.APIKeyEnv = val
				i = ni
				continue
			case arg != "-" && strings.HasPrefix(arg, "-"):
				return investigateOptions{}, usageErrorf("unknown option %q", arg)
			}
		}

		if options.sbomPath != "" {
			return investigateOptions{}, usageErrorf("unexpected argument %q", arg)
		}
		options.sbomPath = arg
	}

	if options.sbomPath == "" {
		return investigateOptions{}, usageErrorf("missing SBOM file path")
	}
	if !seen["target"] {
		return investigateOptions{}, usageErrorf("missing required --target <BOM-REF>")
	}
	if !seen["question"] {
		return investigateOptions{}, usageErrorf("missing required --question <question>")
	}
	if options.outputFormat != formatHuman && options.outputFormat != formatJSON && options.outputFormat != formatMarkdown {
		return investigateOptions{}, usageErrorf("unsupported output format %q (want human, json, or markdown)", options.outputFormat)
	}
	if apiURLSet && ollamaURLSet {
		return investigateOptions{}, usageErrorf("specify only one of --api-url or --ollama-url")
	}
	if hasFallbackSubOpt && !hasFallback {
		return investigateOptions{}, usageErrorf("--fallback-model, --fallback-api-url, and --fallback-api-key-env require --fallback-provider")
	}

	options.primary.AllowRemote = allowRemote
	canonicalPrimary, _, err := agent.ResolveProviderConfig(options.primary)
	if err != nil {
		return investigateOptions{}, usageErrorf("%s", err.Error())
	}
	if ollamaURLSet && canonicalPrimary.Provider != agent.ProviderOllama {
		return investigateOptions{}, usageErrorf("--ollama-url is only valid with --provider ollama; use --api-url for %s", canonicalPrimary.Provider)
	}
	if canonicalPrimary.Provider == agent.ProviderOllama && !apiURLSet && !ollamaURLSet {
		canonicalPrimary.BaseURL = defaultOllamaBaseURL
	}
	if canonicalPrimary.Provider == agent.ProviderOllama && !seen["model"] {
		canonicalPrimary.Model = defaultOllamaModel
	}
	options.primary = canonicalPrimary

	if hasFallback {
		fallbackCfg.AllowRemote = allowRemote
		if fallbackCfg.MaxTokens == 0 {
			fallbackCfg.MaxTokens = canonicalPrimary.MaxTokens
		}
		canonicalFallback, _, err := agent.ResolveProviderConfig(fallbackCfg)
		if err != nil {
			return investigateOptions{}, usageErrorf("fallback %s", err.Error())
		}
		if canonicalFallback.Provider == agent.ProviderOllama && !seen["fallback-api-url"] {
			canonicalFallback.BaseURL = defaultOllamaBaseURL
		}
		if canonicalFallback.Provider == agent.ProviderOllama && !seen["fallback-model"] {
			canonicalFallback.Model = defaultOllamaModel
		}
		options.fallback = &canonicalFallback
	}
	return options, nil
}

func parseAnalyzeArgs(args []string) (string, string, string, error) {
	opts, err := parseAnalyzeOptions(args)
	if err != nil {
		return "", "", "", err
	}
	return opts.sbomPath, opts.targetBOMRef, opts.outputFormat, nil
}

func parseAnalyzeOptions(args []string) (analyzeOptions, error) {
	opts := analyzeOptions{outputFormat: formatHuman}
	seen := make(map[string]bool)
	afterDash := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !afterDash {
			if arg == "-h" || arg == "--help" {
				return analyzeOptions{}, errShowHelp
			}
			if arg == "--" {
				afterDash = true
				continue
			}
			if handled, ni, err := parseCommonIOFlag(args, i, &opts.io, seen); handled {
				if err != nil {
					return analyzeOptions{}, err
				}
				i = ni
				continue
			}
			switch {
			case arg == "--target" || strings.HasPrefix(arg, "--target="):
				p := seen["target"]
				val, ni, err := parseFlagValue(args, i, "--target", &p, "--target requires a BOM-REF")
				if err != nil {
					return analyzeOptions{}, err
				}
				seen["target"] = true
				if val == "" {
					return analyzeOptions{}, usageErrorf("--target requires a BOM-REF")
				}
				opts.targetBOMRef = val
				i = ni
				continue
			case arg == "--format" || strings.HasPrefix(arg, "--format="):
				p := seen["format"]
				val, ni, err := parseFlagValue(args, i, "--format", &p, "--format requires a value: human or json")
				if err != nil {
					return analyzeOptions{}, err
				}
				seen["format"] = true
				if val == "" {
					return analyzeOptions{}, usageErrorf("--format requires a value: human or json")
				}
				opts.outputFormat = val
				i = ni
				continue
			case arg == "--fail-on-impact" || strings.HasPrefix(arg, "--fail-on-impact="):
				p := seen["fail-on-impact"]
				val, ni, err := parseFlagValue(args, i, "--fail-on-impact", &p, "--fail-on-impact requires an integer >= 0")
				if err != nil {
					return analyzeOptions{}, err
				}
				seen["fail-on-impact"] = true
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 {
					return analyzeOptions{}, usageErrorf("--fail-on-impact must be an integer >= 0")
				}
				opts.hasFailOnImpact = true
				opts.failOnImpact = n
				i = ni
				continue
			case arg != "-" && strings.HasPrefix(arg, "-"):
				return analyzeOptions{}, usageErrorf("unknown option %q", arg)
			}
		}

		if opts.sbomPath != "" {
			return analyzeOptions{}, usageErrorf("unexpected argument %q", arg)
		}
		opts.sbomPath = arg
	}

	if opts.sbomPath == "" {
		return analyzeOptions{}, usageErrorf("missing SBOM file path")
	}
	if !seen["target"] {
		return analyzeOptions{}, usageErrorf("missing required --target <BOM-REF>")
	}
	if opts.outputFormat != formatHuman && opts.outputFormat != formatJSON {
		return analyzeOptions{}, usageErrorf("unsupported output format %q (want human or json)", opts.outputFormat)
	}
	return opts, nil
}

func formatInvestigationReport(request investigation.Request, target investigation.Component, result investigation.Result) string {
	var report strings.Builder
	fmt.Fprintln(&report, "Investigation")
	fmt.Fprintf(&report, "Question: %s\n\n", sanitize.Terminal(request.Question))
	fmt.Fprintln(&report, "Compromised Target:")
	fmt.Fprintf(&report, "  %s %s\n\n", sanitize.Terminal(target.BOMRef), sanitize.Terminal(investigationComponentLabel(target)))
	fmt.Fprintln(&report, "Summary:")
	fmt.Fprintf(&report, "  %s\n\n", sanitize.Terminal(result.Summary))

	fmt.Fprintln(&report, "Findings:")
	if len(result.Findings) == 0 {
		fmt.Fprintln(&report, "  None.")
	} else {
		for index, finding := range result.Findings {
			fmt.Fprintf(&report, "  %d. %s\n", index+1, sanitize.Terminal(finding.Statement))
			var bomRefs []string
			var cveIDs []string
			for _, evidenceRef := range finding.Evidence {
				for _, ref := range evidenceRef.BOMRefs {
					bomRefs = append(bomRefs, sanitize.Terminal(ref))
				}
				for _, id := range evidenceRef.CVEIDs {
					cveIDs = append(cveIDs, sanitize.Terminal(id))
				}
			}
			fmt.Fprintf(&report, "     Evidence: %s\n", strings.Join(bomRefs, ", "))
			if len(cveIDs) > 0 {
				fmt.Fprintf(&report, "     Vulnerabilities: %s\n", strings.Join(cveIDs, ", "))
			}
		}
	}

	fmt.Fprintln(&report)
	fmt.Fprintln(&report, "Uncertainty:")
	writeReportList(&report, result.Uncertainty)
	fmt.Fprintln(&report)
	fmt.Fprintln(&report, "Next Steps:")
	writeReportList(&report, result.NextSteps)
	return report.String()
}

type investigationJSONReport struct {
	SchemaVersion string                     `json:"schemaVersion"`
	Question      string                     `json:"question"`
	Target        jsonComponent              `json:"target"`
	Summary       string                     `json:"summary"`
	Findings      []investigationJSONFinding `json:"findings"`
	Uncertainty   []string                   `json:"uncertainty"`
	NextSteps     []string                   `json:"nextSteps"`
}

type investigationJSONFinding struct {
	Statement string                 `json:"statement"`
	Evidence  []investigationJSONRef `json:"evidence"`
}

type investigationJSONRef struct {
	BOMRefs []string `json:"bomRefs"`
	CVEIDs  []string `json:"cveIds,omitempty"`
}

func formatInvestigationJSONReport(request investigation.Request, target investigation.Component, result investigation.Result) investigationJSONReport {
	findings := make([]investigationJSONFinding, 0, len(result.Findings))
	for _, f := range result.Findings {
		refs := make([]investigationJSONRef, 0, len(f.Evidence))
		for _, r := range f.Evidence {
			refs = append(refs, investigationJSONRef{
				BOMRefs: append([]string(nil), r.BOMRefs...),
				CVEIDs:  append([]string(nil), r.CVEIDs...),
			})
		}
		findings = append(findings, investigationJSONFinding{
			Statement: f.Statement,
			Evidence:  refs,
		})
	}
	return investigationJSONReport{
		SchemaVersion: schemaVersion,
		Question:      request.Question,
		Target: jsonComponent{
			BOMRef:  target.BOMRef,
			Name:    target.Name,
			Version: target.Version,
		},
		Summary:     result.Summary,
		Findings:    findings,
		Uncertainty: append([]string{}, result.Uncertainty...),
		NextSteps:   append([]string{}, result.NextSteps...),
	}
}

func formatInvestigationMarkdownReport(request investigation.Request, target investigation.Component, result investigation.Result) string {
	var b strings.Builder
	fmt.Fprintln(&b, "## ChainRisk Lens Investigation")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "**Target:** `%s` (%s)\n\n", sanitize.Terminal(target.BOMRef), sanitize.Terminal(investigationComponentLabel(target)))
	fmt.Fprintf(&b, "**Question:** %s\n\n", sanitize.Terminal(request.Question))
	fmt.Fprintf(&b, "### Summary\n%s\n\n", sanitize.Terminal(result.Summary))
	fmt.Fprintln(&b, "### Findings")
	if len(result.Findings) == 0 {
		fmt.Fprintln(&b, "None.")
	} else {
		fmt.Fprintln(&b, "| # | Finding | BOM Refs | CVEs |")
		fmt.Fprintln(&b, "| :--- | :--- | :--- | :--- |")
		for i, f := range result.Findings {
			var refs, cves []string
			for _, ref := range f.Evidence {
				for _, r := range ref.BOMRefs {
					refs = append(refs, "`"+sanitize.Terminal(r)+"`")
				}
				for _, id := range ref.CVEIDs {
					cves = append(cves, "`"+sanitize.Terminal(id)+"`")
				}
			}
			cveCell := "—"
			if len(cves) > 0 {
				cveCell = strings.Join(cves, ", ")
			}
			stmt := strings.ReplaceAll(sanitize.Terminal(f.Statement), "|", "\\|")
			fmt.Fprintf(&b, "| %d | %s | %s | %s |\n", i+1, stmt, strings.Join(refs, ", "), cveCell)
		}
	}
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "### Uncertainty")
	if len(result.Uncertainty) == 0 {
		fmt.Fprintln(&b, "- None.")
	} else {
		for _, item := range result.Uncertainty {
			fmt.Fprintf(&b, "- %s\n", sanitize.Terminal(item))
		}
	}
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "### Next Steps")
	if len(result.NextSteps) == 0 {
		fmt.Fprintln(&b, "- None.")
	} else {
		for _, item := range result.NextSteps {
			fmt.Fprintf(&b, "- %s\n", sanitize.Terminal(item))
		}
	}
	return b.String()
}

func writeReportList(report *strings.Builder, items []string) {
	if len(items) == 0 {
		fmt.Fprintln(report, "  None.")
		return
	}
	for _, item := range items {
		fmt.Fprintf(report, "  - %s\n", sanitize.Terminal(item))
	}
}

func investigationComponentLabel(component investigation.Component) string {
	switch {
	case component.Name == "" && component.Version == "":
		return component.BOMRef
	case component.Name == "":
		return component.Version
	case component.Version == "":
		return component.Name
	default:
		return component.Name + "@" + component.Version
	}
}

type jsonReport struct {
	SchemaVersion   string        `json:"schemaVersion"`
	Target          jsonComponent `json:"target"`
	Impacts         []jsonImpact  `json:"impacts"`
	MaxDepth        int           `json:"maxDepth"`
	Cycle           bool          `json:"cycle"`
	DanglingSkipped int           `json:"danglingSkipped,omitempty"`
}

type jsonComponent struct {
	BOMRef  string `json:"bomRef"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonImpact struct {
	BOMRef  string   `json:"bomRef"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Depth   int      `json:"depth"`
	Path    []string `json:"path"`
}

func formatJSONReport(result analysis.Analysis) (jsonReport, error) {
	report := jsonReport{
		SchemaVersion: schemaVersion,
		Target: jsonComponent{
			BOMRef:  result.Target.BOMRef,
			Name:    result.Target.Name,
			Version: result.Target.Version,
		},
		Impacts:  make([]jsonImpact, 0, len(result.Impacts)),
		MaxDepth: result.MaxDepth,
		Cycle:    result.Cycle,
	}

	for _, impact := range orderedImpacts(result.Impacts) {
		path, exists := result.PathTo(impact.Node.BOMRef)
		if !exists {
			return jsonReport{}, fmt.Errorf("analysis path is unavailable for dependent %q", impact.Node.BOMRef)
		}
		pathBOMRefs := make([]string, len(path))
		for i, node := range path {
			pathBOMRefs[i] = node.BOMRef
		}

		report.Impacts = append(report.Impacts, jsonImpact{
			BOMRef:  impact.Node.BOMRef,
			Name:    impact.Node.Name,
			Version: impact.Node.Version,
			Depth:   impact.Depth,
			Path:    pathBOMRefs,
		})
	}
	return report, nil
}

func formatReport(result analysis.Analysis) (string, error) {
	var report strings.Builder
	fmt.Fprintln(&report, "ChainRisk Lens - Security Impact Analysis")
	fmt.Fprintln(&report)
	fmt.Fprintln(&report, "Compromised Target")
	fmt.Fprintf(&report, "  Name: %s\n", sanitize.Terminal(result.Target.Name))
	fmt.Fprintf(&report, "  Version: %s\n", sanitize.Terminal(result.Target.Version))
	fmt.Fprintf(&report, "  BOM Ref: %s\n", sanitize.Terminal(result.Target.BOMRef))
	fmt.Fprintln(&report)

	fmt.Fprintln(&report, "Potential Impact")
	fmt.Fprintf(&report, "  Potentially affected dependents: %d\n", len(result.Impacts))
	fmt.Fprintf(&report, "  Maximum propagation depth: %d\n", result.MaxDepth)
	cycleStatus := "no"
	if result.Cycle {
		cycleStatus = "yes"
	}
	fmt.Fprintf(&report, "  Reachable cycle: %s\n", cycleStatus)
	if len(result.Impacts) == 0 {
		fmt.Fprintln(&report, "  No downstream dependents found.")
		return report.String(), nil
	}

	fmt.Fprintln(&report)
	fmt.Fprintln(&report, "Propagation")
	fmt.Fprintln(&report)

	impacts := orderedImpacts(result.Impacts)

	currentDepth := 0
	for _, impact := range impacts {
		if impact.Depth != currentDepth {
			if currentDepth != 0 {
				fmt.Fprintln(&report)
			}
			currentDepth = impact.Depth
			kind := "Indirect Dependents"
			if currentDepth == 1 {
				kind = "Direct Dependents"
			}
			fmt.Fprintf(&report, "  Depth %d - %s\n", currentDepth, kind)
		}

		path, exists := result.PathTo(impact.Node.BOMRef)
		if !exists {
			return "", fmt.Errorf("analysis path is unavailable for dependent %q", impact.Node.BOMRef)
		}
		pathLabels := make([]string, len(path))
		for i, node := range path {
			pathLabels[i] = sanitize.Terminal(componentLabel(node))
		}

		fmt.Fprintf(&report, "    %s\n", sanitize.Terminal(componentLabel(impact.Node)))
		fmt.Fprintf(&report, "      BOM Ref: %s\n", sanitize.Terminal(impact.Node.BOMRef))
		fmt.Fprintf(&report, "      Path: %s\n", strings.Join(pathLabels, " -> "))
	}

	return report.String(), nil
}

func orderedImpacts(impacts []analysis.Impact) []analysis.Impact {
	ordered := append([]analysis.Impact(nil), impacts...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Depth != ordered[j].Depth {
			return ordered[i].Depth < ordered[j].Depth
		}
		return ordered[i].Node.BOMRef < ordered[j].Node.BOMRef
	})
	return ordered
}

func componentLabel(node graph.Node) string {
	switch {
	case node.Name == "" && node.Version == "":
		return node.BOMRef
	case node.Name == "":
		return node.Version
	case node.Version == "":
		return node.Name
	default:
		return node.Name + "@" + node.Version
	}
}

func writeHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk-lens analyze <sbom-file|-> --target <BOM-REF> [options]
  chainrisk-lens investigate <sbom-file|-> --target <BOM-REF> --question <question> [options]
  chainrisk-lens auth <login|status|logout> [options]
  chainrisk-lens setup [--provider <name>] [--model <tag>] [--api-url <url>] [--api-key-env <VAR>]
  chainrisk-lens version

Options (analyze / investigate):
  --target=<BOM-REF>           Target component BOM-REF (required once)
  --format=<human|json>        Output format for analyze (default: human; json uses schemaVersion "v1")
  --fail-on-impact=<N>         Exit 3 when downstream impact >= N (analyze only)
  --output=<path>              Write report atomically to <path> (refuses symlinks), or '-' for stdout
  --root-dir=<dir>             Confine input/output paths to <dir> (relative path required)
  --no-follow                  Refuse to follow symlinks on input files
  --allow-dangling             Skip unresolved dependency refs instead of failing
  --max-file-size=<bytes>      Maximum input size in bytes (default: 67108864 / 64 MiB)
  --no-color                   Disable colored output (also respects NO_COLOR)

Options (investigate):
  --question=<text>            Investigation question (required once)
  --format=<human|json|markdown> Output format for investigate (default: human)
  --max-prompt-impacts=<N>     Maximum impacted dependents included in the prompt (default: 50)
  --provider=<name>            AI backend: ollama|local (default), openai|gpt, grok, claude, gemini, openai-compat
  --model=<tag>                Model identifier for the selected provider
  --api-url=<url>              Base URL override (required for openai-compat; https required for non-loopback)
  --ollama-url=<url>           Alias for --api-url when using --provider ollama
  --api-key-env=<VAR>          Environment variable holding the API key (raw --api-key flags are rejected)
  --allow-remote               Explicitly allow sending SBOM evidence to cloud or non-loopback endpoints
  --max-tokens=<N>             Maximum output tokens requested from the model (default: 1024)
  --fallback-provider=<name>   Optional escalation provider used if primary fails or fails validation
  --fallback-model=<tag>       Model override for fallback provider
  --fallback-api-url=<url>     Base URL override for fallback provider
  --fallback-api-key-env=<VAR> API key env var override for fallback provider
  -h, --help                   Show help

Input:
  Use '-' to read CycloneDX JSON from stdin. Use '--' before flag-shaped filenames.

Exit Codes:
  0  Success
  1  Runtime, parse, XML, or analysis error
  2  Invalid usage or flags
  3  Policy threshold failed (--fail-on-impact uses >= N)
  4  Configured resource limit exceeded
`)
}
