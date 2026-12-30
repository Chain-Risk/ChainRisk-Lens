<h1 align="center">ChainRisk Lens</h1>

<p align="center">
  <strong>Deterministic CycloneDX JSON impact analysis with optional, evidence-validated local Ollama explanations.</strong>
</p>

<p align="center">
  <a href="https://github.com/Chain-Risk/ChainRisk-Lens/actions/workflows/ci.yml"><img src="https://github.com/Chain-Risk/ChainRisk-Lens/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache 2.0 License"></a>
  <img src="https://img.shields.io/badge/go-1.25.0%2B-00ADD8.svg" alt="Go 1.25.0+">
  <img src="https://img.shields.io/badge/dependencies-zero%20external-brightgreen.svg" alt="Zero External Dependencies">
  <img src="https://img.shields.io/badge/analyze-offline-lightgrey.svg" alt="Analyze Offline">
</p>

---

## Overview

**ChainRisk Lens** separates **deterministic supply-chain evidence** from **optional AI-assisted explanation**:

1. The deterministic graph and impact engine (`analyze`) establishes what downstream components are reachable from an assumed-compromised CycloneDX `bom-ref`, with exact depths, shortest paths, and cycle detection — **without Ollama, a model, or network access**.
2. The optional `investigate` command passes that validated evidence and a user question to an Ollama-compatible endpoint and validates the model's structured JSON response against the supplied `bom-ref`s before printing a single line.

The model explains supplied evidence; **it cannot invent dependency or vulnerability facts**.

### Design Principles

- **Zero external Go runtime dependencies:** Pure Go standard library (`go 1.25.0+`); no Ollama SDK or inference library required.
- **Offline deterministic core:** `analyze` makes zero network calls and does not instantiate any model or HTTP client.
- **Fail-safe boundaries:** Bounded regular-file and streaming CycloneDX JSON decoding, `os.Root` confinement and `O_NOFOLLOW` symlink checks, atomic symlink-refusing writes, sanitized plain-text/stderr outputs (including model-generated prose), and deterministic exit codes `0–4`.
- **Cross-platform static builds:** `linux`, `darwin`, and `windows` with `CGO_ENABLED=0 -trimpath`.

---

## Architecture

```text
   CycloneDX JSON SBOM (file or stdin '-')
                    |
                    v
    internal/sbom  (safe open, UTF-8, XML reject,
                    depth/count/dup-key caps, nested components[])
                    |
                    v
    internal/graph  (bom-ref keyed, dedup edges, nil-safe)
                    |
                    v
    internal/analysis  (BFS shortest paths, depths, cycle check)
                    |
        +-----------+-----------+
        |                       |
        v                       v
  analyze output     internal/investigation  (validated evidence)
  human (sanitized)             |
  json (raw, v1)                v
                     internal/agent  (prompt + Ollama HTTP client:
                                      no proxy, no redirects,
                                      dup-key & 4 MiB response caps)
                                |
                                v
                     Validated structured report (sanitized)
```

---

## Capabilities

- **Bounded CycloneDX JSON parsing** (`internal/sbom`): requires `bomFormat: "CycloneDX"`; recursively walks nested `components[]`; rejects XML (with a JSON-only hint), invalid UTF-8, trailing tokens, duplicate JSON keys at all levels, deep nesting (`> 64`), and oversized inputs (`--max-file-size`, default `64 MiB`). Keeps `Parse([]byte)` backwards-compatible.
- **Deterministic impact graph & analysis** (`internal/graph`, `internal/analysis`): keys by `bom-ref`, rejects empty/duplicate `bom-ref`s and unresolved dependency refs, deduplicates edges, guards nil receivers, computes target-centric downstream reachability (target at depth `0`, impacts starting at depth `1`), deterministic shortest paths, and reachable cycles.
- **Validated evidence & local Ollama investigation** (`internal/investigation`, `internal/agent`): converts analysis results into immutable path-aware evidence; instructs the model to treat evidence JSON as untrusted data; caps model responses (`4 MiB`), rejects duplicate keys and unknown fields, and verifies every cited `bom-ref` exists in the supplied evidence.
- **Hardened CLI & I/O** (`cmd/chainrisk-lens`, `internal/sanitize`, `internal/safeout`): stdin `-`, `--` separator, `--root-dir` (`os.Root`), `--no-follow` (Unix `O_NOFOLLOW` + documented non-Unix fallback), atomic symlink-refusing `--output`, `--fail-on-impact=<N>` (`>= N`, exit `3`), `version` (ldflags `Version`/`Commit`/`Date`), `--help`, `--no-color`/`NO_COLOR`, and deterministic exit codes `0–4`.
- **Sanitization boundary:** Plain-text `stdout`/`stderr` — including untrusted SBOM fields, setup diagnostics, error strings, and **model-generated prose** — passes through `internal/sanitize.Terminal`; `--format json` emits `"schemaVersion": "v1"` with raw values untouched.
- **Read-only setup diagnostics** (`setup`): reports OS, architecture, WSL status, core analysis readiness, local `ollama` binary availability, API reachability (no proxy, no redirects), and whether the default model is listed. Prints manual `ollama pull` hints without executing them.

---

## Installation

### Requirements

- **Go 1.25.0 or newer** to build or test from source.
- A **CycloneDX JSON** SBOM (`bomFormat: "CycloneDX"`). XML inputs are rejected with exit `1` and a JSON-only hint.
- **Ollama** and a local model are **optional** for `analyze`, required only for `investigate`. ChainRisk Lens does not bundle weights, install Ollama, or pull models.

### Build from source (static, no cgo)

```bash
git clone https://github.com/Chain-Risk/ChainRisk-Lens.git
cd ChainRisk-Lens
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chainrisk-lens ./cmd/chainrisk-lens
./chainrisk-lens version
```

---

## Quick Start

```bash
# Check environment and optional Ollama readiness (read-only)
chainrisk-lens setup

# Deterministic offline analysis (human output or versioned JSON)
chainrisk-lens analyze testdata/minimal-cyclonedx.json --target library@2.3.4
chainrisk-lens analyze testdata/minimal-cyclonedx.json --target library@2.3.4 --format json

# Pipe CycloneDX JSON directly from trivy/syft via stdin '-'
trivy fs --format cyclonedx . | chainrisk-lens analyze - --target pkg-ref --fail-on-impact=5

# Write report atomically (refuses symlinks)
chainrisk-lens analyze testdata/minimal-cyclonedx.json \
  --target library@2.3.4 \
  --format json \
  --output impact.json

# Optional AI-assisted explanation via local Ollama (or your fine-tuned model)
chainrisk-lens investigate testdata/minimal-cyclonedx.json \
  --target library@2.3.4 \
  --provider ollama \
  --model chainrisk-lens-ft:v1 \
  --question "What could be affected if this component is compromised?"

# Optional cloud providers (explicit --allow-remote required)
# Local 'ollama' / loopback fine-tuned models need no login.
# For Claude, GPT, Grok, Gemini, or remote endpoints, sign in securely once (saved at mode 0600)
# or pass credentials via environment variables (raw --api-key flags are rejected):
chainrisk-lens auth login --provider claude
chainrisk-lens auth status
chainrisk-lens investigate testdata/minimal-cyclonedx.json \
  --target library@2.3.4 --provider claude --allow-remote --question "What is affected?"

# Hybrid: local fine-tuned specialist first, escalate to cloud only on failure or validation error
chainrisk-lens investigate testdata/minimal-cyclonedx.json \
  --target library@2.3.4 --provider ollama --model chainrisk-lens-ft:v1 \
  --fallback-provider claude --allow-remote --question "What is affected?"
```

---

## CLI Reference

### Commands

| Command | Usage | Purpose |
| :--- | :--- | :--- |
| `analyze` | `chainrisk-lens analyze <sbom-file\|-> --target <BOM-REF> [options]` | Deterministic offline downstream impact analysis (`human` or `json`). |
| `investigate` | `chainrisk-lens investigate <sbom-file\|-> --target <BOM-REF> --question <text> [options]` | Request and validate a structured explanation from a local or cloud AI provider. |
| `auth` | `chainrisk-lens auth <login\|status\|logout> [--provider <name>] [--from-stdin] [--all]` | Manage BYOC provider credentials securely (`0700` dir, `0600` symlink-refusing atomic store, hidden TTY prompt). Not required for local `ollama` / loopback models. |
| `setup` | `chainrisk-lens setup [--provider <name>] [--model <tag>] [--api-url <url>] [--api-key-env <VAR>]` | Read-only environment and AI provider readiness check (never prints secret values or calls paid APIs). |
| `version` | `chainrisk-lens version` | Print `chainrisk-lens <Version> (commit: <Commit>, date: <Date>)`. |

### Flags (`analyze` / `investigate`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--target <BOM-REF>` | *(required once)* | Target component `bom-ref`. |
| `--format human\|json` | `human` | `analyze` output format (`json` emits `"schemaVersion": "v1"` without pre-sanitizing raw values). |
| `--fail-on-impact <N>` | *(unset)* | `analyze`: exit `3` when downstream impact `>= N` (excludes target). |
| `--output <path>` | stdout | Write atomically via `internal/safeout` (refuses symlinks), or `-` for stdout. |
| `--root-dir <dir>` | *(unset)* | Confine input reads and `--output` writes to `<dir>` using `os.Root`. |
| `--no-follow` | `false` | Refuse to follow symlinks on input files (`O_NOFOLLOW` on Unix; documented Lstat fallback on non-Unix). |
| `--max-file-size <bytes>` | `67108864` (64 MiB) | Maximum input byte size (`0` uses default). |
| `--allow-dangling` | `false` | Skip unresolved dependency refs instead of failing (reports `danglingSkipped` in JSON). |
| `--no-color` | `false` | Disable colored output (also respects non-empty `NO_COLOR`). |
| `--question <text>` | *(required once)* | `investigate`: question to answer from validated evidence. |
| `--format human\|json\|markdown` | `human` | `investigate`: output format (`json` uses `"schemaVersion": "v1"`; `markdown` emits PR-ready tables). |
| `--max-prompt-impacts <N>` | `50` | `investigate`: maximum impacted dependents embedded in the prompt (preserves context budget). |
| `--provider <name>` | `ollama` | `investigate`: `ollama`\|`local`, `openai`\|`gpt`, `grok`, `claude`, `gemini`, or `openai-compat` (`vllm`/`llamacpp`). |
| `--model <tag>` | provider default | `investigate`: model identifier for the selected provider (`gemma4:e2b` for Ollama). |
| `--api-url <url>` | provider default | `investigate`: base URL override (required for `openai-compat`; `https://` required for non-loopback). |
| `--ollama-url <url>` | `http://localhost:11434` | `investigate`: alias for `--api-url` when using `--provider ollama`. |
| `--api-key-env <VAR>` | provider default | `investigate`: env var holding the API key (`OPENAI_API_KEY`, `XAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`). Raw `--api-key` flags are rejected. |
| `--allow-remote` | `false` | `investigate`: explicitly permit sending SBOM evidence to cloud or non-loopback `openai-compat` endpoints. |
| `--max-tokens <N>` | `1024` | `investigate`: maximum output tokens requested from the model. |
| `--fallback-provider <name>` | *(unset)* | `investigate`: optional escalation provider used only if primary fails or fails validation. |
| `--fallback-model <tag>` | provider default | `investigate`: model override for fallback provider. |
| `--fallback-api-url <url>` | provider default | `investigate`: base URL override for fallback provider. |
| `--fallback-api-key-env <VAR>` | provider default | `investigate`: API key env var override for fallback provider. |
| `-h`, `--help` | — | Print help to `stderr` and exit `0`. |

Use `--` before filenames that begin with `-` (single `-` reads CycloneDX JSON from stdin).

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or `--help`) |
| `1` | Runtime, parse, XML, or analysis error |
| `2` | Invalid CLI usage or flags |
| `3` | Policy threshold failed (`--fail-on-impact`, using `>= N`) |
| `4` | Configured resource limit exceeded |

---

## Verified Test Coverage

Measured on `feat/align-with-chainrisk-cli` (`linux/amd64`, Go `1.25.0`):

| Package | Statement Coverage |
| :--- | :--- |
| `internal/analysis` | `93.0%` |
| `internal/investigation` | `89.9%` |
| `internal/graph` | `87.3%` |
| `internal/agent` | `81.5%` |
| `internal/sbom` | `78.5%` |
| `cmd/chainrisk-lens` | `77.2%` |
| `internal/sanitize` | `67.6%` |
| `internal/safeout` | `57.1%` |

---

## Security Model & Limitations

- **Authoritative evidence:** Deterministic graph/analysis output is the sole source of dependency, depth, path, and cycle facts. Downstream components are *potentially affected*, not proven compromised.
- **Untrusted inputs & prompt injection:** Evidence JSON fields are explicitly treated as untrusted data in the prompt; model responses must validate structurally, reject duplicate keys, and cite only supplied `bom-ref`s. Structural validation cannot prove arbitrary prose is semantically entailed.
- **HTTP safety:** Both `internal/agent/ollama.go` and `cmd/chainrisk-lens/setup.go` disable proxies (`Proxy: nil`) and block redirects (`http.ErrUseLastResponse`).
- **Known limits:** No CVE/vulnerability database lookups, no XML parsing, no SPDX parsing (use [`Chain-Risk/chainrisk`](https://github.com/Chain-Risk/chainrisk) for SPDX, multi-scope graphs, `chokepoints`, `diff`, SARIF, and Mermaid).

---

## Relationship to `Chain-Risk/chainrisk`

| Need | Use |
| :--- | :--- |
| SPDX 2.3 + CycloneDX 1.5–1.7 JSON, `--scope`, `chokepoints`, `diff`, SARIF, Mermaid, GitHub Action | [`Chain-Risk/chainrisk`](https://github.com/Chain-Risk/chainrisk) |
| CycloneDX JSON impact evidence + optional local Ollama natural-language investigation | **`Chain-Risk/ChainRisk-Lens`** |

Both tools share the same core invariants: zero external Go runtime dependencies, bounded parsing, `internal/sanitize.Terminal`, `internal/safeout`, stdin `-`, and exit codes `0–4`.

---

## Roadmap

- Pin GitHub Actions tags in `.github/workflows/ci.yml` via `pinact`.
- Expand `internal/safeout` and `internal/sanitize` test coverage and add fuzz targets matching `chainrisk`.
- Optional SARIF output and signed tagged releases via GoReleaser.
- Support additional local/provider-neutral `agent.Model` backends behind the existing interface.

---

## Community, Contributing & Governance

- **Contributing:** [`Chain-Risk/.github/CONTRIBUTING.md`](https://github.com/Chain-Risk/.github/blob/main/CONTRIBUTING.md)
- **Security Policy:** [`Chain-Risk/.github/SECURITY.md`](https://github.com/Chain-Risk/.github/blob/main/SECURITY.md)
- **Code of Conduct:** [`Chain-Risk/.github/CODE_OF_CONDUCT.md`](https://github.com/Chain-Risk/.github/blob/main/CODE_OF_CONDUCT.md)
- **Governance:** [`Chain-Risk/.github/GOVERNANCE.md`](https://github.com/Chain-Risk/.github/blob/main/GOVERNANCE.md)
- **Support:** [`Chain-Risk/.github/SUPPORT.md`](https://github.com/Chain-Risk/.github/blob/main/SUPPORT.md)

## Development

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./...
```

## License

Licensed under the [Apache License 2.0](LICENSE).
