<p align="center">
  <img src="assets/oswald.jpg" alt="Oswald the Octopus — official mascot of Chain-Risk" width="100">
</p>

# ChainRisk-Lens Usage & CLI Reference

Complete technical reference for installing, authenticating, configuring, and running `chainrisk-lens` `v1.0.0`.

← Back to **[Home README](../README.md)** · Capabilities: **[`docs/CAPABILITIES.md`](CAPABILITIES.md)** · Stability: **[`docs/STABILITY.md`](STABILITY.md)**

---

## Installation

### Build from Source (Static, No CGO)

```bash
git clone https://github.com/Chain-Risk/ChainRisk-Lens.git
cd ChainRisk-Lens
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chainrisk-lens ./cmd/chainrisk-lens
./chainrisk-lens version
```

### Pre-Built Signed Releases

Static archives for Linux, macOS, and Windows (`amd64`/`arm64`), SPDX SBOMs, `checksums.txt`, and Cosign signatures are available on [GitHub Releases](https://github.com/Chain-Risk/ChainRisk-Lens/releases/latest).

---

## Commands

| Command | Usage | Purpose |
| :--- | :--- | :--- |
| `analyze` | `chainrisk-lens analyze <sbom-file\|-> --target <BOM-REF> [options]` | Deterministic offline downstream impact analysis (`human` or `json`). |
| `investigate` | `chainrisk-lens investigate <sbom-file\|-> --target <BOM-REF> --question <text> [options]` | Request and validate a structured explanation from a local or cloud AI provider. |
| `auth` | `chainrisk-lens auth <login\|status\|logout> [--provider <name>] [--from-stdin] [--all]` | Manage BYOC credentials securely (`0700` dir, `0600` symlink-refusing atomic store). |
| `setup` | `chainrisk-lens setup [--provider <name>] [--model <tag>] [--api-url <url>] [--api-key-env <VAR>]` | Read-only environment and AI provider readiness check (never prints secret values). |
| `version` | `chainrisk-lens version` | Print `chainrisk-lens <Version> (commit: <Commit>, date: <Date>)`. |

---

## Flags (`analyze` / `investigate`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--target <BOM-REF>` | *(required once)* | Target component `bom-ref`. |
| `--format human\|json[\|markdown]` | `human` | `analyze`: `human` or `json`. `investigate`: adds `markdown`. JSON emits `"schemaVersion": "v1"`. |
| `--fail-on-impact <N>` | *(unset)* | `analyze`: exit `3` when downstream impact `>= N` (excludes target). |
| `--output <path>` | stdout | Write atomically via `internal/safeout` (refuses symlinks), or `-` for stdout. |
| `--root-dir <dir>` | *(unset)* | Confine input reads and `--output` writes to `<dir>` using `os.Root`. |
| `--no-follow` | `false` | Refuse symlinks on input files (`O_NOFOLLOW` on Unix; Lstat fallback on non-Unix). |
| `--max-file-size <bytes>` | `67108864` (64 MiB) | Maximum input size (`0` uses default). |
| `--allow-dangling` | `false` | Skip unresolved dependency refs instead of failing (reports `danglingSkipped` in JSON). |
| `--no-color` | `false` | Disable colored output (also respects non-empty `NO_COLOR`). |
| `--question <text>` | *(required once)* | `investigate`: question to answer from validated evidence. |
| `--max-prompt-impacts <N>` | `50` | `investigate`: maximum impacted dependents embedded in the prompt. |
| `--provider <name>` | `ollama` | `ollama`\|`local`, `openai`\|`gpt`, `grok`\|`xai`, `claude`\|`anthropic`, `gemini`\|`google`, or `openai-compat`. |
| `--model <tag>` | provider default | Model identifier for the selected provider. |
| `--api-url <url>` | provider default | Base URL override (`https://` required for non-loopback endpoints). |
| `--ollama-url <url>` | `http://localhost:11434` | Alias for `--api-url` when using `--provider ollama`. |
| `--api-key-env <VAR>` | provider default | Env var holding the API key. Raw `--api-key` flags are rejected. |
| `--allow-remote` | `false` | Explicitly permit sending SBOM evidence to cloud or non-loopback endpoints. |
| `--max-tokens <N>` | `1024` | Maximum output tokens requested from the model. |
| `--fallback-provider <name>` | *(unset)* | Escalation provider used only if primary fails or fails validation. |
| `--fallback-model <tag>` | provider default | Model override for fallback provider. |
| `--fallback-api-url <url>` | provider default | Base URL override for fallback provider. |
| `--fallback-api-key-env <VAR>` | provider default | API key env var override for fallback provider. |
| `-h`, `--help` | — | Print help to `stderr` and exit `0`. |

Use `--` before filenames starting with `-`. A single `-` reads CycloneDX JSON from stdin.

---

## BYOC Authentication Workflow

Local `ollama` and loopback `openai-compat` servers require **no login**. For cloud providers:

```bash
# Interactive hidden TTY login (saved with mode 0600 inside a 0700 directory)
chainrisk-lens auth login --provider claude

# Non-interactive login from secret manager / stdin
printf '%s' "$ANTHROPIC_API_KEY" | chainrisk-lens auth login --provider claude --from-stdin

# Inspect stored state (never prints secret values)
chainrisk-lens auth status

# Remove one or all stored credentials
chainrisk-lens auth logout --provider claude
chainrisk-lens auth logout --all
```

---

## Pairing With `chainrisk` CLI

Keep deterministic CI gates 100% offline with `chainrisk`, and generate grounded developer briefings with `chainrisk-lens`:

```bash
chainrisk diff base.cdx.json head.cdx.json --policy .chainrisk.json --format markdown > diff.md
chainrisk-lens investigate head.cdx.json \
  --target pkg-ref \
  --allow-dangling \
  --provider ollama \
  --model chainrisk-lens-ft:v1 \
  --format markdown \
  --question "What is going on and what needs immediate attention?" > lens.md
```

---

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or `--help`) |
| `1` | Runtime, parse, XML, or analysis error |
| `2` | Invalid CLI usage or flags |
| `3` | Policy threshold failed (`--fail-on-impact`, using `>= N`) |
| `4` | Configured resource limit exceeded |
