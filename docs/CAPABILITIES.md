<p align="center">
  <img src="assets/oswald.jpg" alt="Oswald the Octopus — official mascot of Chain-Risk" width="120">
</p>

# ChainRisk-Lens Capabilities & Supported Providers

Welcome! If you're new to **ChainRisk-Lens**, this page gives you a plain-English overview of **what the tool does**, **every AI provider it supports**, **what formats it reads and writes**, and **where it stops on purpose**.

← Back to **[Home README](../README.md)** · CLI flags: **[`docs/USAGE.md`](USAGE.md)** · Internals: **[`docs/ARCHITECTURE.md`](ARCHITECTURE.md)** · Live Lab: **[`hackme.enc` Game](https://chain-risk.github.io/game.html)**

---

## What ChainRisk-Lens Can Do

| Capability | Command | Plain-English Summary |
| :--- | :--- | :--- |
| **Offline Impact Analysis** | `chainrisk-lens analyze <file\|-> --target <ref>` | Computes exact downstream blast radius, shortest paths, hop depths, reachable cycles, and matched CycloneDX `vulnerabilities[]` without any AI model or network access. |
| **CI Impact Gating** | `--fail-on-impact=<N>` | Exits deterministically with code `3` when downstream impact count is `>= N`. |
| **Evidence-Validated AI Explanations** | `chainrisk-lens investigate ...` | Sends bounded, immutable graph evidence to a local or cloud AI model and rejects any output citing unknown `bom-ref`s or unverified `cveIds[]`. |
| **Multi-Provider BYOC Auth** | `chainrisk-lens auth login\|status\|logout` | Securely saves user-owned cloud API keys via hidden TTY prompts (`0700` dir, `0600` symlink-refusing atomic store). Raw `--api-key` flags are rejected. |
| **Hybrid Local → Cloud Escalation** | `--fallback-provider <name>` | Tries a free local specialist first (e.g., fine-tuned Ollama) and escalates to a cloud provider only if the primary fails or fails structural validation. |
| **Read-Only Readiness Check** | `chainrisk-lens setup` | Reports OS, architecture, WSL status, offline engine readiness, and AI provider availability without printing secrets or invoking paid APIs. |
| **PR-Ready Outputs** | `--format human\|json\|markdown` | Emits terminal-sanitized human prose, `schemaVersion: "v1"` raw JSON, or PR-ready Markdown tables (`investigate`). |

---

## Supported AI Providers

Local free/fine-tuned models require **no login**. Cloud providers and non-loopback `openai-compat` endpoints require **explicit `--allow-remote`** plus user-owned credentials (via `chainrisk-lens auth login` or environment variable).

| Provider ID | Aliases | Default Base URL | Default Model | Default Key Env | Login Required? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ollama` | `local` | `http://localhost:11434` | `gemma4:e2b` | *(none)* | No (local/free) |
| `openai` | `gpt` | `https://api.openai.com/v1` | `gpt-4o-mini` | `OPENAI_API_KEY` | Yes (`--allow-remote`) |
| `grok` | `xai` | `https://api.x.ai/v1` | `grok-3-mini` | `XAI_API_KEY` | Yes (`--allow-remote`) |
| `claude` | `anthropic` | `https://api.anthropic.com` | `claude-sonnet-4-5` | `ANTHROPIC_API_KEY` | Yes (`--allow-remote`) |
| `gemini` | `google` | `https://generativelanguage.googleapis.com` | `gemini-2.5-flash` | `GEMINI_API_KEY` | Yes (`--allow-remote`) |
| `openai-compat` | `vllm`, `llamacpp`, `llama.cpp` | *(set `--api-url`)* | *(set `--model`)* | *(optional)* | Only if non-loopback |

---

## Supported Input & Output Formats

- **Input:** CycloneDX JSON (`bomFormat: "CycloneDX"`, file path or stdin `-`), including `metadata.component`, nested `components[]`, `group`, `purl`, `cpe`, `scope`, and `vulnerabilities[]`.
- **Rejected inputs:** XML SBOMs (exit `1` with JSON-only hint), invalid UTF-8, duplicate JSON keys, deep nesting (`> 64`), and files above `--max-file-size` (default `64 MiB`).
- **Output (`analyze`):** `human` (sanitized) or `json` (`schemaVersion: "v1"`, raw values).
- **Output (`investigate`):** `human` (sanitized), `json` (`schemaVersion: "v1"`), or `markdown` (PR-ready tables).

---

## Intentional Boundaries

ChainRisk-Lens stays small and auditable on purpose:

- **No SPDX, multi-service fleet, license checks, or SARIF yet** — use [`Chain-Risk/chainrisk`](https://github.com/Chain-Risk/chainrisk) for SPDX 2.3/3.0, `diff`, `chokepoints`, `metrics`, `fleet`, offline EPSS/KEV, copyleft checks, Mermaid, and SARIF v2.1.0.
- **No automatic model downloads or bundled weights** — bring your own local Ollama/fine-tuned model or cloud account.
- **No silent remote egress** — remote calls fail closed without `--allow-remote`.
- **No semantic hallucination guarantee** — structural checks guarantee cited `bom-ref`s and `cveIds[]` exist in the supplied evidence, not that arbitrary prose is mathematically entailed.
