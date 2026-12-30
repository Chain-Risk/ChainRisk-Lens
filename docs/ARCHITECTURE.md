<p align="center">
  <img src="assets/oswald.jpg" alt="Oswald the Octopus — official mascot of Chain-Risk" width="100">
</p>

# ChainRisk-Lens Architecture

This document explains how `chainrisk-lens` works internally so contributors and security reviewers can reason about data flow, validation rules, and trust boundaries.

← Back to **[Home README](../README.md)** · Usage: **[`docs/USAGE.md`](USAGE.md)** · Stability: **[`docs/STABILITY.md`](STABILITY.md)**

---

## High-Level Pipeline

```mermaid
flowchart TD
    IN["CycloneDX JSON SBOM\n(file path or stdin '-')"] --> SBOM["internal/sbom\nSafe open, UTF-8, XML reject,\ndepth/count/dup-key caps, nested components[]"]
    SBOM --> GRAPH["internal/graph\nbom-ref keyed, dedup edges,\noptional AllowDangling"]
    GRAPH --> BFS["internal/analysis\nBFS shortest paths, depths,\ncycle detection, vulns[]"]
    BFS -->|"analyze (offline)"| AOUT["human (sanitized) | json (v1 raw)"]
    BFS -->|"investigate (optional)"| INV["internal/investigation\nImmutable path-aware evidence + prompt budget"]
    INV --> AGENT["internal/agent\nStructuredModel adapters:\nollama | openai | grok | claude | gemini | openai-compat"]
    AUTH["internal/auth\n0700 dir / 0600 atomic store\n+ hidden TTY prompt"] -.-> AGENT
    AGENT --> VERIFY["Evidence Verification\nStrict JSON, dup-key reject,\nbom-ref & cveIds[] check"]
    VERIFY -->|"pass"| IOUT["human | json (v1) | markdown"]
    VERIFY -->|"fail + --fallback-provider"| FB["FallbackInvestigator\n(single controlled escalation)"]
    FB --> VERIFY
```

---

## Package Layout

| Package | Responsibility |
| :--- | :--- |
| `cmd/chainrisk-lens` | CLI parsing (`main.go`), read-only diagnostics (`setup.go`), BYOC auth subcommands (`auth.go`), exit codes `0–4`. |
| `internal/sbom` | Bounded CycloneDX JSON decoder (`metadata.component`, nested `components[]`, `group`/`purl`/`cpe`/`scope`, `vulnerabilities[]`), XML rejection, `O_NOFOLLOW` open helpers. |
| `internal/graph` | `bom-ref`-keyed graph builder, edge deduplication, nil-safe receivers, `NewWithOptions(AllowDangling)`. |
| `internal/analysis` | Target-centric BFS (target depth `0`, impacts from depth `1`), deterministic shortest paths, cycle reporting, `FromAnalysisWithVulns`. |
| `internal/investigation` | Immutable evidence snapshot, prompt construction with impact/vulnerability budgeting (`--max-prompt-impacts`), strict verification of cited `bom-ref`s and `cveIds[]`. |
| `internal/agent` | `Model` interface, provider registry (`provider.go`), adapters (`ollama.go`, `openai_compat.go`, `anthropic.go`, `gemini.go`), shared HTTP hardening (`http_util.go`), `FallbackInvestigator` (`fallback.go`). |
| `internal/auth` | Secure BYOC credential store (`store.go`), Unix/Windows hidden password prompts (`prompt_unix.go`, `prompt_windows.go`). |
| `internal/safeout` | Atomic, symlink-refusing file writer with optional `os.Root` confinement. |
| `internal/sanitize` | Terminal control/ANSI/bidi escaping for plain-text `stdout`/`stderr` including model prose. |

---

## Key Security Boundaries

1. **Zero external Go runtime dependencies:** Pure Go stdlib (`go.mod` only declares `module` and `go 1.25.0`).
2. **Untrusted SBOM & model inputs:** Evidence JSON is framed explicitly as untrusted data; model responses are capped at `4 MiB`, reject duplicate JSON keys and unknown fields, and must only cite supplied `bom-ref`s and `cveIds[]`.
3. **HTTP hardening:** All provider clients disable proxies (`Proxy: nil`), reject redirects (`http.ErrUseLastResponse`), and enforce explicit `--allow-remote` for cloud or non-loopback endpoints.
4. **File safety:** `--root-dir` confines reads/writes via `os.Root`, `--no-follow` uses `O_NOFOLLOW` on Unix, and `--output` writes atomically without following symlinks.
5. **Continuous fuzzing:** `FuzzParse` (`internal/sbom`), `FuzzTerminal` (`internal/sanitize`), and `FuzzBuildGraph` (`internal/graph`) run on every CI build alongside `golangci-lint` v2.16.0 and `govulncheck`.
