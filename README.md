<p align="center">
  <img src="ChainRisk_logo.png" alt="ChainRisk logo" width="440">
</p>

<h1 align="center">Explain the blast radius — without letting AI invent facts.</h1>

<p align="center">
  <strong>ChainRisk-Lens</strong> pairs deterministic CycloneDX JSON impact analysis with optional, evidence-validated AI explanations via local Ollama / fine-tuned models or bring-your-own-credentials (BYOC) cloud providers.
</p>

<p align="center">
  <a href="https://github.com/Chain-Risk/ChainRisk-Lens/actions/workflows/ci.yml"><img src="https://github.com/Chain-Risk/ChainRisk-Lens/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Chain-Risk/ChainRisk-Lens/releases/latest"><img src="https://img.shields.io/badge/release-v1.0.0-0ea5e9.svg" alt="Release v1.0.0"></a>
  <img src="https://img.shields.io/badge/go-1.25.0%2B-00ADD8.svg" alt="Go 1.25.0+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache 2.0 License"></a>
  <img src="https://img.shields.io/badge/dependencies-zero%20external-brightgreen.svg" alt="Zero External Dependencies">
  <img src="https://img.shields.io/badge/analyze-offline-lightgrey.svg" alt="Analyze Offline">
</p>

<p align="center">
  <strong>New here?</strong> Read the plain-English <a href="docs/CAPABILITIES.md"><strong>Capabilities &amp; Providers Guide</strong></a> ·
  Try the <a href="https://chain-risk.github.io/game.html"><strong>Interactive <code>hackme.enc</code> Game</strong></a> ·
  Visit <a href="https://chain-risk.github.io/"><strong>chain-risk.github.io</strong></a> →
</p>

---

## Why ChainRisk-Lens Exists

A dependency graph tells you *which* services are downstream. In a busy pull request, developers still ask: **"What is actually going on, and what needs our immediate attention?"**

Generic LLM wrappers guess component names or hallucinate CVE IDs. **ChainRisk-Lens separates truth from prose:**

1. **Deterministic core (`analyze`):** Computes exact downstream reachability, depths, shortest paths, cycles, and `vulnerabilities[]` from CycloneDX JSON — **100% offline, zero model, zero HTTP calls.**
2. **Evidence-validated AI layer (`investigate`):** Sends that immutable evidence to a local free/fine-tuned model (`ollama` / loopback `openai-compat`) or your own cloud account (`claude`, `gpt`, `grok`, `gemini`), then **verifies every cited `bom-ref` and `cveIds[]` entry against the supplied SBOM before printing a single line.**

- 🪶 **Zero bloat:** Pure Go standard library (`go 1.25.0+`), single static binary, zero external runtime dependencies.
- 🔒 **Privacy by default:** Cloud providers and remote endpoints refuse to send SBOM data unless you explicitly pass `--allow-remote` and supply your own credentials.
- 🔑 **Secure BYOC auth:** Hidden TTY prompt, `0700` directory, `0600` atomic symlink-refusing credential store, and raw `--api-key` CLI flags are rejected.
- 🔁 **Hybrid escalation:** Run a free local fine-tuned specialist first, and escalate to a cloud model via `--fallback-provider` only on failure or validation error.

---

## Meet Oswald the Octopus 🐙

<p align="center">
  <img src="docs/assets/oswald.jpg" alt="Oswald the Octopus — official mascot of Chain-Risk" width="220">
</p>

Say hello to **Oswald the Octopus**, the official mascot of the **Chain-Risk** organization! With eight tentacles wrapped around your dependency graph and a shield against sneaky supply-chain surprises, Oswald keeps an eye on every connection — and makes sure every AI claim cites real SBOM evidence before it reaches your terminal or PR.

---

## See It in Action (Visual Demo)

```mermaid
flowchart LR
    SBOM["CycloneDX JSON\n(file or stdin '-')"] --> GRAPH["Deterministic Graph\n(internal/sbom + graph)"]
    GRAPH --> BFS["Impact Analysis\n(depths, paths, cycles, vulns)"]
    BFS -->|"analyze (100% offline)"| OUT1["human · json (v1)\nexit 0–4"]
    BFS -->|"investigate (optional)"| AI["ollama / fine-tuned\nOR claude · gpt · grok · gemini"]
    AI --> CHECK{"Verify bom-refs\n& cveIds[]"}
    CHECK -->|"valid"| OUT2["human · json (v1) · markdown\n(sanitized prose)"]
    CHECK -->|"invalid / failed"| FB["Optional --fallback-provider\n(or fail closed)"]
    style SBOM fill:#0f172a,color:#fff,stroke:#0ea5e9
    style CHECK fill:#f59e0b,color:#111,stroke:#92400e
    style OUT2 fill:#183d8e,color:#fff,stroke:#9eb7f8
```

> **Want to test-drive commands before installing?** Play the browser-based **[`hackme.enc` Investigation Game](https://chain-risk.github.io/game.html)** using real `chainrisk` and `chainrisk-lens` commands.

---

## 30-Second Quick Start

### Install Latest Release

```bash
# Build static binary from source (zero CGO, zero external deps)
git clone https://github.com/Chain-Risk/ChainRisk-Lens.git
cd ChainRisk-Lens
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o chainrisk-lens ./cmd/chainrisk-lens
./chainrisk-lens version
```

*(Signed cross-platform static archives for Linux, macOS, and Windows + SPDX SBOMs and Cosign checksums are published at [Releases / Latest](https://github.com/Chain-Risk/ChainRisk-Lens/releases/latest).)*

### Everyday Scenarios

#### 1. Check environment & provider readiness (`setup`)
```bash
chainrisk-lens setup
```

#### 2. Run deterministic offline analysis (`analyze`)
```bash
chainrisk-lens analyze testdata/minimal-cyclonedx.json --target library@2.3.4
chainrisk-lens analyze testdata/minimal-cyclonedx.json --target library@2.3.4 --allow-dangling --format json

# Pipe CycloneDX JSON straight from Trivy or Syft
trivy fs --format cyclonedx . | chainrisk-lens analyze - --target pkg-ref --fail-on-impact=5
```

#### 3. Investigate locally with Ollama or your fine-tuned model (free, zero login)
```bash
chainrisk-lens investigate testdata/minimal-cyclonedx.json \
  --target library@2.3.4 \
  --allow-dangling \
  --provider ollama \
  --model chainrisk-lens-ft:v1 \
  --format markdown \
  --question "What is going on and what needs immediate attention?"
```

#### 4. Sign in securely for BYOC cloud providers (`auth`)
```bash
chainrisk-lens auth login --provider claude
chainrisk-lens auth status

chainrisk-lens investigate testdata/minimal-cyclonedx.json \
  --target library@2.3.4 \
  --provider claude \
  --allow-remote \
  --format markdown \
  --question "Which downstream services are exposed first?"
```

#### 5. Hybrid mode: local specialist first, cloud fallback only if needed
```bash
chainrisk-lens investigate testdata/minimal-cyclonedx.json \
  --target library@2.3.4 \
  --provider ollama --model chainrisk-lens-ft:v1 \
  --fallback-provider claude --allow-remote \
  --format json \
  --question "Summarize downstream risk and immediate next steps."
```

---

## Documentation Hub

The home README stays concise on purpose. Jump straight to the guide you need:

| Guide | What's Inside |
| :--- | :--- |
| **[`docs/CAPABILITIES.md`](docs/CAPABILITIES.md)** | **Start here if you're new!** Plain-English overview, supported AI providers & default models, CycloneDX input/output formats, and intentional boundaries. |
| **[`docs/USAGE.md`](docs/USAGE.md)** | Every command (`analyze`, `investigate`, `auth`, `setup`, `version`), complete flag table, BYOC login workflow, hybrid fallback, exit codes `0–4`, and `chainrisk` pairing. |
| **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** | Pipeline diagrams, package layout, evidence verification (`bom-ref` + `cveIds[]`), prompt budgeting, HTTP & file-I/O safety boundaries, and fuzz targets. |
| **[`docs/STABILITY.md`](docs/STABILITY.md)** | `v1.0.0` stability contract (`schemaVersion: "v1"`, exit codes `0–4`, raw JSON vs sanitized text, signed GoReleaser archives & SBOMs). |
| **[Website & Docs](https://chain-risk.github.io/docs.html)** | Unified Chain-Risk docs hub with live search across `chainrisk`, `ChainRisk-Lens`, and `OpenMachine`. |
| **[Interactive Game](https://chain-risk.github.io/game.html)** | Self-hosted `Case File: hackme.enc` browser lab for practicing CLI & Lens investigation. |

---

## Verified Test Coverage

Measured on `main` (`linux/amd64`, Go `1.25.0`, `go test -cover ./...`):

| Package | Statement Coverage |
| :--- | :--- |
| `internal/sanitize` | `98.6%` |
| `internal/analysis` | `93.0%` |
| `internal/investigation` | `89.2%` |
| `internal/graph` | `87.7%` |
| `internal/safeout` | `77.4%` |
| `internal/sbom` | `75.2%` |
| `internal/agent` | `74.6%` |
| `cmd/chainrisk-lens` | `70.8%` |
| `internal/auth` | `44.0%` |

---

## How ChainRisk-Lens Fits With Your Tools

| Tool | What it answers |
| :--- | :--- |
| **[`Chain-Risk/chainrisk`](https://github.com/Chain-Risk/chainrisk)** | *"If this package breaks or has a CVE, **what else gets hit** across SPDX/CycloneDX SBOMs or fleets?"* |
| **`Chain-Risk/ChainRisk-Lens`** | *"Explain this blast radius in plain English using evidence-verified local or BYOC AI."* |
| **[`Chain-Risk/OpenMachine`](https://github.com/Chain-Risk/OpenMachine)** | *"Isolate risky builds and investigations inside a disposable Firecracker microVM."* |

All three projects share the **Chain-Risk** focus on security boundaries, minimal trusted bases, and Apache 2.0 open governance.

---

## Development

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
go test -run=^$ -fuzz=FuzzParse -fuzztime=3s ./internal/sbom
go test -run=^$ -fuzz=FuzzTerminal -fuzztime=3s ./internal/sanitize
go test -run=^$ -fuzz=FuzzBuildGraph -fuzztime=3s ./internal/graph
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./...
```

---

## Community, Governance & License

- **Contributing:** [`Chain-Risk/.github/CONTRIBUTING.md`](https://github.com/Chain-Risk/.github/blob/main/CONTRIBUTING.md) (DCO `git commit -s` required)
- **Security Policy:** [`Chain-Risk/.github/SECURITY.md`](https://github.com/Chain-Risk/.github/blob/main/SECURITY.md)
- **Code of Conduct:** [`Chain-Risk/.github/CODE_OF_CONDUCT.md`](https://github.com/Chain-Risk/.github/blob/main/CODE_OF_CONDUCT.md)
- **Governance:** [`Chain-Risk/.github/GOVERNANCE.md`](https://github.com/Chain-Risk/.github/blob/main/GOVERNANCE.md)

Maintained by **Suman Mandal** ([@jijo-OO7](https://github.com/jijo-OO7)) under the **[Apache License 2.0](LICENSE)**.
