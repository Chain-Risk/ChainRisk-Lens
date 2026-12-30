<p align="center">
  <img src="assets/oswald.jpg" alt="Oswald the Octopus — official mascot of Chain-Risk" width="100">
</p>

# Stability & Compatibility Guarantees (`v1.0.0`)

As of **`v1.0.0`**, `chainrisk-lens` maintains the following compatibility contract across all `v1.x` releases.

← Back to **[Home README](../README.md)** · Usage: **[`docs/USAGE.md`](USAGE.md)** · Architecture: **[`docs/ARCHITECTURE.md`](ARCHITECTURE.md)**

---

## 1. JSON Output Schema (`schemaVersion: "v1"`)

- `analyze --format json` and `investigate --format json` emit `"schemaVersion": "v1"`.
- Existing top-level and nested field names will **not** be removed or change types within `v1.x`; additive optional fields may be added in minor releases.
- JSON output preserves raw values untouched by `internal/sanitize.Terminal`.
- Continuously verified by [`cmd/chainrisk-lens/schema_freeze_test.go`](../cmd/chainrisk-lens/schema_freeze_test.go).

## 2. CLI Exit Codes (`0–4`)

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or `--help`) |
| `1` | Runtime, parse, XML, or analysis error |
| `2` | Invalid CLI usage or flags |
| `3` | Policy threshold failed (`--fail-on-impact`, using `>= N`) |
| `4` | Configured resource limit exceeded |

## 3. Signed Release Artifacts

Tagged releases are built via GoReleaser v2 with `CGO_ENABLED=0 -trimpath` and SHA-pinned GitHub Actions:

- Static archives for Linux, macOS, and Windows (`amd64`/`arm64`)
- Syft SPDX SBOMs for every archive
- `checksums.txt` signed with keyless Cosign (`.sig` and `.pem`)

## 4. Credential Store Compatibility

BYOC credentials stored via `chainrisk-lens auth login` remain scoped to `0700` directories and `0600` symlink-refusing atomic files. Environment variables always remain supported alongside stored credentials.
