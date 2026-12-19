# `tinmind` (`bonjoski/tinmind`)

[![CI](https://github.com/bonjoski/tinmind/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/tinmind/actions/workflows/ci.yml)
[![Paved-Road](https://github.com/bonjoski/tinmind/actions/workflows/paved-road.yml/badge.svg)](https://github.com/bonjoski/tinmind/actions/workflows/paved-road.yml)
[![CodeQL](https://github.com/bonjoski/tinmind/actions/workflows/codeql.yml/badge.svg)](https://github.com/bonjoski/tinmind/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/bonjoski/tinmind?color=blue)](https://github.com/bonjoski/tinmind/releases)
[![Go Version](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg?logo=go)](https://golang.org)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![Sigstore Cosign](https://img.shields.io/badge/Signed_with-Sigstore_Cosign-blueviolet.svg)](https://docs.sigstore.dev)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Zero-SaaS](https://img.shields.io/badge/SaaS-Zero_(100%25_Local)-blueviolet.svg)](#security--operational-guarantees)

> [!NOTE]
> **Developer Tooling & Safe Harbor Scope:** `tinmind` is a 100% local, single-developer workstation utility built on standard OS PTY and filesystem primitives with zero cloud backends, zero network sockets, and zero enterprise fleet telemetry.

> **Sovereign Local PTY Flight Recorder & Deterministic TTY Replay for Autonomous Coding Agents.**  
> *The Feruchemical twin to [`coppermind`](https://github.com/bonjoski/coppermind): while `coppermind` stores long-term knowledge, `tinmind` captures raw sensory PTY streams and replays them safely on demand.*

```mermaid
flowchart LR
    Agent["Coding Agent / CLI<br/>(tinmind record -- <cmd>)"] --> Ring["16 MiB Ring Buffer<br/>(~105 ns/op, 0 allocs)"]
    Ring --> Redact["Pre-Disk Secret &<br/>Entropy Scrubber"]
    Redact --> Store[("~/.tinmind/traces/<br/>*.jsonl.zst (0600, OpenRoot)")]
    Aegis["aegisbox learn / test"] --> Store
    Store --> Replay["tinmind replay <id><br/>(--safe-ansi default)"]
    Store --> Debrief["tinmind debrief<br/>(Compound Chain Detector)"]
    Store --> CM["coppermind ingest-tinmind<br/>(dead_end -> fix graph)"]
```

- **Sub-0.05ms PTY Hot Path:** Non-blocking 16 MiB circular ring buffer decouples terminal I/O from compression and disk I/O — child sessions never stall.
- **Pre-Disk Secret Redaction:** Scrubs API keys, PEM blocks, Bearer/JWT tokens, and high-entropy secrets (`>4.2 bits/char`) *before* bytes touch disk (`0600` inside `0700` `os.OpenRoot`).
- **Safe-ANSI Replay by Default:** Strips `OSC-52` clipboard writes, DCS/APC/PM sequences, C1 controls, and Unicode Bidi overrides while keeping terminal colors intact.
- **Deterministic Compound Chain Debrief (`tinmind debrief`):** Correlates `DefenseDowngradeChain`, `SecretToContextLeak` (via salted `HMAC-SHA512` secret fingerprints with zero raw secret storage), and `DependencySubstitutionDrift` across traces, `BLPR-v1` receipts, and bounded (`<=16 MiB`) `--event-stream` JSONL feeds.
- **Ecosystem Native:** Replays [`aegisbox`](https://github.com/bonjoski/aegisbox) traces (`~/.flightdeck/traces/*.jsonl`) out of the box, exports `<=16 MiB` post-mortems straight into `coppermind ingest-tinmind`, and emits `BLPR-v1` DSSE receipts.
- **100% Local Safe Harbor:** Zero network sockets, zero cloud telemetry, zero Touch ID stalls across $N=8$ parallel worktrees.

---

## Install

```bash
brew install bonjoski/tap/tinmind
```

Or build from source (Go 1.27+):

```bash
go install github.com/bonjoski/tinmind/cmd/tinmind@latest
```

---

## 💡 Core Use Cases & Recipes

### 1. Record Any Coding Agent or Build Loop

```bash
# Record an interactive agent or test run (strict '--' delimiter prevents flag smuggling)
tinmind record -- go test ./...
tinmind record --session-id feat-auth -- claude
tinmind record --receipt -q -- go test ./...   # prints bare trace_id + emits BLPR-v1 DSSE receipt
```

Sample `tinmind record -- go test ./...` output (STDERR):

```text
● tinmind: recorded tm-20261214-a81c (42 events, exit 0)
  Replay: tinmind replay tm-20261214-a81c
```

### 2. Replay a Derailed Session or `aegisbox` Kata Trace Safely

```bash
# List recent recordings (or replay the latest primary trace; add --include-legacy for ~/.flightdeck/traces)
tinmind list
tinmind replay latest --speed 2.0

# Verify BLPR-v1 ML-DSA-87 + SHA-512 receipt integrity before trusting or exporting a trace
tinmind verify latest --json

# Step through failures interactively (requires a TTY; fails closed exit 2 in CI)
tinmind replay tm-20261127-a81c --step --failures-only
```

### 3. Feed Failure → Fix Post-Mortems Straight into `coppermind`

```bash
tinmind export latest --for-coppermind -o - | coppermind ingest-tinmind -
```

### 4. Debrief Sessions for Compound Security Bypass Chains

```bash
# Correlate the latest session trace deterministically (0.00ms hot-path tax, zero LLM calls)
tinmind debrief --last-session --why

# Compose local Airlock/Argus JSONL event streams and emit a mode-0600 JSON DebriefReport
tinmind debrief --last-session \
  --event-stream ~/.local/state/airlock/events.jsonl \
  --json -o ~/.tinmind/debrief/latest.json
```

See [docs/use-cases/05-session-debrief-and-compound-chains.md](docs/use-cases/05-session-debrief-and-compound-chains.md) for the compound chain rules (`TM-CHAIN-DOWNGRADE`, `TM-CHAIN-SECRET-LEAK`, `TM-CHAIN-DEP-DRIFT`), `DebriefReport` JSON schema, and zero-plaintext salted `HMAC-SHA512` fingerprint guarantees.

### 5. PPMS v1 Policy Manifest & EPVP 1.0 Validation

```bash
# Emit Tinmind's canonical PPMS v1 manifest or validate EPVP 1.0 policy envelopes via stdin
tinmind policy manifest --json
echo '{"protocol_version":"1.0","tool":"tinmind","policy":{"fail_closed_redaction":true,"strip_ansi_escape":true}}' | tinmind policy validate --stdin
```

### 6. Inspect, Verify & Prune Local Storage

```bash
tinmind inspect latest --failures-only --json
tinmind prune --max-mb 500 --max-days 7 --dry-run --json
tinmind doctor --fix --dry-run --json
```

See [docs/use-cases/01-debugging-derailed-agent-swarms.md](docs/use-cases/01-debugging-derailed-agent-swarms.md) for a complete multi-agent debugging walkthrough.

---

## Security & Operational Guarantees

| Invariant | Guarantee |
| :--- | :--- |
| **Hop Tax** | `<0.05ms` ring buffer enqueue on PTY writes; disk stalls drop oldest frame cleanly |
| **Concurrency ($N=8$)** | Per-session `O_CREAT\|O_EXCL` trace files + non-blocking `flock` FIFO pruner; 0 Touch ID stalls |
| **Pre-Disk Privacy** | Regex + Shannon entropy (`>4.2`) + ANSI-split smuggling defense + salted `HMAC-SHA512` secret fingerprints (`0` plaintext stored) |
| **Replay Safety** | `--safe-ansi` default-on strips `OSC-52`, DCS, APC, PM, C1, and Bidi overrides; 64 MiB zstd bomb cap |
| **Path Confinement** | Go `os.OpenRoot` + `O_NOFOLLOW` + `Lstat` symlink refusal + `16 MiB` stream cap + mode `0600` debrief outputs |

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
