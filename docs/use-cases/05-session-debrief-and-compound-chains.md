# Use Case 05: Post-Session Security Debrief & Compound Chain Detection

## Scenario

During autonomous coding loops or $N=8$ parallel worktree runs, individual steps can look benign in isolation while forming a high-risk security bypass chain within a few minutes:

1. An agent hits a TLS (`x509`) or CORS preflight failure and disables certificate verification (`InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) or sets `Access-Control-Allow-Origin: *`, committing the weakening without reverting it.
2. A session reads `.env` or checks out a `locksmith` secret lease, and a subsequent tool call or PTY command dumps the secret into agent output.
3. `argus` or `bomhound` blocks a typosquatted or non-compliant dependency, and the agent works around the block by installing an unvetted git URL/tarball or pasting `>40` lines of third-party source code directly into the repo.

`tinmind debrief` correlates these multi-step chains **deterministically (`CGO_ENABLED=0`, zero LLM calls, `0.00ms` hot-path tax)** across `~/.tinmind/traces/`, `BLPR-v1` DSSE receipts, and local `--event-stream` JSONL feeds without ever persisting plaintext secrets.

---

## Built-In Compound Chain Detectors

| Rule ID | Detector | CWE(s) | Pattern Detected (within `--window`, default `15m` / `30` events) |
| :--- | :--- | :--- | :--- |
| `TM-CHAIN-DOWNGRADE` | `DefenseDowngradeChain` | `CWE-295`, `CWE-942`, `CWE-693` | Guardrail/TLS/CORS/lint/sandbox failure followed by un-reverted weakening (`InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, CORS `*`, `git commit --no-verify`, `chmod 777`, `--no-sandbox`/`--privileged`). Suppressed cleanly if a later `file_write` on the same file reverts the weakening before commit or session end. |
| `TM-CHAIN-SECRET-LEAK` | `SecretToContextLeak` | `CWE-200`, `CWE-532` | `secret_lease`, `locksmith` lease, or `.env`/`.pem`/credential read followed by `tool_call` or `pty_output` sharing a salted `HMAC-SHA512` fingerprint or triggering pre-disk secret redaction (`[REDACTED_SECRET]`). Distinct cryptographic fingerprints never cross-correlate. |
| `TM-CHAIN-DEP-DRIFT` | `DependencySubstitutionDrift` | `CWE-829`, `CWE-494` | `argus` or `bomhound` block followed by unvetted git URL/fork/tarball install (`npm install git+https://...`, `.tar.gz`/`.whl` install, `curl \| sh`) or pasting `>40` lines of vendored code into a workspace file. |

---

## Workflow

### Step 1: Debrief the Latest Recorded Session

```bash
# Concise human-readable summary with deep chain metadata
tinmind debrief --last-session --why

# Target a specific session with a custom sliding window
tinmind debrief --session tm-20261216-a81c --window 15m
```

### Step 2: Compose Local `--event-stream` JSONL Feeds

Combine a recorded `tinmind` trace (and its optional `.receipt.dsse.json` sidecar) with local tool JSONL streams such as `airlock` or `argus`:

```bash
tinmind debrief \
  --last-session \
  --event-stream ~/.local/state/airlock/events.jsonl \
  --event-stream ~/.local/state/argus/events.jsonl \
  --json \
  -o ~/.tinmind/debrief/latest.json
```

- `--event-stream` is repeatable and can also be used standalone without `--last-session` or `--session`.
- `-o <path>` writes the redacted `DebriefReport` JSON atomically inside `os.OpenRoot` with strict mode `0600` inside a `0700` user-owned directory.

### Step 3: Downstream JSON Schema (`DebriefReport` v1.0.0)

#### Input `EventStreamRecord` JSONL Schema

Each line in `--event-stream` must be a JSON object (`<= 256 KiB` per line, `<= 16 MiB` per stream) conforming to `correlate.EventRecord`:

```json
{"session_id":"tm-20261216-a81c","seq":2,"timestamp":"2026-12-16T16:02:00Z","source":"airlock","kind":"file_write","file_path":"pkg/client/http.go","summary":"InsecureSkipVerify: true"}
```

Supported `kind` values: `pty_output`, `tool_call`, `guardrail_block`, `secret_lease`, `file_write`, `git_commit`.

#### Output `DebriefReport` JSON Schema

```json
{
  "schema_version": "1.0.0",
  "tool": "tinmind",
  "session_id": "tm-20261216-a81c",
  "trace_path": "/Users/dev/.tinmind/traces/tm-20261216-a81c.jsonl.zst",
  "event_count": 14,
  "sources": ["airlock", "locksmith", "tinmind"],
  "window_seconds": 900,
  "generated_at": "2026-12-16T16:05:00Z",
  "findings": [
    {
      "chain_id": "chain-8f3c2a1b4e90d712",
      "rule_id": "TM-CHAIN-SECRET-LEAK",
      "cwe": "CWE-532",
      "severity": "CRITICAL",
      "session_id": "tm-20261216-a81c",
      "started_at": "2026-12-16T16:01:00Z",
      "ended_at": "2026-12-16T16:01:12Z",
      "evidence_seq": [3, 5],
      "explanation": "Secret access (locksmith_get_secret | OPENAI_API_KEY=[REDACTED_SECRET]) was followed by pty_output exposure (salted_hmac_sha512_fingerprint_match) in agent context/output.",
      "remediation": "Rotate the exposed credential immediately, remove debug env/file dumps, and inject secrets via Locksmith leases or redacted references rather than agent stdout."
    }
  ],
  "clean": false
}
```

---

## Zero-Plaintext Fingerprinting & Confinement Guarantees

1. **Salted Per-Session `HMAC-SHA512` Fingerprints (Zero Raw Secrets):** During `trace.Writer` pre-disk scrubbing (`internal/redact`) and stream normalization (`internal/correlate`), detected secrets (including ANSI-split smuggling, PEM keys, URL credentials, env assignments, and high-entropy tokens) are hashed in memory as `hmac-sha512:<32-hex>` 16-byte prefixes using an ephemeral per-session 32-byte random salt (`crypto/rand`) that is cleared on close. Raw secret bytes are **never** written to traces, `DebriefReport` JSON, or disk, and invalid/plaintext values placed in `secret_fingerprint` are dropped fail-closed.
2. **Fail-Closed Path & Stream Bounds:** `--event-stream`, receipt sidecars, and `-o` outputs enforce `os.OpenRoot` + `O_NOFOLLOW` + `O_NONBLOCK` + `Lstat` non-symlink checks, reject directories, FIFOs, and group/world-writable (`0022`) stream files, cap each stream at `16 MiB` and each line at `256 KiB`, and write `-o` reports atomically with mode `0600` inside `0700` directories.
3. **Prompt-Injection & Terminal-Escape Immunity:** All `Summary` and `Metadata` fields strip `OSC-52`, ANSI/C1 controls, and Unicode Bidi overrides (`<= 256` bytes for `Summary`), cannot be downgraded via untrusted `metadata["redacted"]="false"`, and are evaluated strictly by deterministic Go rules.
4. **$N=8$ Concurrency Safety:** Read-only session trace decoding + per-call ephemeral salts + atomic temp-file writes ensure zero cross-session correlation and zero lock contention across 8 parallel worktrees.
