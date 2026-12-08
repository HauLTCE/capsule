# AGENTS.md — `capsule` CLI Reference

Time-travel flight recorder: capture failing HTTP requests, touched SQLite rows, git diff, and scrubbed env config into a `.capsule` archive and replay bugs locally.

## Global Flags
- `--version` — Print `capsule <version>`.
- `-h, --help` — Show help.
- Env var `CAPSULE_SIGN_KEY` — HMAC-SHA256 key for signing/verifying archives (prefer over `--sign-key`).

## Commands & Flags

### `capsule proxy --target <URL> [options]`
Record live HTTP traffic in front of a local server (blocks until stopped or `--duration` expires).
- `--target <URL>` **(required)** — Upstream server URL (e.g. `http://127.0.0.1:8000`).
- `--host <HOST>` — Listen host (default: `127.0.0.1`).
- `--port <INT>` — Listen port (default: `8080`).
- `--db <PATH>` — Local SQLite DB path to associate.
- `--state-dir <PATH>` — State directory (default: `.capsule_state`).
- `--duration <FLOAT>` — Auto-stop after N seconds (default: `0.0`, run until interrupted).

### `capsule pack [options]`
Bundle recent HTTP traffic, touched DB rows, git diff, and scrubbed env into a `.capsule` file.
- `--last-error` — Select most recent failed request (status >= 400 or exception; **default**).
- `--all-requests` / `--latest` — Select latest request even if it succeeded (mutually exclusive with `--last-error`).
- `--time <FLOAT>` — Capture window in seconds (default: `30.0`).
- `-o, --out <PATH>` — Output file (default: `checkout_bug.capsule`).
- `--state-dir <PATH>` — Path to `.capsule_state` directory.
- `--repo <PATH>` — Local git repo / project root (default: `.`).
- `--db <PATH>` — Explicit SQLite DB path (auto-discovered if omitted).
- `--env-file <PATH>` — Extra `.env` file to scrub and include (repeatable).
- `--redact-key <KEY>` — Extra key name to redact (repeatable).
- `--strict-redact` — Replace secrets with literal `[REDACTED]` instead of deterministic category+hash tags.
- `--sign-key <SECRET>` — HMAC-SHA256 signing key (prefer `CAPSULE_SIGN_KEY`).
- `--format {binary,json}` — Archive format (default: `binary`).
- `--json` — Emit machine-readable JSON output.

### `capsule replay <capsule_file> [options]`
Reconstruct DB state, git diff, and env config from a `.capsule` file and replay the request.
- `capsule_file` **(required)** — Path to `.capsule` file.
- `--target <URL>` — Running server base URL to fire the request against.
- `--sandbox-dir <PATH>` — Directory to materialize the replay workspace into.
- `--repo <PATH>` — Local git repo to clone base commit from.
- `--spawn-cmd <CMD>` — Command to start the web server inside the sandbox.
- `--all-requests` — Replay all preceding requests in the window before the crashing request.
- `--keep-sandbox` — Keep temp sandbox directory on disk after replay.
- `--sign-key <SECRET>` — HMAC-SHA256 verification key (prefer `CAPSULE_SIGN_KEY`).
- `-q, --quiet` — Suppress full stack trace output.
- `--json` — Emit machine-readable JSON output.

### `capsule inspect <capsule_file> [options]`
Inspect a `.capsule` archive safely without executing code.
- `capsule_file` **(required)** — Path to `.capsule` file.
- `--section {all,http,db,git,env}` — Section to display (default: `all`).
- `--sign-key <SECRET>` — HMAC verification key (prefer `CAPSULE_SIGN_KEY`).
- `--json` — Emit JSON output.

### `capsule diff <capsule_1> <capsule_2> [options]`
Compare two `.capsule` files across HTTP, DB rows, Git state, and Env config.
- `capsule_1`, `capsule_2` **(required)** — Paths to the two `.capsule` files.
- `--sign-key <SECRET>` — HMAC verification key.
- `--json` — Emit JSON output.

### `capsule demo [options]`
Run a self-contained local demo that packs and replays a sample bug.
- `--demo-dir <PATH>` — Directory for demo project.
- `--out <PATH>` — Output `.capsule` file (default: `checkout_bug.capsule`).
- `--time <FLOAT>` — Time window in seconds (default: `30.0`).
- `--json` — Emit JSON output.

### `capsule doctor [--json]`
Check system readiness (git, environment). Exits `0` if ready, `1` otherwise.

## Exit Codes & Agent Rules
- Always pass `--json` when parsing results.
- `capsule replay` exits **`0`** when the bug is **reproduced** and **`1`** when **not** reproduced (after fixing a bug, verify `reproduced: false` / exit `1`).
- General CLI errors exit `1` or `2`.
