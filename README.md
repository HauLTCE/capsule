# Capsule (`capsule`)

**Time-travel flight recorder and localhost crash reproduction CLI.**

When a request fails on your localhost, run:

```bash
capsule pack --last-error --time 30 --out checkout_bug.capsule
```

Capsule bundles the last 30 seconds of your application's state—the exact incoming HTTP request, the specific local SQLite database rows that request touched (plus foreign-key dependencies), your local Git state (`HEAD`, branch, staged/unstaged `git diff`, and untracked files), and your environment/config files (with secrets automatically scrubbed)—into an integrity-verified `.capsule` file.

> **Security warning:** A capsule can contain sensitive application context even after redaction. Review it with `capsule inspect` before sharing. Treat capsules as untrusted input and only replay them in an isolated environment. Use `--strict-redact` when deterministic redaction hashes are not appropriate.

Drop that `.capsule` file in chat, and your teammate runs:

```bash
capsule replay checkout_bug.capsule
```

Capsule materializes an isolated sandbox workspace with your exact code diff, seeds a temporary SQLite database with the exact touched rows, applies the scrubbed environment configuration, fires the exact failing HTTP request, and can reproduce the crash locally.

## Key Features

- **Precision touched-row extraction (`DatabaseSnapshotter`)**: Intercepts SQL queries via `SQLiteTracer` and correlates HTTP path/query/JSON body identifiers to extract only the specific rows touched by the failing request (plus foreign-key parent rows), along with table DDL and indexes.
- **Multi-layered secret scrubbing (`SecretScrubber`)**: Scrubs `.env` files, selected OS environment variables, HTTP headers (`Authorization`, `Cookie`, `X-Api-Key`), URLs/connection strings, request/response bodies, and database columns using key patterns, token signatures, Luhn credit-card validation, and entropy analysis.
- **Git state capture and isolated replay (`GitCapturer` / `GitReplayer`)**: Captures `HEAD`, branch name, staged/unstaged diffs, and untracked source files, reconstructing them inside an isolated temporary workspace.
- **Compact binary format with integrity verification (`CapsuleSerializer`)**: Packs capsules with an 80-byte binary header, level-9 zlib compression, SHA-256 payload checksums, and optional HMAC-SHA256 signatures (`--sign-key`).
- **Zero-code reverse proxy and WSGI middleware (`FlightRecorder`)**: Record localhost traffic with the drop-in `CapsuleWSGIMiddleware` or language-agnostic `capsule proxy`.

## Installation

Requires Python 3.9 or newer. Install the CLI in editable mode for development:

```bash
python -m pip install -e .
```

Then verify the installation:

```bash
capsule doctor
```

## Quick Start

```bash
# Run the built-in live e-commerce checkout crash demo.
# The generated project is written outside this repository by default.
capsule demo --out checkout_bug.capsule

# Pack the most recent error from the last 30 seconds.
capsule pack --last-error --time 30 --out checkout_bug.capsule

# Replay and reproduce the exact crash in a temporary sandbox.
capsule replay checkout_bug.capsule

# Inspect a capsule before sharing it.
capsule inspect checkout_bug.capsule

# Diff two capsules.
capsule diff working.capsule checkout_bug.capsule
```

Run the test suite with:

```bash
python -m unittest discover -s tests -p "test_*.py"
```

## Development

The repository intentionally ignores generated `.capsule` archives, `.capsule_state/`, local databases, environment files, virtual environments, caches, logs, and build output. Do not commit credentials or real production data. Use `.env.example` for non-secret configuration examples.

## License

GPL-3.0-or-later
