# capsule

[![PyPI](https://img.shields.io/pypi/v/capsule-dev)](https://pypi.org/project/capsule-dev/)
[![Python](https://img.shields.io/pypi/pyversions/capsule-dev)](https://pypi.org/project/capsule-dev/)
[![License: GPL-3.0](https://img.shields.io/github/license/HauLTCE/capsule)](LICENSE)

Sometimes a bug only exists on one person's localhost. The request was made with a particular header, the database had one particular row, a feature flag was set in a local `.env`, and the working tree had an uncommitted change that never made it into a commit.

Asking someone else to reproduce that usually means sending a stack trace, a database dump, a list of environment variables, and a vague description of what they clicked. `capsule` records the useful part of that state and packages it into a small, integrity-checked archive that can be inspected and replayed somewhere else.

> **Read this before sharing a capsule:** redaction is a safety layer, not a proof that an archive is safe to publish. Inspect the result, use `--strict-redact` when needed, and never put real production data into a capsule just to test the tool.

## Get started

`capsule` requires Python 3.9 or newer and uses only the Python standard library at runtime.

Install globally with `pipx` (recommended for CLI use):

```bash
pipx install capsule-dev
```

Or install into a virtual environment with `pip`:

```bash
pip install capsule-dev
```

Verify the installation and run the built-in end-to-end demo:

```bash
capsule doctor
capsule demo --out checkout_bug.capsule
```

You can also run it directly from a checkout without installing:

```bash
git clone https://github.com/HauLTCE/capsule.git
cd capsule
python -m pip install -e .
python -m capsule doctor
```

## What's new

- **Hardened archive integrity:** Streaming decompression size caps against zip bombs, mandatory HMAC verification on signed archives, strict header/flag validation, and `CAPSULE_SIGN_KEY` environment variable support across `pack`, `replay`, `inspect`, and `diff`.
- **Stronger secret redaction:** Per-instance salted HMAC placeholders, camelCase key detection, passwords containing `@` in connection URIs, embedded high-entropy and hex token scanning, Git diff scrubbing, and `multipart/form-data` / base64 body support.
- **Safer replay & SQLite slicing:** Path-traversal and symlink guards across workspace and metadata paths, replay DDL validation, SQLite identifier escaping, topological multi-hop FK propagation, cross-process file locking in `FlightRecorder`, and `shell=False` execution for `--spawn-cmd`.

## Example

Record local traffic, pack the most recent crash with 30 seconds of context, inspect it, and replay it in an isolated temporary workspace:

```bash
# Record traffic through a local reverse proxy
capsule proxy --target http://127.0.0.1:8000 --port 8080 --db app.db

# Pack the most recent failed request and the last 30 seconds of context
capsule pack --last-error --time 30 --out checkout_bug.capsule

# Inspect the archive before sharing it
capsule inspect checkout_bug.capsule

# Reconstruct the request in an isolated temporary workspace
capsule replay checkout_bug.capsule
```

Compare two captures when the same request behaves differently before and after a local change:

```bash
capsule diff working.capsule checkout_bug.capsule
capsule diff working.capsule checkout_bug.capsule --json
```

## Compatibility and advanced use

### CLI reference

Global options `-h` / `--help` print usage and `--version` prints the version. `python -m capsule` works as an alternative to `capsule`.

| Command | What it does |
| --- | --- |
| `capsule pack` | Bundle recent HTTP requests, touched DB rows, Git diff, and scrubbed env config into a `.capsule` file. |
| `capsule replay <capsule_file>` | Reconstruct local DB state, Git diff, and env config from a `.capsule` file and reproduce the crash. |
| `capsule inspect <capsule_file>` | Inspect the contents of a `.capsule` file without executing it. |
| `capsule diff <capsule_1> <capsule_2>` | Compare two `.capsule` files across HTTP request, DB rows, Git state, and env config. |
| `capsule proxy` | Start a zero-code localhost reverse proxy that records HTTP exchanges to `.capsule_state`. |
| `capsule demo` | Run a live end-to-end demonstration of a checkout crash, `capsule pack`, and `capsule replay`. |
| `capsule doctor` | Check system dependencies (`Python`, `SQLite`, `Git`) and readiness. |

#### `capsule pack`

| Flag | Default | Description |
| --- | --- | --- |
| `--last-error` | on | Select the most recent failed HTTP request (status `>= 400` or exception) in the window. Mutually exclusive with `--all-requests`. |
| `--all-requests`, `--latest` | off | Select the latest request even if it succeeded (status `< 400`). Mutually exclusive with `--last-error`. |
| `--time TIME` | `30` | Time window in seconds to capture. |
| `--out OUT`, `-o OUT` | `checkout_bug.capsule` | Output `.capsule` file path. |
| `--state-dir STATE_DIR` | `.capsule_state` | Path to the `.capsule_state` directory. |
| `--repo REPO` | `.` | Path to the local Git repository / project root. |
| `--db DB` | auto | Explicit path to local SQLite database file (auto-discovered if omitted). |
| `--env-file ENV_FILE` | none | Additional `.env` file(s) to scrub and include. |
| `--redact-key REDACT_KEY` | none | Additional custom key name(s) to redact. |
| `--strict-redact` | off | Replace secrets with literal `[REDACTED]` instead of deterministic category+hash tags. |
| `--sign-key SIGN_KEY` | none | Optional HMAC-SHA256 secret key (prefer setting the `CAPSULE_SIGN_KEY` env var). |
| `--format {binary,json}` | `binary` | Archive output format: compact compressed binary or raw JSON. |
| `--json` | off | Emit machine-readable JSON output. |

#### `capsule replay <capsule_file>`

| Flag | Default | Description |
| --- | --- | --- |
| `--target TARGET` | none | Running server base URL (e.g. `http://localhost:8000`) to fire the request against. |
| `--sandbox-dir SANDBOX_DIR` | temp dir | Directory to materialize the replay workspace into. |
| `--repo REPO` | none | Path to local Git repository to clone the base commit from. |
| `--spawn-cmd SPAWN_CMD` | none | Command to start the local web server inside the sandbox (`shell=False`). |
| `--all-requests` | off | Replay all preceding HTTP requests in the time window before firing the crashing request. |
| `--keep-sandbox` | off | Keep the temporary sandbox directory on disk after replay completes. |
| `--sign-key SIGN_KEY` | none | Optional HMAC-SHA256 verification key (prefer setting `CAPSULE_SIGN_KEY`). |
| `--quiet`, `-q` | off | Suppress full stack trace output. |
| `--json` | off | Emit machine-readable JSON output. |

#### `capsule inspect <capsule_file>`

| Flag | Default | Description |
| --- | --- | --- |
| `--section {all,http,db,git,env}` | `all` | Specific section to display. |
| `--sign-key SIGN_KEY` | none | Optional HMAC verification key (prefer setting `CAPSULE_SIGN_KEY`). |
| `--json` | off | Emit JSON output. |

#### `capsule diff <capsule_1> <capsule_2>`

| Flag | Default | Description |
| --- | --- | --- |
| `--sign-key SIGN_KEY` | none | Optional HMAC verification key for signed archives (prefer `CAPSULE_SIGN_KEY`). |
| `--json` | off | Emit JSON output. |

#### `capsule proxy`

| Flag | Default | Description |
| --- | --- | --- |
| `--target TARGET` | *(required)* | Upstream target URL (e.g. `http://127.0.0.1:8000`). |
| `--host HOST` | `127.0.0.1` | Listen host. |
| `--port PORT` | `8080` | Listen port. |
| `--db DB` | none | Optional path to a local SQLite database to associate. |
| `--state-dir STATE_DIR` | `.capsule_state` | State directory for recorded exchanges. |
| `--duration DURATION` | none | Stop automatically after `N` seconds. |

#### `capsule demo`

| Flag | Description |
| --- | --- |
| `--demo-dir DEMO_DIR` | Directory for the generated demo project. |
| `--out OUT` | Output `.capsule` file path. |
| `--time TIME` | Time window in seconds. |
| `--json` | Emit JSON output. |

#### `capsule doctor`

| Flag | Description |
| --- | --- |
| `--json` | Emit JSON output. |

### WSGI middleware integration

Wrap a WSGI app once and optionally pass a SQLite connection getter to trace queries during each request:

```python
from capsule import CapsuleWSGIMiddleware, FlightRecorder

recorder = FlightRecorder(".capsule_state")

application = CapsuleWSGIMiddleware(
    application,
    recorder=recorder,
    db_connection_getter=get_db_connection,
)
```

### Python API

```python
from capsule import CapsulePacker, CapsuleReplayer

packer = CapsulePacker(
    state_dir=".capsule_state",
    repo_dir=".",
    db_path="app.db",
)
bundle, file_meta = packer.pack(
    out_path="checkout_bug.capsule",
    time_window_seconds=30,
    last_error=True,
)

report = CapsuleReplayer("checkout_bug.capsule").replay()
print(report["reproduced"])
```

### Signed archives and strict redaction

Binary capsules have a fixed 80-byte header followed by a zlib-compressed canonical JSON payload, a SHA-256 digest of the uncompressed canonical JSON, and an optional HMAC-SHA256 signature. Pass signing keys through `CAPSULE_SIGN_KEY` rather than a CLI flag:

```bash
export CAPSULE_SIGN_KEY="your-shared-secret"
capsule pack --last-error --strict-redact --out signed.capsule
capsule inspect signed.capsule
capsule replay signed.capsule
capsule diff signed_a.capsule signed_b.capsule
```

### Replay modes

1. `--target http://127.0.0.1:8000` replays against an already-running server.
2. `--spawn-cmd "python app.py"` starts a server inside the reconstructed workspace.
3. Without either option, Capsule loads the bundled WSGI entry point in a temporary local server.
4. If no runnable application is bundled, Capsule runs a deterministic state simulation (marked `"simulated": true`).

### Running tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

## Keep the next update rolling

If `capsule` saves you a few hours of chasing localhost-only bugs, you can support ongoing maintenance at [https://paypal.me/HauLTCE](https://paypal.me/HauLTCE).

## License

Released under [GPL-3.0-or-later](LICENSE).
