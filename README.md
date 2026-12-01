# capsule

Sometimes a bug only exists on one person's localhost. The request was made with a particular header, the database had one particular row, a feature flag was set in a local `.env`, and the working tree had an uncommitted change that never made it into a commit.

Asking someone else to reproduce that usually means sending a stack trace, a database dump, a list of environment variables, and a vague description of what they clicked. `capsule` records the useful part of that state and packages it into a small, integrity-checked archive that can be inspected and replayed somewhere else.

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

The archive can include the failing HTTP exchange, the SQLite rows that request touched, the local Git diff, scrubbed configuration, logs, and a small source snapshot. It is meant to answer one question: **what local state was necessary to reproduce this failure?**

> **Read this before sharing a capsule:** redaction is a safety layer, not a proof that an archive is safe to publish. Inspect the result, use `--strict-redact` when needed, and never put real production data into a capsule just to test the tool.

## A complete local demo

The repository includes a checkout example with a deliberate bug. It creates a temporary project, sends real localhost traffic through the WSGI middleware, packs the failed request, and replays it:

```bash
capsule demo --out checkout_bug.capsule
```

The demo writes its generated project under `/tmp/capsule_checkout_demo` by default. The output archive is ignored by Git, so running the demo does not add application data to this repository.

To get machine-readable output instead of the terminal summary:

```bash
capsule demo --json
```

## What `pack` captures

`capsule pack` reads from the local flight recorder and builds one bundle from several narrow snapshots.

- **HTTP:** method, URL, path, query parameters, headers, request and response bodies, status code, timing, and any captured exception or traceback.
- **SQLite:** table definitions, indexes, selected rows, executed queries, and foreign-key parent rows. Identifier-like request values are used to avoid copying an entire database when a smaller slice is enough.
- **Git:** `HEAD`, branch, staged and unstaged diffs, recent commits, and small untracked source files. `.env` files, databases, bytecode, logs, and other local artifacts are excluded from the untracked-file snapshot.
- **Environment:** selected runtime variables, dotenv files, and a few conventional JSON configuration files, after scrubbing.
- **Logs:** structured flight-recorder log entries from the selected time window.
- **Source:** lightweight `.py`, `.js`, `.ts`, `.sql`, shell, TOML, YAML, and INI files so replay can work without cloning the original repository.

The database support is currently SQLite-specific. A project can still use the HTTP recorder and Git/environment capture without giving Capsule a database connection.

## Redaction is applied in layers

`SecretScrubber` checks keys and values instead of relying on one regular expression. It handles common secret-bearing keys, connection strings, authorization and cookie headers, JSON and form bodies, dotenv files, database columns, credit-card candidates that pass Luhn validation, known token formats, PEM private keys, and high-entropy standalone values.

For example, the following values are scrubbed before they are written into the archive:

```text
Authorization: Bearer ...
DATABASE_URL=postgres://user:password@localhost/app
STRIPE_SECRET_KEY=...
{
  "client_secret": "..."
}
```

By default, placeholders contain a short deterministic digest so equivalent values can still be compared while inspecting a capsule. If that is not appropriate for your threat model, use:

```bash
capsule pack --last-error --strict-redact --out checkout_bug.capsule
```

`--strict-redact` replaces secrets with the literal `[REDACTED]`. Review the archive anyway: unknown secret formats, unusual encodings, and sensitive business data are not guaranteed to be detected.

## Replay modes

`capsule replay` always creates a workspace and materializes the captured database slice before it runs the request. It can then use one of four execution paths:

1. `--target http://localhost:8000` sends the request to an already-running server.
2. `--spawn-cmd "..."` starts a server command inside the reconstructed workspace.
3. Without either option, Capsule looks for the bundled WSGI entry point and starts a temporary local server.
4. If no runnable application is available, it performs a deterministic state simulation using the recorded response and error.

Examples:

```bash
# Replay against a server you started yourself
capsule replay checkout_bug.capsule --target http://127.0.0.1:8000

# Start the reconstructed app inside the sandbox
capsule replay checkout_bug.capsule --spawn-cmd "python app.py"

# Keep the workspace around for debugging instead of deleting it
capsule replay checkout_bug.capsule --keep-sandbox --sandbox-dir ./replay_workspace
```

Capsule does not overwrite the current working tree during normal replay. If you provide `--repo`, it clones the source repository into the sandbox before applying the captured state.

## The recorder integrations

For a WSGI application, wrap the app once and point the recorder at the connection used by the request:

```python
from capsule import CapsuleWSGIMiddleware, FlightRecorder

recorder = FlightRecorder(".capsule_state")

application = CapsuleWSGIMiddleware(
    application,
    recorder=recorder,
    db_connection_getter=get_db_connection,
)
```

`db_connection_getter` is optional. When it returns an active `sqlite3.Connection`, Capsule attaches `SQLiteTracer` for the duration of the request and stores the SQL statements and table hints with the exchange.

If changing the application is not practical, put the proxy in front of it:

```bash
capsule proxy \
  --target http://127.0.0.1:8000 \
  --host 127.0.0.1 \
  --port 8080 \
  --db ./app.db
```

Send local traffic to `http://127.0.0.1:8080` instead of directly to the application. The proxy records the HTTP exchange and keeps the database path in recorder metadata for the later `pack` command.

## Archives and integrity checks

Binary capsules have a fixed 80-byte header followed by a zlib-compressed canonical JSON payload. The payload includes a SHA-256 digest. Capsules can also carry an HMAC-SHA256 signature when the producer and consumer share a key:

```bash
capsule pack --last-error --sign-key "$CAPSULE_SIGN_KEY" --out signed.capsule
capsule inspect signed.capsule --sign-key "$CAPSULE_SIGN_KEY"
capsule replay signed.capsule --sign-key "$CAPSULE_SIGN_KEY"
```

Use a signing key from a secret manager or shell environment, not from a committed file. A signature verifies integrity and authenticity for someone who already has the key; it does not make the contents safe to disclose.

Raw JSON is available for debugging and interoperability:

```bash
capsule pack --format json --out checkout_bug.json
```

`capsule inspect` is the safer first step before sharing because it shows the request, captured rows, Git state, and redaction summary without replaying the archive.

## Compare two captures

When the same request behaves differently before and after a local change, `capsule diff` compares the target request, captured database rows, Git state, and environment keys:

```bash
capsule diff working.capsule checkout_bug.capsule
capsule diff working.capsule checkout_bug.capsule --json
```

The diff reports what changed; it does not attempt to merge or repair either archive.

## Installation

`capsule` requires Python 3.9 or newer and uses only the Python standard library at runtime.

```bash
git clone https://github.com/HauLTCE/capsule.git
cd capsule
python -m pip install -e .

capsule doctor
```

You can also run it directly from a checkout without installing the console script:

```bash
python -m capsule doctor
python -m capsule inspect checkout_bug.capsule
```

## Python API

The command-line interface is built on the same classes exposed by the package:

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

The lower-level pieces are available too: `FlightRecorder`, `CapsuleWSGIMiddleware`, `CapsuleReverseProxy`, `DatabaseSnapshotter`, `GitCapturer`, `SecretScrubber`, and `CapsuleSerializer` are all exported from `capsule`.

## Repository layout

```text
capsule/
  cli.py          command-line entry points
  engine.py       pack, replay, demo, and diff orchestration
  recorder.py     rolling HTTP and application-log recorder
  db_tracer.py    SQLite tracing, row selection, and database replay
  git_tracker.py  Git state capture and sandbox materialization
  redactor.py     secret detection and scrubbing
  serializer.py   binary and JSON capsule format
  models.py       serializable data models

tests/
  test_capsule_suite.py
```

Generated `.capsule` files, `.capsule_state/`, local databases, dotenv files, credentials, virtual environments, caches, logs, and build output are ignored by `.gitignore`. Do not commit real credentials or production records.

## Running tests

The test suite uses `unittest` and covers redaction, SQL analysis, SQLite snapshots, Git reconstruction, archive integrity, middleware, proxy recording, CLI behavior, and end-to-end replay:

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

## License

[GPL-3.0-or-later](LICENSE)
