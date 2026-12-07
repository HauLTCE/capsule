# capsule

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

If `capsule` saves you a few hours of chasing localhost-only bugs, you can support ongoing maintenance at [paypal.me/HauLTCE](https://paypal.me/HauLTCE).

## License

[GPL-3.0-or-later](LICENSE)
