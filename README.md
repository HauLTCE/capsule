# capsule

Sometimes a bug only happens on one person's localhost. The request came in with a specific header, the SQLite database had one strange row, a flag was flipped in a local `.env`, and the working tree had an uncommitted edit sitting in a single file.

Trying to hand that bug to a teammate usually turns into a long thread of stack traces, screenshots, partial database dumps, and guesswork. `capsule` records the relevant slice of local state—the failing HTTP exchange, the database rows it touched, the local Git diff, scrubbed configuration, and logs—and packs it into one integrity-checked `.capsule` file that anyone can inspect, export, or replay in an isolated sandbox.

> **Note before sharing:** layered redaction helps catch common credentials, tokens, and PII, but it is not a guarantee that an archive is safe to publish. Run `capsule inspect` or `capsule redact --strict-redact` before sending an archive outside your team, and never test against real production data.

## Get started

`capsule` requires Python 3.9 or newer and has zero runtime dependencies outside the Python standard library.

```bash
pipx install capsule-cli
# or
pip install capsule-cli
```

From a local clone:

```bash
git clone https://github.com/HauLTCE/capsule.git
cd capsule
pip install -e .
```

Record traffic by putting the proxy in front of a local server (or wrapping your WSGI/ASGI app), then pack and replay the failure:

```bash
# 1. Record local HTTP traffic without modifying app code
capsule proxy --target http://127.0.0.1:8000 --port 8080 --db ./app.db

# 2. Pack the most recent failing request and the last 30 seconds of context
capsule pack --last-error --time 30 --out checkout_bug.capsule

# 3. Inspect or verify the archive before sharing it
capsule inspect checkout_bug.capsule
capsule verify checkout_bug.capsule

# 4. Replay the failure inside an isolated temporary workspace
capsule replay checkout_bug.capsule
```

To see the full flow end to end without setting up your own app, run the built-in checkout demo:

```bash
capsule demo --out checkout_bug.capsule
```

## What's new

Version **1.1.0** adds async framework support, export workflows, stricter sanitization, and better archive tooling:

- **ASGI 3.0 middleware (`CapsuleASGIMiddleware`)**: drop-in recording for FastAPI, Starlette, Quart, and Litestar alongside existing WSGI middleware.
- **Standard logging integration (`CapsuleLogHandler`)**: attach directly to Python's `logging` module so structured logs flow into the flight recorder automatically.
- **Exporters (`capsule export`)**: turn any `.capsule` archive into a copy-pasteable `curl` command, a HAR 1.2 file for browser DevTools, a GitHub Issue Markdown bug report, or a standalone `pytest` regression test.
- **Archive verification & re-redaction (`capsule verify`, `capsule redact`)**: verify SHA-256 digests and HMAC signatures in CI, or re-scrub an existing archive with `--strict-redact`, extra `--redact-key` rules, or `--redact-pii`.
- **Buffer inspection (`capsule status`, `capsule clear`)**: check how many requests and logs are sitting in `.capsule_state/` or wipe old sessions from the CLI.
- **Targeted packing & signed diffs**: pick a specific capture with `capsule pack --request-id` or `--status 400`, and pass `--sign-key` to `capsule diff` for signed archives.
- **Wider SQL & body analysis**: `SQLQueryAnalyzer` now parses `REPLACE INTO`, `LIKE`, and `BETWEEN` clauses, and request hint extraction now handles `application/x-www-form-urlencoded` forms in addition to JSON.
- **Expanded secret & PII detection**: catches Hugging Face (`hf_`), Discord, Mailgun, Supabase, and Azure SAS tokens, plus optional `--redact-pii` scrubbing for emails and non-loopback IPv4 addresses, and a proxy `/_capsule/health` check endpoint.

## Example

Wrap a WSGI or ASGI app once (or run `capsule proxy`):

```python
import logging
from capsule import CapsuleASGIMiddleware, CapsuleLogHandler, FlightRecorder

recorder = FlightRecorder(".capsule_state")
logging.getLogger().addHandler(CapsuleLogHandler(recorder, level=logging.WARNING))

app = CapsuleASGIMiddleware(my_fastapi_app, recorder=recorder)
```

After a failing request hits your server, pack it, verify it, and export a GitHub bug report or `curl` reproducer:

```bash
capsule pack --last-error --redact-pii --out order_500.capsule
capsule export order_500.capsule --format curl --target http://127.0.0.1:8000
capsule export order_500.capsule --format markdown --out issue.md
capsule export order_500.capsule --format pytest --out tests/test_order_500.py
```

Running `capsule replay order_500.capsule` reconstructs the SQLite rows, applies the local Git diff inside a temporary sandbox, replays the request, and reports whether the exact status code and exception reproduced.

## Compatibility and advanced use

- **Python & runtime**: Python 3.9+ on Linux, macOS, and Windows. Standard library only—no external runtime packages required.
- **Replay modes**: replay against an already-running server (`--target http://127.0.0.1:8000`), spawn a command inside the sandbox (`--spawn-cmd "python app.py"`), auto-boot a bundled WSGI entrypoint, or keep the workspace on disk with `--keep-sandbox --sandbox-dir ./replay_workspace`.
- **Signed archives**: sign and verify archives with an environment-supplied key:

```bash
capsule pack --last-error --sign-key "$CAPSULE_SIGN_KEY" --out signed.capsule
capsule verify signed.capsule --sign-key "$CAPSULE_SIGN_KEY"
capsule diff working.capsule signed.capsule --sign-key "$CAPSULE_SIGN_KEY"
```

- **Python API**: `CapsulePacker`, `CapsuleReplayer`, `CapsuleDiffer`, `CapsuleExporter`, `CapsuleWSGIMiddleware`, `CapsuleASGIMiddleware`, `CapsuleLogHandler`, `FlightRecorder`, `SecretScrubber`, `CapsuleSerializer`, and `re_redact_bundle` are all exported from `capsule`.
- **Running tests**:

```bash
python3 -m unittest discover -s tests -p "test_*.py"
```

## Keep the next update rolling

If `capsule` saved you an afternoon of chasing a "works on my machine" bug and you want to help keep the next update rolling, you can support the project here:

[https://paypal.me/HauLTCE](https://paypal.me/HauLTCE)

## License

`capsule` is released under the [MIT License](LICENSE) — free to use, modify, and embed in personal or commercial projects.
