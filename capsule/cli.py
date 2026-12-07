"""Command-line interface for Capsule (`capsule pack`, `capsule replay`, `capsule inspect`, `capsule diff`, `capsule proxy`, `capsule demo`, `capsule doctor`)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import sys
import tempfile
import time
from typing import Optional, Sequence

from .engine import (
    CapsuleDiffer,
    CapsulePacker,
    CapsuleReplayer,
    setup_demo_environment,
)
from .models import CapsuleError
from .recorder import CapsuleReverseProxy, FlightRecorder
from .serializer import CapsuleSerializer

_VERSION = "1.0.0"


def _resolve_sign_key(arg_value: Optional[str]) -> Optional[str]:
    """Prefers explicit --sign-key, falling back to CAPSULE_SIGN_KEY env var."""
    if arg_value is not None:
        return arg_value
    return os.environ.get("CAPSULE_SIGN_KEY") or None


def _fmt_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024.0:.1f} KB"
    return f"{num / (1024.0 * 1024.0):.2f} MB"


def _cmd_pack(args: argparse.Namespace) -> int:
    start_ts = time.time()
    sign_key = _resolve_sign_key(args.sign_key)
    packer = CapsulePacker(
        state_dir=args.state_dir,
        repo_dir=args.repo,
        db_path=args.db,
        env_files=args.env_file if args.env_file else None,
        strict_redact=args.strict_redact,
        custom_sensitive_keys=args.redact_key if args.redact_key else None,
    )
    bundle, file_meta = packer.pack(
        out_path=args.out,
        time_window_seconds=args.time,
        last_error=args.last_error,
        sign_key=sign_key,
        raw_json=(args.format == "json"),
    )
    elapsed_ms = round((time.time() - start_ts) * 1000.0, 1)

    if args.json:
        print(
            json.dumps(
                {
                    "status": "packed",
                    "capsule_id": bundle.capsule_id,
                    "out_path": file_meta["path"],
                    "compressed_size": file_meta["compressed_size"],
                    "uncompressed_size": file_meta["uncompressed_size"],
                    "sha256": file_meta["sha256"],
                    "summary": bundle.summary,
                    "window_requests_count": len(bundle.window_requests),
                    "db_tables_captured": list(bundle.database.tables.keys()),
                    "db_rows_captured": bundle.database.total_captured_rows,
                    "git_branch": bundle.git.branch,
                    "git_commit": bundle.git.commit_sha[:8] if bundle.git.commit_sha else "",
                    "git_dirty": bundle.git.is_dirty,
                    "secrets_redacted": bundle.environment.redacted_count,
                    "elapsed_ms": elapsed_ms,
                },
                indent=2,
            )
        )
        return 0

    req = bundle.target_request
    print(f"Capsule packed in {elapsed_ms} ms -> {file_meta['path']}")
    print(f"   Capsule ID : {bundle.capsule_id}")
    print(
        f"   Size       : {_fmt_bytes(file_meta['compressed_size'])} "
        f"(uncompressed {_fmt_bytes(file_meta['uncompressed_size'])}, SHA-256: {file_meta['sha256'][:16]}...)"
    )
    if req:
        err_desc = (
            f"{req.error_type}: {req.error_message}"
            if req.error_type
            else f"HTTP {req.response_status}"
        )
        print(f"   HTTP Crash : {req.method} {req.path} -> HTTP {req.response_status} ({err_desc})")
    else:
        print(f"   HTTP State : {len(bundle.window_requests)} request(s) in {args.time}s window")

    tbl_summary = ", ".join(
        f"{t}({len(s.rows)}/{s.total_rows_in_db} rows)"
        for t, s in bundle.database.tables.items()
    ) or "none"
    print(f"   DB Slice   : {bundle.database.total_captured_rows} touched row(s) [{tbl_summary}]")
    if bundle.git.is_git_repo:
        dirty_tag = "dirty (+diff)" if bundle.git.is_dirty else "clean"
        print(
            f"   Git State  : {bundle.git.branch} @ {bundle.git.commit_sha[:8]} ({dirty_tag}, "
            f"{len(bundle.git.untracked_files)} untracked file(s))"
        )
    print(
        f"   Redaction  : {bundle.environment.redacted_count} secret(s) stripped "
        f"across env/headers/body/DB"
    )
    print(f"\n   Share with teammate: capsule replay {args.out}")
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    sign_key = _resolve_sign_key(args.sign_key)
    replayer = CapsuleReplayer(args.capsule_file, sign_key=sign_key)
    report = replayer.replay(
        target_url=args.target,
        sandbox_dir=args.sandbox_dir,
        source_repo_dir=args.repo,
        spawn_cmd=args.spawn_cmd,
        replay_all_window=args.all_requests,
        keep_sandbox=args.keep_sandbox,
    )

    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report.get("reproduced") else 1

    orig = report.get("original", {})
    rep = report.get("replayed", {})
    db_rep = report.get("db_report", {})
    git_rep = report.get("git_report", {})

    if report.get("simulated"):
        verdict = "SIMULATED REPLAY (NO RUNNABLE APP BUNDLED)"
    elif report.get("reproduced"):
        verdict = "EXACT CRASH REPRODUCED"
    else:
        verdict = "REPLAY COMPLETED (BEHAVIOR DIFFERED)"

    orig_err_label = (
        f"[{orig.get('error_type')}: {orig.get('error_message') or ''}]"
        if orig.get("error_type")
        else (f"[HTTP {orig.get('status_code')}]")
    )
    rep_err_label = (
        f"[{rep.get('error_type')}: {rep.get('error_message') or ''}]"
        if rep.get("error_type")
        else (f"[HTTP {rep.get('status_code')}]")
    )

    print(f"{verdict} in {report.get('total_replay_ms')} ms")
    print(f"   Execution Mode : {report.get('execution_mode')}")
    print(
        f"   Git Workspace  : branch '{git_rep.get('branch') or 'n/a'}' "
        f"({git_rep.get('files_materialized', 0)} source file(s) reconstructed)"
    )
    print(
        f"   Database Seed  : {db_rep.get('total_rows_inserted', 0)} row(s) restored across "
        f"{db_rep.get('tables_created', 0)} table(s) ({db_rep.get('rows_inserted_by_table', {})})"
    )
    print(
        f"   Original       : {orig.get('method')} {orig.get('path')} -> "
        f"HTTP {orig.get('status_code')} {orig_err_label}"
    )
    print(
        f"   Replayed       : {orig.get('method')} {orig.get('path')} -> "
        f"HTTP {rep.get('status_code')} {rep_err_label}"
    )
    if rep.get("traceback") and not args.quiet:
        print("\n--- Replayed Traceback ---")
        print(rep["traceback"].rstrip())
        print("--------------------------")
    return 0 if report.get("reproduced") else 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    sign_key = _resolve_sign_key(args.sign_key)
    bundle, meta = CapsuleSerializer.load(args.capsule_file, sign_key=sign_key)
    if args.json:
        print(
            json.dumps(
                {"file_meta": meta, "bundle": bundle.to_dict()},
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    created_iso = datetime.fromtimestamp(bundle.created_at, tz=timezone.utc).isoformat()
    print(f"=== Capsule Archive: {meta['path']} ===")
    print(f"Capsule ID   : {bundle.capsule_id}")
    print(f"Created At   : {created_iso}")
    print(f"Time Window  : {bundle.time_window_seconds}s (last_error={bundle.last_error_only})")
    print(f"Format       : {meta['format']} (SHA-256: {meta['sha256']})")
    print(f"Size         : {_fmt_bytes(meta['compressed_size'])} / {_fmt_bytes(meta['uncompressed_size'])} uncompressed")
    print(f"Summary      : {bundle.summary}")

    section = args.section.lower()
    if section in ("all", "http") and bundle.target_request:
        req = bundle.target_request
        print("\n[HTTP Target Request]")
        print(f"  {req.method} {req.url} -> HTTP {req.response_status} ({req.duration_ms} ms)")
        print(f"  Headers : {json.dumps(req.request_headers)}")
        if req.request_body:
            print(f"  Body    : {req.request_body}")
        if req.error_type:
            print(f"  Error   : {req.error_type}: {req.error_message}")
        if req.traceback:
            print(f"  Trace   :\n{req.traceback.rstrip()}")

    if section in ("all", "db"):
        print(f"\n[Database Slice ({bundle.database.total_captured_rows} rows across {len(bundle.database.tables)} tables)]")
        for tname, snap in bundle.database.tables.items():
            print(
                f"  - Table '{tname}': {len(snap.rows)}/{snap.total_rows_in_db} rows captured ({snap.capture_reason})"
            )
            for row in snap.rows[:5]:
                print(f"      {json.dumps(row)}")

    if section in ("all", "git"):
        print("\n[Git State]")
        print(
            f"  Repo: {bundle.git.is_git_repo}, Branch: {bundle.git.branch}, "
            f"Commit: {bundle.git.commit_sha}, Dirty: {bundle.git.is_dirty}"
        )
        if bundle.git.unstaged_diff:
            print("  Unstaged Diff:")
            for line in bundle.git.unstaged_diff.splitlines()[:25]:
                print(f"    {line}")

    if section in ("all", "env"):
        print(
            f"\n[Environment & Redaction ({bundle.environment.redacted_count} secrets redacted)]"
        )
        print(f"  Redacted Keys : {bundle.environment.redacted_keys}")
        print(f"  Env Vars      : {json.dumps(bundle.environment.env_vars, indent=2)}")
        if bundle.environment.dotenv_files:
            print(f"  Dotenv Files  : {json.dumps(bundle.environment.dotenv_files, indent=2)}")

    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    sign_key = _resolve_sign_key(args.sign_key)
    b1, _ = CapsuleSerializer.load(args.capsule_1, sign_key=sign_key)
    b2, _ = CapsuleSerializer.load(args.capsule_2, sign_key=sign_key)
    diff_result = CapsuleDiffer.diff_bundles(b1, b2)
    if args.json:
        print(json.dumps(diff_result, indent=2))
        return 0

    print(f"=== Capsule Diff: {args.capsule_1} vs {args.capsule_2} ===")
    print(f"HTTP Diff       : {json.dumps(diff_result['http_diff'], indent=2)}")
    print(f"DB Table Diffs  : {json.dumps(diff_result['db_table_diffs'], indent=2)}")
    print(f"Git Diff        : {json.dumps(diff_result['git_diff'], indent=2)}")
    print(f"Env Key Changes : {json.dumps(diff_result['env_diff'], indent=2)}")
    return 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    recorder = FlightRecorder(args.state_dir)
    if args.db:
        recorder.write_meta({"db_path": str(Path(args.db).resolve())})
    proxy = CapsuleReverseProxy(
        target_base_url=args.target,
        listen_host=args.host,
        listen_port=args.port,
        recorder=recorder,
    )
    url = proxy.start_background()
    print(f"Capsule Flight Recorder Proxy listening on {url} -> forwarding to {args.target}")
    print(f"   State directory: {Path(args.state_dir).resolve()}")

    stop_requested = False

    def _handle_sigterm(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    prev_handler = None
    if hasattr(signal, "SIGTERM"):
        prev_handler = signal.signal(signal.SIGTERM, _handle_sigterm)

    try:
        if args.duration and args.duration > 0:
            deadline = time.monotonic() + float(args.duration)
            while not stop_requested and time.monotonic() < deadline:
                time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
        else:
            while not stop_requested:
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()
        if prev_handler is not None and hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, prev_handler)
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    demo_dir = Path(args.demo_dir).resolve()
    info = setup_demo_environment(demo_dir)
    out_file = Path(args.out).resolve()

    packer = CapsulePacker(
        state_dir=info["state_dir"],
        repo_dir=info["project_dir"],
        db_path=info["db_path"],
    )
    bundle, file_meta = packer.pack(
        out_path=out_file,
        time_window_seconds=args.time,
        last_error=True,
    )

    replayer = CapsuleReplayer(out_file)
    replay_report = replayer.replay()

    if args.json:
        print(
            json.dumps(
                {
                    "demo_project_dir": info["project_dir"],
                    "capsule_file": file_meta["path"],
                    "pack_summary": bundle.summary,
                    "replay_report": replay_report,
                },
                indent=2,
            )
        )
        return 0 if replay_report.get("reproduced") else 1

    print("Capsule Live End-to-End Demo")
    print(f"1. Created local checkout project in: {info['project_dir']}")
    print("   - Seeded SQLite DB (80 users, 80 carts, 64 background jobs; user #42 has cart #942 + coupon 'FLASH50')")
    print("   - Created dirty git diff in app.py + .env with synthetic Stripe/AWS/DB/JWT fixtures")
    print("   - Fired live HTTP traffic ending in HTTP 500 ZeroDivisionError on POST /api/v1/checkout")
    print(f"\n2. Executed: capsule pack --last-error --time {args.time} --out {out_file.name}")
    print(f"   - Output file     : {file_meta['path']} ({_fmt_bytes(file_meta['compressed_size'])})")
    print(f"   - Touched DB rows : {bundle.database.total_captured_rows} rows (filtered out 200+ unrelated rows)")
    print(f"   - Secrets stripped: {bundle.environment.redacted_count} secrets redacted")
    print(f"\n3. Executed: capsule replay {out_file.name}")
    print(f"   - Verdict         : {'EXACT CRASH REPRODUCED' if replay_report.get('reproduced') else 'FAILED'}")
    print(f"   - Replay time     : {replay_report.get('total_replay_ms')} ms")
    print(
        f"   - Replayed Error  : {replay_report['replayed']['error_type']}: "
        f"{replay_report['replayed']['error_message']}"
    )
    return 0 if replay_report.get("reproduced") else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    git_ok = shutil.which("git") is not None
    sqlite_ver = sqlite3.sqlite_version
    report = {
        "status": "healthy" if git_ok else "degraded",
        "python_version": sys.version.split()[0],
        "sqlite_version": sqlite_ver,
        "git_installed": git_ok,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Capsule Doctor: {report['status'].upper()}")
        print(f"   Python : {report['python_version']}")
        print(f"   SQLite : {report['sqlite_version']}")
        print(f"   Git    : {'available' if git_ok else 'missing'}")
    return 0 if git_ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="capsule",
        description="Capsule: Time-travel flight recorder & 2-second local bug reproduction CLI.",
    )
    parser.add_argument("--version", action="version", version=f"capsule {_VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. capsule pack
    pack_p = subparsers.add_parser(
        "pack",
        help="Bundle recent HTTP requests, touched DB rows, git diff, and scrubbed env config into a .capsule file.",
    )
    mode_group = pack_p.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--last-error",
        dest="last_error",
        action="store_true",
        default=True,
        help="Select the most recent failed HTTP request (status >= 400 or exception) in the window (default).",
    )
    mode_group.add_argument(
        "--all-requests",
        "--latest",
        dest="last_error",
        action="store_false",
        help="Select the latest request even if it succeeded (status < 400).",
    )
    pack_p.add_argument(
        "--time",
        type=float,
        default=30.0,
        help="Time window in seconds to capture (default: 30).",
    )
    pack_p.add_argument(
        "--out",
        "-o",
        default="checkout_bug.capsule",
        help="Output .capsule file path (default: checkout_bug.capsule).",
    )
    pack_p.add_argument(
        "--state-dir",
        default=FlightRecorder.DEFAULT_STATE_DIR,
        help="Path to .capsule_state directory.",
    )
    pack_p.add_argument(
        "--repo",
        default=".",
        help="Path to the local git repository / project root (default: current directory).",
    )
    pack_p.add_argument(
        "--db",
        default=None,
        help="Explicit path to local SQLite database file (auto-discovered if omitted).",
    )
    pack_p.add_argument(
        "--env-file",
        action="append",
        default=[],
        help="Additional .env file(s) to scrub and include.",
    )
    pack_p.add_argument(
        "--redact-key",
        action="append",
        default=[],
        help="Additional custom key name(s) to redact.",
    )
    pack_p.add_argument(
        "--strict-redact",
        action="store_true",
        help="Replace secrets with literal '[REDACTED]' instead of deterministic category+hash tags.",
    )
    pack_p.add_argument(
        "--sign-key",
        default=None,
        help="Optional HMAC-SHA256 secret key (prefer setting CAPSULE_SIGN_KEY env var).",
    )
    pack_p.add_argument(
        "--format",
        choices=("binary", "json"),
        default="binary",
        help="Archive output format: compact compressed binary (default) or raw JSON.",
    )
    pack_p.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    pack_p.set_defaults(func=_cmd_pack)

    # 2. capsule replay
    replay_p = subparsers.add_parser(
        "replay",
        help="Reconstruct local DB state, git diff, and env config from a .capsule file and reproduce the crash.",
    )
    replay_p.add_argument(
        "capsule_file",
        help="Path to the .capsule file to replay.",
    )
    replay_p.add_argument(
        "--target",
        default=None,
        help="Optional running server base URL (e.g. http://localhost:8000) to fire the request against.",
    )
    replay_p.add_argument(
        "--sandbox-dir",
        default=None,
        help="Optional directory to materialize the replay workspace into.",
    )
    replay_p.add_argument(
        "--repo",
        default=None,
        help="Optional path to local git repository to clone base commit from.",
    )
    replay_p.add_argument(
        "--spawn-cmd",
        default=None,
        help="Optional command to start the local web server inside the sandbox.",
    )
    replay_p.add_argument(
        "--all-requests",
        action="store_true",
        help="Replay all preceding HTTP requests in the time window before firing the crashing request.",
    )
    replay_p.add_argument(
        "--keep-sandbox",
        action="store_true",
        help="Keep the temporary sandbox directory on disk after replay completes.",
    )
    replay_p.add_argument(
        "--sign-key",
        default=None,
        help="Optional HMAC-SHA256 verification key (prefer setting CAPSULE_SIGN_KEY env var).",
    )
    replay_p.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Suppress full stack trace output.",
    )
    replay_p.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    replay_p.set_defaults(func=_cmd_replay)

    # 3. capsule inspect
    inspect_p = subparsers.add_parser(
        "inspect",
        help="Inspect the contents of a .capsule file without executing it.",
    )
    inspect_p.add_argument("capsule_file", help="Path to the .capsule file.")
    inspect_p.add_argument(
        "--section",
        choices=("all", "http", "db", "git", "env"),
        default="all",
        help="Specific section to display (default: all).",
    )
    inspect_p.add_argument(
        "--sign-key",
        default=None,
        help="Optional HMAC verification key (prefer CAPSULE_SIGN_KEY env var).",
    )
    inspect_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    inspect_p.set_defaults(func=_cmd_inspect)

    # 4. capsule diff
    diff_p = subparsers.add_parser(
        "diff",
        help="Compare two .capsule files across HTTP request, DB rows, Git state, and Env config.",
    )
    diff_p.add_argument("capsule_1", help="First .capsule file.")
    diff_p.add_argument("capsule_2", help="Second .capsule file.")
    diff_p.add_argument(
        "--sign-key",
        default=None,
        help="Optional HMAC verification key for signed archives (prefer CAPSULE_SIGN_KEY env var).",
    )
    diff_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    diff_p.set_defaults(func=_cmd_diff)

    # 5. capsule proxy
    proxy_p = subparsers.add_parser(
        "proxy",
        help="Start a zero-code localhost reverse proxy that records HTTP exchanges to .capsule_state.",
    )
    proxy_p.add_argument("--target", required=True, help="Upstream target URL (e.g. http://127.0.0.1:8000).")
    proxy_p.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1).")
    proxy_p.add_argument("--port", type=int, default=8080, help="Listen port (default: 8080).")
    proxy_p.add_argument("--db", default=None, help="Optional path to local SQLite DB to associate.")
    proxy_p.add_argument("--state-dir", default=FlightRecorder.DEFAULT_STATE_DIR, help="State directory.")
    proxy_p.add_argument("--duration", type=float, default=0.0, help="Stop automatically after N seconds.")
    proxy_p.set_defaults(func=_cmd_proxy)

    # 6. capsule demo
    default_demo_dir = str(Path(tempfile.gettempdir()) / "capsule_checkout_demo")
    demo_p = subparsers.add_parser(
        "demo",
        help="Run a live end-to-end demonstration of a checkout crash, `capsule pack`, and `capsule replay`.",
    )
    demo_p.add_argument("--demo-dir", default=default_demo_dir, help="Directory for demo project.")
    demo_p.add_argument("--out", default="checkout_bug.capsule", help="Output .capsule file.")
    demo_p.add_argument("--time", type=float, default=30.0, help="Time window in seconds.")
    demo_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    demo_p.set_defaults(func=_cmd_demo)

    # 7. capsule doctor
    doc_p = subparsers.add_parser("doctor", help="Check system dependencies and readiness.")
    doc_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    doc_p.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except CapsuleError as exc:
        print(f"Error [{type(exc).__name__}]: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"Error [FileNotFoundError]: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Unexpected Error [{type(exc).__name__}]: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
