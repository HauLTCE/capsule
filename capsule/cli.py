"""Command-line interface for Capsule (`capsule pack`, `capsule replay`, `capsule inspect`, `capsule diff`, `capsule proxy`, `capsule demo`, `capsule doctor`)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence

from .engine import (
    CapsuleDiffer,
    CapsulePacker,
    CapsuleReplayer,
    setup_demo_environment,
)
from .models import CapsuleBundle, CapsuleError
from .recorder import CapsuleReverseProxy, FlightRecorder
from .exporters import CapsuleExporter, re_redact_bundle
from .serializer import CapsuleSerializer


def _fmt_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024.0:.1f} KB"
    return f"{num / (1024.0 * 1024.0):.2f} MB"


def _cmd_pack(args: argparse.Namespace) -> int:
    start_ts = time.time()
    packer = CapsulePacker(
        state_dir=args.state_dir,
        repo_dir=args.repo,
        db_path=args.db,
        env_files=args.env_file if args.env_file else None,
        strict_redact=args.strict_redact,
        custom_sensitive_keys=args.redact_key if args.redact_key else None,
        redact_pii=getattr(args, "redact_pii", False),
    )
    bundle, file_meta = packer.pack(
        out_path=args.out,
        time_window_seconds=args.time,
        last_error=args.last_error,
        sign_key=args.sign_key,
        raw_json=(args.format == "json"),
        request_id=getattr(args, "request_id", None),
        status_code=getattr(args, "status", None),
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
    print(f"📦 Capsule packed in {elapsed_ms} ms -> {file_meta['path']}")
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
    replayer = CapsuleReplayer(args.capsule_file, sign_key=args.sign_key)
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

    verdict = (
        "✅ EXACT CRASH REPRODUCED"
        if report.get("reproduced")
        else "⚠️ REPLAY COMPLETED (BEHAVIOR DIFFERED)"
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
        f"   Original Crash : {orig.get('method')} {orig.get('path')} -> "
        f"HTTP {orig.get('status_code')} [{orig.get('error_type') or 'HTTPError'}: {orig.get('error_message') or ''}]"
    )
    print(
        f"   Replayed Crash : {orig.get('method')} {orig.get('path')} -> "
        f"HTTP {rep.get('status_code')} [{rep.get('error_type') or 'HTTPError'}: {rep.get('error_message') or ''}]"
    )
    if rep.get("traceback") and not args.quiet:
        print("\n--- Replayed Traceback ---")
        print(rep["traceback"].rstrip())
        print("--------------------------")
    return 0 if report.get("reproduced") else 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    bundle, meta = CapsuleSerializer.load(args.capsule_file, sign_key=args.sign_key)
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
    sk = getattr(args, "sign_key", None)
    b1, _ = CapsuleSerializer.load(args.capsule_1, sign_key=sk)
    b2, _ = CapsuleSerializer.load(args.capsule_2, sign_key=sk)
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
    print(f"🛰️  Capsule Flight Recorder Proxy listening on {url} -> forwarding to {args.target}")
    print(f"   State directory: {Path(args.state_dir).resolve()}")
    if args.duration and args.duration > 0:
        time.sleep(args.duration)
        proxy.stop()
        return 0
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        proxy.stop()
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

    print("🚀 Capsule Live End-to-End Demo")
    print(f"1. Created local checkout project in: {info['project_dir']}")
    print("   - Seeded SQLite DB (80 users, 80 carts, 64 background jobs; user #42 has cart #942 + coupon 'FLASH50')")
    print("   - Created dirty git diff in app.py + .env with live Stripe/AWS/DB/JWT secrets")
    print("   - Fired live HTTP traffic ending in HTTP 500 ZeroDivisionError on POST /api/v1/checkout")
    print(f"\n2. Executed: capsule pack --last-error --time {args.time} --out {out_file.name}")
    print(f"   - Output file     : {file_meta['path']} ({_fmt_bytes(file_meta['compressed_size'])})")
    print(f"   - Touched DB rows : {bundle.database.total_captured_rows} rows (filtered out 200+ unrelated rows!)")
    print(f"   - Secrets stripped: {bundle.environment.redacted_count} secrets redacted")
    print(f"\n3. Executed: capsule replay {out_file.name}")
    print(f"   - Verdict         : {'✅ EXACT CRASH REPRODUCED' if replay_report.get('reproduced') else '❌ FAILED'}")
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
        print(f"🩺 Capsule Doctor: {report['status'].upper()}")
        print(f"   Python : {report['python_version']}")
        print(f"   SQLite : {report['sqlite_version']}")
        print(f"   Git    : {'available' if git_ok else 'missing'}")
    return 0 if git_ok else 1




def _cmd_export(args: argparse.Namespace) -> int:
    bundle, _ = CapsuleSerializer.load(args.capsule_file, sign_key=args.sign_key)
    fmt = args.format.lower()
    if fmt == "curl":
        output = CapsuleExporter.to_curl(bundle, target_base_url=args.target) + "\n"
    elif fmt == "har":
        output = json.dumps(CapsuleExporter.to_har(bundle), indent=2) + "\n"
    elif fmt == "markdown":
        output = CapsuleExporter.to_markdown(bundle)
    elif fmt == "pytest":
        output = CapsuleExporter.to_pytest(bundle, capsule_filename=Path(args.capsule_file).name)
    else:
        raise CapsuleError(f"Unsupported export format: {fmt}")

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(output, encoding="utf-8")
        print(f"Exported {fmt} -> {out_p}")
    else:
        print(output, end="")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    res = CapsuleSerializer.verify(args.capsule_file, sign_key=args.sign_key)
    if args.json:
        print(json.dumps(res, indent=2))
    elif res["valid"]:
        print(f"VALID: {args.capsule_file} (format={res['format']}, signed={res['signed']}, sha256={res['sha256'][:16]}...)")
    else:
        print(f"INVALID: {args.capsule_file} ({res['error']})", file=sys.stderr)
    return 0 if res["valid"] else 1


def _cmd_redact(args: argparse.Namespace) -> int:
    bundle, meta = CapsuleSerializer.load(args.capsule_file, sign_key=args.sign_key)
    cleaned = re_redact_bundle(
        bundle,
        strict_mode=args.strict_redact,
        custom_sensitive_keys=args.redact_key or None,
        redact_pii=args.redact_pii,
    )
    out_meta = CapsuleSerializer.save(
        cleaned,
        args.out,
        sign_key=args.sign_key,
        raw_json=(meta.get("format") == "json"),
    )
    if args.json:
        print(json.dumps({"status": "redacted", "out_path": out_meta["path"], "redacted_count": cleaned.environment.redacted_count}, indent=2))
    else:
        print(f"Re-redacted archive -> {out_meta['path']} ({cleaned.environment.redacted_count} total redactions)")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    rec = FlightRecorder(args.state_dir)
    exchanges = rec.get_exchanges()
    logs = rec.get_logs()
    errors = [e for e in exchanges if e.is_error]
    info = {
        "state_dir": str(rec.state_dir),
        "exchanges_count": len(exchanges),
        "errors_count": len(errors),
        "logs_count": len(logs),
        "latest_request_id": exchanges[-1].request_id if exchanges else None,
        "latest_error_id": errors[-1].request_id if errors else None,
        "meta": rec.read_meta(),
    }
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"FlightRecorder state: {info['state_dir']}")
        print(f"  Exchanges : {info['exchanges_count']} ({info['errors_count']} errors)")
        print(f"  App logs  : {info['logs_count']}")
        if info["latest_error_id"]:
            print(f"  Last error: {info['latest_error_id']}")
    return 0


def _cmd_clear(args: argparse.Namespace) -> int:
    rec = FlightRecorder(args.state_dir)
    rec.clear()
    print(f"Cleared flight recorder state in {rec.state_dir}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="capsule",
        description="Capsule: Time-travel flight recorder & 2-second local bug reproduction CLI.",
    )
    parser.add_argument("--version", action="version", version="capsule 1.1.0")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. capsule pack
    pack_p = subparsers.add_parser(
        "pack",
        help="Bundle recent HTTP requests, touched DB rows, git diff, and scrubbed env config into a .capsule file.",
    )
    pack_p.add_argument(
        "--last-error",
        action="store_true",
        default=True,
        help="Select the most recent failed HTTP request (status >= 400 or exception) in the window (default: True).",
    )
    pack_p.add_argument(
        "--all-requests",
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
        help="Optional HMAC-SHA256 secret key to cryptographically sign the .capsule archive.",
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
    pack_p.add_argument("--request-id", default=None, help="Pack a specific request ID (full or prefix).")
    pack_p.add_argument("--status", type=int, default=None, help="Pack the most recent request with this HTTP status code.")
    pack_p.add_argument("--redact-pii", action="store_true", help="Also scrub email addresses and non-loopback IPv4 addresses.")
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
        help="Optional shell command to start the local web server inside the sandbox.",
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
        help="Optional HMAC-SHA256 key to verify signed .capsule archive.",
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
    inspect_p.add_argument("--sign-key", default=None, help="Optional HMAC verification key.")
    inspect_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    inspect_p.set_defaults(func=_cmd_inspect)

    # 4. capsule diff
    diff_p = subparsers.add_parser(
        "diff",
        help="Compare two .capsule files across HTTP request, DB rows, Git state, and Env config.",
    )
    diff_p.add_argument("capsule_1", help="First .capsule file.")
    diff_p.add_argument("capsule_2", help="Second .capsule file.")
    diff_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    diff_p.add_argument("--sign-key", default=None, help="Optional HMAC verification key for signed archives.")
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
    demo_p = subparsers.add_parser(
        "demo",
        help="Run a live end-to-end demonstration of a checkout crash, `capsule pack`, and `capsule replay`.",
    )
    demo_p.add_argument("--demo-dir", default="/tmp/capsule_checkout_demo", help="Directory for demo project.")
    demo_p.add_argument("--out", default="checkout_bug.capsule", help="Output .capsule file.")
    demo_p.add_argument("--time", type=float, default=30.0, help="Time window in seconds.")
    demo_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    demo_p.set_defaults(func=_cmd_demo)

    # 7. capsule doctor
    doc_p = subparsers.add_parser("doctor", help="Check system dependencies and readiness.")
    doc_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    doc_p.set_defaults(func=_cmd_doctor)


    # 8. capsule export
    exp_p = subparsers.add_parser("export", help="Export a .capsule archive to cURL, HAR 1.2, Markdown, or pytest.")
    exp_p.add_argument("capsule_file", help="Path to the .capsule file.")
    exp_p.add_argument("--format", "-f", choices=("curl", "har", "markdown", "pytest"), default="curl")
    exp_p.add_argument("--target", default=None, help="Override base URL for cURL export.")
    exp_p.add_argument("--out", "-o", default=None, help="Write export output to file.")
    exp_p.add_argument("--sign-key", default=None, help="Optional HMAC verification key.")
    exp_p.set_defaults(func=_cmd_export)

    # 9. capsule verify
    ver_p = subparsers.add_parser("verify", help="Verify archive integrity, SHA-256 digest, and optional HMAC signature.")
    ver_p.add_argument("capsule_file", help="Path to the .capsule file.")
    ver_p.add_argument("--sign-key", default=None, help="Optional HMAC verification key.")
    ver_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    ver_p.set_defaults(func=_cmd_verify)

    # 10. capsule redact
    red_p = subparsers.add_parser("redact", help="Re-scrub an existing .capsule archive with stricter rules.")
    red_p.add_argument("capsule_file", help="Input .capsule file.")
    red_p.add_argument("--out", "-o", required=True, help="Output .capsule file.")
    red_p.add_argument("--strict-redact", action="store_true", help="Use literal [REDACTED] placeholders.")
    red_p.add_argument("--redact-key", action="append", default=[], help="Additional sensitive key to scrub.")
    red_p.add_argument("--redact-pii", action="store_true", help="Also scrub emails and non-loopback IPv4s.")
    red_p.add_argument("--sign-key", default=None, help="Optional HMAC key.")
    red_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    red_p.set_defaults(func=_cmd_redact)

    # 11. capsule status
    st_p = subparsers.add_parser("status", help="Show buffered requests and logs in .capsule_state.")
    st_p.add_argument("--state-dir", default=FlightRecorder.DEFAULT_STATE_DIR, help="State directory.")
    st_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    st_p.set_defaults(func=_cmd_status)

    # 12. capsule clear
    cl_p = subparsers.add_parser("clear", help="Clear recorded exchanges and logs from .capsule_state.")
    cl_p.add_argument("--state-dir", default=FlightRecorder.DEFAULT_STATE_DIR, help="State directory.")
    cl_p.set_defaults(func=_cmd_clear)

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
