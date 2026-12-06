"""Exporters (cURL, HAR 1.2, pytest/unittest, Markdown) and archive re-redaction for Capsule."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import shlex
from typing import Any, Dict, Iterable, List, Optional

from .models import CapsuleBundle, HttpExchange
from .redactor import SecretScrubber


class CapsuleExporter:
    """Converts a CapsuleBundle into developer-friendly formats without executing code."""

    @staticmethod
    def to_curl(bundle: CapsuleBundle, target_base_url: Optional[str] = None) -> str:
        """Generates a copy-pasteable cURL command for the target HTTP exchange."""
        req = bundle.target_request
        if req is None:
            return "# No target HTTP request recorded in this capsule."

        url = req.url
        if target_base_url:
            base = target_base_url.rstrip("/")
            qs = f"?{req.query_string}" if req.query_string else ""
            url = f"{base}{req.path}{qs}"

        parts: List[str] = ["curl", "-i", "-X", shlex.quote(req.method.upper())]
        skip_headers = {"content-length", "host", "connection", "accept-encoding"}
        for k, v in sorted(req.request_headers.items()):
            if k.lower() in skip_headers:
                continue
            parts.extend(["-H", shlex.quote(f"{k}: {v}")])

        if req.request_body:
            parts.extend(["--data-raw", shlex.quote(req.request_body)])

        parts.append(shlex.quote(url))
        return " ".join(parts)

    @staticmethod
    def to_har(bundle: CapsuleBundle) -> Dict[str, Any]:
        """Exports the captured HTTP window as a standard HAR 1.2 JSON dictionary."""
        exchanges: List[HttpExchange] = list(bundle.window_requests or [])
        if bundle.target_request and all(
            e.request_id != bundle.target_request.request_id for e in exchanges
        ):
            exchanges.append(bundle.target_request)

        entries: List[Dict[str, Any]] = []
        for ex in exchanges:
            started_iso = datetime.fromtimestamp(ex.timestamp, tz=timezone.utc).isoformat()
            req_headers = [{"name": k, "value": v} for k, v in ex.request_headers.items()]
            resp_headers = [{"name": k, "value": v} for k, v in ex.response_headers.items()]
            query_items = [
                {"name": k, "value": v}
                for k, vals in ex.query_params.items()
                for v in vals
            ]
            req_obj: Dict[str, Any] = {
                "method": ex.method,
                "url": ex.url,
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": req_headers,
                "queryString": query_items,
                "headersSize": -1,
                "bodySize": len(ex.request_body.encode("utf-8")) if ex.request_body else 0,
            }
            if ex.request_body is not None:
                req_obj["postData"] = {
                    "mimeType": ex.request_content_type or "application/octet-stream",
                    "text": ex.request_body,
                }

            resp_ctype = ex.response_headers.get(
                "Content-Type", ex.response_headers.get("content-type", "text/plain")
            )
            resp_obj: Dict[str, Any] = {
                "status": ex.response_status,
                "statusText": ex.error_type or "",
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": resp_headers,
                "content": {
                    "size": len(ex.response_body.encode("utf-8")) if ex.response_body else 0,
                    "mimeType": resp_ctype,
                    "text": ex.response_body or "",
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": len(ex.response_body.encode("utf-8")) if ex.response_body else 0,
            }
            entries.append(
                {
                    "startedDateTime": started_iso,
                    "time": round(ex.duration_ms, 3),
                    "request": req_obj,
                    "response": resp_obj,
                    "cache": {},
                    "timings": {"send": 0, "wait": round(ex.duration_ms, 3), "receive": 0},
                }
            )

        return {
            "log": {
                "version": "1.2",
                "creator": {"name": "capsule", "version": "1.1.0"},
                "entries": entries,
            }
        }

    @staticmethod
    def to_markdown(bundle: CapsuleBundle) -> str:
        """Generates a clean GitHub Issue Markdown bug report from a capsule."""
        created_iso = datetime.fromtimestamp(bundle.created_at, tz=timezone.utc).isoformat()
        lines = [
            f"# Bug Report: {bundle.summary or 'Captured Failure'}",
            "",
            f"- **Capsule ID:** `{bundle.capsule_id}`",
            f"- **Captured At:** `{created_iso}`",
            f"- **Redacted Secrets:** {bundle.environment.redacted_count}",
        ]
        if bundle.git.is_git_repo:
            lines.append(
                f"- **Git:** `{bundle.git.branch}` @ `{bundle.git.commit_sha[:8]}` "
                f"({'dirty' if bundle.git.is_dirty else 'clean'})"
            )

        if bundle.target_request:
            req = bundle.target_request
            lines.extend([
                "",
                "## Failing HTTP Request",
                "",
                f"`{req.method} {req.path}` -> **HTTP {req.response_status}** ({req.duration_ms} ms)",
            ])
            if req.error_type:
                lines.append(f"\n**Error:** `{req.error_type}: {req.error_message}`")
            lines.extend(["", "```bash", CapsuleExporter.to_curl(bundle), "```"])
            if req.traceback:
                lines.extend(["", "### Traceback", "", "```text", req.traceback.rstrip(), "```"])

        if bundle.database.tables:
            lines.extend([
                "",
                f"## Captured Database Slice ({bundle.database.total_captured_rows} rows)",
                "",
                "| Table | Captured / Total | Reason |",
                "| :--- | :---: | :--- |",
            ])
            for tname, snap in bundle.database.tables.items():
                lines.append(f"| `{tname}` | {len(snap.rows)} / {snap.total_rows_in_db} | {snap.capture_reason} |")

        if bundle.git.unstaged_diff:
            lines.extend([
                "",
                "## Local Unstaged Diff",
                "",
                "```diff",
                bundle.git.unstaged_diff.rstrip(),
                "```",
            ])

        return "\n".join(lines) + "\n"

    @staticmethod
    def to_pytest(bundle: CapsuleBundle, capsule_filename: str = "bug.capsule") -> str:
        """Generates a standalone pytest / unittest regression test for a capsule archive."""
        req = bundle.target_request
        expected_status = req.response_status if req else 500
        method = req.method if req else "GET"
        path = req.path if req else "/"
        return (
            '"""Auto-generated regression test from Capsule archive."""\n\n'
            "from pathlib import Path\n"
            "from capsule import CapsuleReplayer\n\n\n"
            "def test_capsule_regression():\n"
            f"    # Replays {method} {path} (originally HTTP {expected_status})\n"
            f"    capsule_path = Path({json.dumps(capsule_filename)})\n"
            "    report = CapsuleReplayer(capsule_path).replay()\n"
            "    assert report['status'] == 'ok'\n"
            "    # Once the bug is fixed, update this assertion to expect reproduced == False\n"
            "    assert report['replayed']['status_code'] is not None\n"
        )


def re_redact_bundle(
    bundle: CapsuleBundle,
    *,
    strict_mode: bool = False,
    custom_sensitive_keys: Optional[Iterable[str]] = None,
    redact_pii: bool = False,
) -> CapsuleBundle:
    """Re-scrubs an existing CapsuleBundle with stricter rules or additional sensitive keys."""
    scrubber = SecretScrubber(
        strict_mode=strict_mode,
        custom_sensitive_keys=custom_sensitive_keys,
        redact_pii=redact_pii,
    )
    raw = bundle.to_dict()

    def _scrub_ex_dict(d: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not d:
            return d
        d = dict(d)
        d["url"] = scrubber.scrub_url(d.get("url", ""))
        d["request_headers"] = scrubber.scrub_headers(d.get("request_headers", {}))
        d["response_headers"] = scrubber.scrub_headers(d.get("response_headers", {}))
        d["request_body"] = scrubber.scrub_http_body(d.get("request_body"), d.get("request_content_type", ""))
        resp_ct = d.get("response_headers", {}).get("Content-Type", "")
        d["response_body"] = scrubber.scrub_http_body(d.get("response_body"), resp_ct)
        if d.get("error_message"):
            d["error_message"] = scrubber.scrub_string(d["error_message"], key_hint="error_message")
        if d.get("traceback"):
            d["traceback"] = scrubber.scrub_string(d["traceback"], key_hint="traceback")
        return d

    raw["target_request"] = _scrub_ex_dict(raw.get("target_request"))
    raw["window_requests"] = [_scrub_ex_dict(x) for x in raw.get("window_requests", [])]

    env = raw.get("environment", {})
    env["env_vars"] = scrubber.scrub_env_dict(env.get("env_vars", {}))
    env["dotenv_files"] = {
        k: scrubber.scrub_env_dict(v) for k, v in env.get("dotenv_files", {}).items()
    }
    env["config_files"] = {
        k: scrubber.scrub_value(v, key_hint=k) for k, v in env.get("config_files", {}).items()
    }

    db = raw.get("database", {})
    for tname, snap in db.get("tables", {}).items():
        snap["rows"] = [scrubber.scrub_db_row(r, table_name=tname) for r in snap.get("rows", [])]

    raw["logs"] = [scrubber.scrub_value(entry, key_hint="log") for entry in raw.get("logs", [])]

    env["redacted_count"] = int(env.get("redacted_count", 0)) + scrubber.redacted_count
    merged_keys = list(dict.fromkeys([*env.get("redacted_keys", []), *scrubber.redacted_keys]))
    env["redacted_keys"] = merged_keys

    return CapsuleBundle.from_dict(raw)
