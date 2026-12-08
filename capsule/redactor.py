"""Multi-layered secret scrubbing and redaction engine for Capsule."""

from __future__ import annotations

import base64
import logging
import hashlib
import hmac
import json
import math
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


_logger = logging.getLogger(__name__)

class SecretScrubber:
    """Strips secrets from env configs, HTTP headers, bodies, URLs, diffs, and DB rows."""

    # Key names that indicate sensitive values when matched case-insensitively
    SENSITIVE_KEY_PATTERNS: Tuple[re.Pattern[str], ...] = tuple(
        re.compile(p, re.IGNORECASE)
        for p in (
            r"(^|_|-|\.)password($|_|-|\.|s|hash)",
            r"(^|_|-|\.)passwd($|_|-|\.)",
            r"(^|_|-|\.)pwd($|_|-|\.)",
            r"(^|_|-|\.)secret($|_|-|\.|s|key)",
            r"(^|_|-|\.)api[_.\-]?key($|_|-|\.|s)",
            r"(^|_|-|\.)apikey($|_|-|\.)",
            r"(^|_|-|\.)access[_.\-]?key($|_|-|\.|id)",
            r"(^|_|-|\.)private[_.\-]?key($|_|-|\.)",
            r"(^|_|-|\.)client[_.\-]?secret($|_|-|\.)",
            r"(^|_|-|\.)auth[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)access[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)refresh[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)id[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)session[_.\-]?(id|key|secret|token)($|_|-|\.)",
            r"(^|_|-|\.)jwt[_.\-]?(secret|key|token)?($|_|-|\.)",
            r"(^|_|-|\.)bearer($|_|-|\.)",
            r"(^|_|-|\.)authorization($|_|-|\.)",
            r"(^|_|-|\.)proxy[_.\-]?authorization($|_|-|\.)",
            r"(^|_|-|\.)cookie($|_|-|\.|s)",
            r"(^|_|-|\.)set[_.\-]?cookie($|_|-|\.)",
            r"(^|_|-|\.)x[_.\-]?api[_.\-]?key($|_|-|\.)",
            r"(^|_|-|\.)x[_.\-]?auth[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)x[_.\-]?csrf[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)csrf[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)stripe[_.\-]?(key|secret|webhook)($|_|-|\.)",
            r"(^|_|-|\.)aws[_.\-]?(secret|session|access)($|_|-|\.)",
            r"(^|_|-|\.)github[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)gitlab[_.\-]?token($|_|-|\.)",
            r"(^|_|-|\.)slack[_.\-]?(token|webhook|signing)($|_|-|\.)",
            r"(^|_|-|\.)openai[_.\-]?api[_.\-]?key($|_|-|\.)",
            r"(^|_|-|\.)anthropic[_.\-]?api[_.\-]?key($|_|-|\.)",
            r"(^|_|-|\.)sendgrid[_.\-]?api[_.\-]?key($|_|-|\.)",
            r"(^|_|-|\.)twilio[_.\-]?(auth|token|sid)($|_|-|\.)",
            r"(^|_|-|\.)encryption[_.\-]?key($|_|-|\.)",
            r"(^|_|-|\.)master[_.\-]?key($|_|-|\.)",
            r"(^|_|-|\.)signing[_.\-]?key($|_|-|\.)",
            r"(^|_|-|\.)webhook[_.\-]?secret($|_|-|\.)",
            r"(^|_|-|\.)credit[_.\-]?card($|_|-|\.|number)",
            r"(^|_|-|\.)card[_.\-]?number($|_|-|\.)",
            r"(^|_|-|\.)cvv($|_|-|\.|2)",
            r"(^|_|-|\.)cvc($|_|-|\.)",
            r"(^|_|-|\.)ssn($|_|-|\.)",
            r"(^|_|-|\.)tax[_.\-]?id($|_|-|\.)",
            r"(^|_|-|\.)passphrase($|_|-|\.)",
            r"(^|_|-|\.)private[_.\-]?cert($|_|-|\.)",
            r"(^|_|-|\.)credentials($|_|-|\.)",
            r"(^|_|-|\.)token($|_|-|\.)",
        )
    )

    # CamelCase splitter so keys like `apiKey`, `accessToken`, `userPassword` match patterns above
    _CAMEL_BOUNDARY_1 = re.compile(r"(.)([A-Z][a-z]+)")
    _CAMEL_BOUNDARY_2 = re.compile(r"([a-z0-9])([A-Z])")

    # Keys that are explicitly safe even if they contain words like 'key'
    SAFE_KEY_WHITELIST: Set[str] = {
        "id",
        "uuid",
        "request_id",
        "trace_id",
        "span_id",
        "correlation_id",
        "order_id",
        "user_id",
        "cart_id",
        "item_id",
        "product_id",
        "customer_id",
        "sku",
        "path",
        "url",
        "uri",
        "host",
        "hostname",
        "port",
        "method",
        "status",
        "content-type",
        "content_type",
        "content-length",
        "content_length",
        "user-agent",
        "user_agent",
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "date",
        "server",
        "transfer-encoding",
        "vary",
        "origin",
        "referer",
        "commit_sha",
        "branch",
        "public_key_id",
        "primary_key",
        "foreign_key",
        "idempotency_key",
        "sort_key",
        "partition_key",
        "routing_key",
        "cache_key",
        "locale",
        "timezone",
        "tz",
        "lang",
        "pythonpath",
        "virtual_env",
        "home",
        "user",
        "shell",
        "term",
    }

    # Value regex patterns for well-known secret formats (ordered from most specific to general)
    VALUE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
        ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PRIVATE )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PRIVATE )?PRIVATE KEY-----")),
        ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
        ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{10,99}\b")),
        ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{30,255}\b|\bgithub_pat_[0-9a-zA-Z_]{22,255}\b")),
        ("GITLAB_TOKEN", re.compile(r"\bglpat-[0-9a-zA-Z\-_]{20,64}\b")),
        ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9a-zA-Z\-]{10,250}\b")),
        ("SLACK_WEBHOOK", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9a-zA-Z]{16,}")),
        ("DISCORD_WEBHOOK", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,80}")),
        ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-(?:api03-)?[0-9a-zA-Z\-_]{20,200}\b")),
        ("OPENAI_API_KEY", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[0-9a-zA-Z\-_]{20,200}\b")),
        ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
        ("SENDGRID_KEY", re.compile(r"\bSG\.[0-9A-Za-z\-_]{16,64}\.[0-9A-Za-z\-_]{16,64}\b")),
        ("TWILIO_KEY", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
        ("NPM_TOKEN", re.compile(r"\bnpm_[0-9a-zA-Z]{36}\b")),
        ("PYPI_TOKEN", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[0-9a-zA-Z\-_]{30,}\b")),
        ("DIGITALOCEAN_TOKEN", re.compile(r"\bdop_v1_[0-9a-f]{64}\b")),
        ("TELEGRAM_BOT_TOKEN", re.compile(r"\b[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}\b")),
        ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
        ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")),
        ("BASIC_AUTH", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/]{4,}={0,2}")),
    )

    # Connection URI with embedded credentials: scheme://user:password@host...
    # Uses greedy password group up to the last '@' before host so passwords with '@' are fully scrubbed.
    URI_CREDENTIAL_PATTERN: re.Pattern[str] = re.compile(
        r"\b((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|ftp|sftp|http|https)://[^:/@\s]+:)([^\s\"']+)(@[^/@\s\"']+[^\s\"']*)",
        re.IGNORECASE,
    )

    # Candidate credit card pattern without catastrophic backtracking (13 to 19 digits)
    CREDIT_CARD_CANDIDATE: re.Pattern[str] = re.compile(
        r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"
    )

    # Embedded token candidate for entropy scanning inside multi-word text
    EMBEDDED_TOKEN_CANDIDATE: re.Pattern[str] = re.compile(
        r"(?<![A-Za-z0-9_./\-:])([A-Za-z0-9_\-+/=]{24,512})(?![A-Za-z0-9_./\-:])"
    )

    # UUID and Git SHA patterns to avoid false positives
    UUID_PATTERN: re.Pattern[str] = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    GIT_SHA_PATTERN: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{40}$")
    HEX_SECRET_PATTERN: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{32,128}$")

    def __init__(
        self,
        strict_mode: bool = False,
        custom_sensitive_keys: Optional[Iterable[str]] = None,
        custom_safe_keys: Optional[Iterable[str]] = None,
        enable_entropy_detection: bool = True,
        entropy_threshold: float = 4.35,
        hash_salt: Optional[bytes] = None,
    ) -> None:
        self.strict_mode = strict_mode
        self.custom_sensitive_keys = {k.lower() for k in (custom_sensitive_keys or [])}
        self.custom_safe_keys = {k.lower() for k in (custom_safe_keys or [])}
        self.enable_entropy_detection = enable_entropy_detection
        self.entropy_threshold = entropy_threshold
        # Per-instance random salt prevents cross-capsule offline brute-force while keeping
        # placeholders deterministic for equality comparisons within a single capsule.
        self._hash_salt = hash_salt if hash_salt is not None else os.urandom(16)
        self.redacted_count: int = 0
        self.redacted_keys: List[str] = []

    def record_redaction(self, key_label: str) -> None:
        """Records a redaction event for summary reporting."""
        self.redacted_count += 1
        if key_label and key_label not in self.redacted_keys:
            self.redacted_keys.append(key_label)

    # Backwards-compatible alias
    _record_redaction = record_redaction

    def make_placeholder(self, raw_value: str, category: str = "SECRET") -> str:
        """Creates a deterministic redaction placeholder scoped to this scrubber instance."""
        if self.strict_mode:
            return "[REDACTED]"
        if not raw_value:
            return f"[REDACTED:{category}:EMPTY]"
        digest = hmac.new(
            self._hash_salt,
            raw_value.encode("utf-8", errors="replace"),
            hashlib.sha256,
        ).hexdigest()[:8]
        return f"[REDACTED:{category}:{digest}]"

    @staticmethod
    def shannon_entropy(text: str) -> float:
        """Computes Shannon entropy in bits per character."""
        if not text:
            return 0.0
        length = len(text)
        counts: Dict[str, int] = {}
        for ch in text:
            counts[ch] = counts.get(ch, 0) + 1
        return -sum((c / length) * math.log2(c / length) for c in counts.values())

    @staticmethod
    def is_luhn_valid(card_str: str) -> bool:
        """Checks whether a digit string passes the Luhn checksum algorithm."""
        digits = [int(c) for c in card_str if c.isdigit()]
        if len(digits) < 13 or len(digits) > 19:
            return False
        if len(set(digits)) == 1:
            return False
        checksum = 0
        reverse_digits = digits[::-1]
        for idx, d in enumerate(reverse_digits):
            if idx % 2 == 1:
                doubled = d * 2
                checksum += doubled - 9 if doubled > 9 else doubled
            else:
                checksum += d
        return checksum % 10 == 0

    @classmethod
    def _normalize_key(cls, key: str) -> str:
        s1 = cls._CAMEL_BOUNDARY_1.sub(r"\1_\2", key)
        return cls._CAMEL_BOUNDARY_2.sub(r"\1_\2", s1).lower()

    def is_sensitive_key(self, key: str, value: Any = None) -> bool:
        """Determines whether a dictionary/header/env key name represents a secret."""
        if not key:
            return False
        key_clean = key.strip()
        key_lower = key_clean.lower()

        # Fail-closed: explicit custom_sensitive_keys take precedence over custom_safe_keys
        if key_lower in self.custom_sensitive_keys:
            return True
        if key_lower in self.custom_safe_keys:
            return False

        # Special case: POSIX 'PWD' environment variable is working directory (starts with / or C:\)
        if key_clean == "PWD" and isinstance(value, str) and (
            value.startswith("/") or re.match(r"^[A-Za-z]:\\", value)
        ):
            return False

        if key_lower in self.SAFE_KEY_WHITELIST:
            return False

        key_norm = self._normalize_key(key_clean)
        for pattern in self.SENSITIVE_KEY_PATTERNS:
            if pattern.search(key_lower) or (key_norm != key_lower and pattern.search(key_norm)):
                return True
        return False

    def _looks_like_high_entropy_secret(self, value: str) -> bool:
        """Checks if a token looks like a random cryptographic secret."""
        if not self.enable_entropy_detection:
            return False
        val = value.strip()
        if len(val) < 24 or len(val) > 512 or " " in val or "\n" in val:
            return False
        if (
            "[REDACTED" in val
            or "://" in val
            or val.startswith("/")
            or val.startswith("./")
            or val.startswith("../")
            or self.UUID_PATTERN.match(val)
            or self.GIT_SHA_PATTERN.match(val)
        ):
            return False
        # Detect long high-entropy hex keys (e.g. 64-char HMAC/AES hex keys, excluding 40-char git SHAs)
        if self.HEX_SECRET_PATTERN.match(val) and len(val) != 40:
            return self.shannon_entropy(val) >= 3.5
        has_lower = any(c.islower() for c in val)
        has_upper = any(c.isupper() for c in val)
        has_digit = any(c.isdigit() for c in val)
        if not (has_lower and has_upper and has_digit):
            return False
        return self.shannon_entropy(val) >= self.entropy_threshold

    def scrub_string(self, text: str, key_hint: str = "") -> str:
        """Scrubs embedded secrets, connection URIs, tokens, and credit cards from a string."""
        if not text or not isinstance(text, str):
            return text

        result = text

        # 1. Scrub URI credentials (e.g., postgres://user:pass@host/db)
        def _replace_uri(match: re.Match[str]) -> str:
            prefix, secret_part, suffix = match.group(1), match.group(2), match.group(3)
            if secret_part.startswith("[REDACTED"):
                return match.group(0)
            self.record_redaction(key_hint or "URI_PASSWORD")
            return f"{prefix}{self.make_placeholder(secret_part, 'URI_PASSWORD')}{suffix}"

        result = self.URI_CREDENTIAL_PATTERN.sub(_replace_uri, result)

        # 2. Scrub known secret patterns
        for category, pattern in self.VALUE_PATTERNS:
            def _replace_pat(match: re.Match[str], cat: str = category) -> str:
                raw = match.group(0)
                if raw.startswith("[REDACTED"):
                    return raw
                self.record_redaction(key_hint or cat)
                return self.make_placeholder(raw, cat)

            result = pattern.sub(_replace_pat, result)

        # 3. Scrub Luhn-valid credit card numbers
        def _replace_cc(match: re.Match[str]) -> str:
            candidate = match.group(0)
            if self.is_luhn_valid(candidate):
                self.record_redaction(key_hint or "CREDIT_CARD")
                return self.make_placeholder(candidate, "CREDIT_CARD")
            return candidate

        result = self.CREDIT_CARD_CANDIDATE.sub(_replace_cc, result)

        # 4. Check high-entropy standalone or embedded tokens (even if earlier patterns matched elsewhere)
        if self.enable_entropy_detection:
            if self._looks_like_high_entropy_secret(result):
                self.record_redaction(key_hint or "HIGH_ENTROPY_TOKEN")
                return self.make_placeholder(result, "HIGH_ENTROPY")

            def _replace_embedded_entropy(match: re.Match[str]) -> str:
                tok = match.group(1)
                if self._looks_like_high_entropy_secret(tok):
                    self.record_redaction(key_hint or "HIGH_ENTROPY_TOKEN")
                    return self.make_placeholder(tok, "HIGH_ENTROPY")
                return tok

            result = self.EMBEDDED_TOKEN_CANDIDATE.sub(_replace_embedded_entropy, result)

        return result

    def scrub_url(self, url: str) -> str:
        """Scrubs credentials, sensitive path tokens, and sensitive query parameters from a URL."""
        if not url or not isinstance(url, str):
            return url
        try:
            def _replace_uri(match: re.Match[str]) -> str:
                prefix, secret_part, suffix = match.group(1), match.group(2), match.group(3)
                if secret_part.startswith("[REDACTED"):
                    return match.group(0)
                self.record_redaction("URI_PASSWORD")
                return f"{prefix}{self.make_placeholder(secret_part, 'URI_PASSWORD')}{suffix}"

            pre_scrubbed = self.URI_CREDENTIAL_PATTERN.sub(_replace_uri, url)
            parts = urlsplit(pre_scrubbed)
            netloc = parts.netloc
            if "@" in netloc:
                userinfo, hostinfo = netloc.rsplit("@", 1)
                if ":" in userinfo:
                    user, pwd = userinfo.split(":", 1)
                    if not pwd.startswith("[REDACTED"):
                        self.record_redaction("URL_PASSWORD")
                        pwd = self.make_placeholder(pwd, "URI_PASSWORD")
                    netloc = f"{user}:{pwd}@{hostinfo}"
            path = parts.path
            if path:
                scrubbed_segs = [
                    self.scrub_string(seg, key_hint="url.path") if seg else seg
                    for seg in path.split("/")
                ]
                path = "/".join(scrubbed_segs)
            query = parts.query
            if query:
                q_pairs = parse_qsl(query, keep_blank_values=True)
                scrubbed_pairs = []
                for k, v in q_pairs:
                    if self.is_sensitive_key(k, v):
                        self.record_redaction(f"query.{k}")
                        scrubbed_pairs.append((k, self.make_placeholder(v, "QUERY_SECRET")))
                    else:
                        scrubbed_pairs.append((k, self.scrub_string(v, key_hint=f"query.{k}")))
                query = urlencode(scrubbed_pairs)
            return urlunsplit((parts.scheme, netloc, path, query, parts.fragment))
        except Exception:
            return self.scrub_string(url, key_hint="url")

    def scrub_value(self, value: Any, key_hint: str = "") -> Any:
        """Recursively scrubs dicts, lists, tuples, and primitive values."""
        if value is None or isinstance(value, (bool, int, float)):
            return value

        if isinstance(value, str):
            stripped = value.strip()
            if (stripped.startswith("{") and stripped.endswith("}")) or (
                stripped.startswith("[") and stripped.endswith("]")
            ):
                before_count = self.redacted_count
                try:
                    parsed = json.loads(value)
                    scrubbed_json = self.scrub_value(parsed, key_hint=key_hint)
                    if self.redacted_count > before_count:
                        return json.dumps(scrubbed_json, separators=(",", ":"), sort_keys=True)
                    return value
                except (json.JSONDecodeError, TypeError, ValueError) as exc:
                    _logger.debug("String value is not valid JSON: %s", exc)
            return self.scrub_string(value, key_hint=key_hint)

        if isinstance(value, dict):
            out: Dict[str, Any] = {}
            for k, v in value.items():
                k_str = str(k)
                full_key = f"{key_hint}.{k_str}" if key_hint else k_str
                if self.is_sensitive_key(k_str, v):
                    if v is None:
                        out[k_str] = None
                    else:
                        self.record_redaction(full_key)
                        out[k_str] = self.make_placeholder(str(v), "SECRET")
                else:
                    out[k_str] = self.scrub_value(v, key_hint=full_key)
            return out

        if isinstance(value, list):
            return [self.scrub_value(item, key_hint=key_hint) for item in value]

        if isinstance(value, tuple):
            return tuple(self.scrub_value(item, key_hint=key_hint) for item in value)

        return self.scrub_string(str(value), key_hint=key_hint)

    def scrub_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Scrubs HTTP request or response headers."""
        if not headers:
            return {}
        scrubbed: Dict[str, str] = {}
        for k, v in headers.items():
            if self.is_sensitive_key(k, v):
                self.record_redaction(f"header.{k}")
                scrubbed[k] = self.make_placeholder(str(v), "HEADER_SECRET")
            else:
                scrubbed[k] = self.scrub_string(str(v), key_hint=f"header.{k}")
        return scrubbed

    def scrub_http_body(self, body: Optional[str], content_type: str = "") -> Optional[str]:
        """Scrubs an HTTP request or response body (JSON, form-urlencoded, multipart, or raw text)."""
        if body is None or body == "":
            return body

        ctype = (content_type or "").lower()
        stripped = body.strip()

        if "application/json" in ctype or (
            stripped.startswith("{") and stripped.endswith("}")
        ) or (stripped.startswith("[") and stripped.endswith("]")):
            before_count = self.redacted_count
            try:
                parsed = json.loads(body)
                scrubbed = self.scrub_value(parsed, key_hint="body")
                if self.redacted_count > before_count:
                    return json.dumps(scrubbed, separators=(",", ":"), sort_keys=True)
                return body
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                _logger.debug("Body is not valid JSON: %s", exc)

        if "application/x-www-form-urlencoded" in ctype or (
            "=" in stripped and "&" in stripped and "\n" not in stripped and not stripped.startswith("<")
        ):
            try:
                pairs = parse_qsl(body, keep_blank_values=True)
                if pairs:
                    out_pairs = []
                    for k, v in pairs:
                        if self.is_sensitive_key(k, v):
                            self.record_redaction(f"form.{k}")
                            out_pairs.append((k, self.make_placeholder(v, "FORM_SECRET")))
                        else:
                            out_pairs.append((k, self.scrub_string(v, key_hint=f"form.{k}")))
                    return urlencode(out_pairs)
            except (TypeError, ValueError) as exc:
                _logger.debug("Body is not valid form-urlencoded data: %s", exc)

        if "multipart/form-data" in ctype:
            # Scrub sensitive named multipart fields as well as raw secret patterns
            def _scrub_part(match: re.Match[str]) -> str:
                header_part, field_name, val_part = match.group(1), match.group(2), match.group(3)
                if self.is_sensitive_key(field_name, val_part):
                    self.record_redaction(f"multipart.{field_name}")
                    return f"{header_part}{self.make_placeholder(val_part.strip(), 'FORM_SECRET')}"
                return f"{header_part}{self.scrub_string(val_part, key_hint=f'multipart.{field_name}')}"

            body = re.sub(
                r'(Content-Disposition:[^\r\n]*name="([^"]+)"[^\r\n]*\r?\n(?:\r?\n|[^\r\n]*\r?\n\r?\n))([\s\S]*?)(?=\r?\n--|\Z)',
                _scrub_part,
                body,
            )
            return self.scrub_string(body, key_hint="body")

        return self.scrub_string(body, key_hint="body")

    def scrub_base64_body(self, body_b64: Optional[str], content_type: str = "") -> Optional[str]:
        """Scrubs a base64-encoded body if it decodes to UTF-8 text."""
        if not body_b64:
            return body_b64
        try:
            raw = base64.b64decode(body_b64.encode("ascii"))
            text = raw.decode("utf-8")
        except Exception:
            return body_b64
        scrubbed = self.scrub_http_body(text, content_type)
        if scrubbed == text:
            return body_b64
        return base64.b64encode((scrubbed or "").encode("utf-8")).decode("ascii")

    def scrub_env_dict(self, env: Dict[str, str]) -> Dict[str, str]:
        """Scrubs a dictionary of environment variables."""
        out: Dict[str, str] = {}
        for k, v in sorted(env.items()):
            if self.is_sensitive_key(k, v):
                self.record_redaction(f"env.{k}")
                out[k] = self.make_placeholder(str(v), "ENV_SECRET")
            else:
                out[k] = self.scrub_string(str(v), key_hint=f"env.{k}")
        return out

    @staticmethod
    def parse_dotenv(content: str) -> Dict[str, str]:
        """Parses a .env file into a key-value dictionary."""
        result: Dict[str, str] = {}
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"^export\s+", line):
                line = re.sub(r"^export\s+", "", line, count=1).strip()
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
                val = val[1:-1].replace('\\"', '"').replace("\\n", "\n")
            elif len(val) >= 2 and val.startswith("'") and val.endswith("'"):
                val = val[1:-1]
            elif " #" in val and "://" not in val:
                val = val.split(" #", 1)[0].strip()
            if key:
                result[key] = val
        return result
