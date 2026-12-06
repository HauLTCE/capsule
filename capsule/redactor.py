"""Multi-layered secret scrubbing and redaction engine for Capsule."""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


class SecretScrubber:
    """Strips secrets from env configs, HTTP headers, bodies, URLs, and DB rows."""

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
        ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-(?:api03-)?[0-9a-zA-Z\-_]{20,200}\b")),
        ("OPENAI_API_KEY", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[0-9a-zA-Z\-_]{20,200}\b")),
        ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
        ("SENDGRID_KEY", re.compile(r"\bSG\.[0-9A-Za-z\-_]{16,64}\.[0-9A-Za-z\-_]{16,64}\b")),
        ("TWILIO_KEY", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
        ("NPM_TOKEN", re.compile(r"\bnpm_[0-9a-zA-Z]{36}\b")),
        ("PYPI_TOKEN", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[0-9a-zA-Z\-_]{30,}\b")),
        ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
        ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")),
        ("BASIC_AUTH", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}")),
        ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{24,}\b")),
        ("DISCORD_TOKEN", re.compile(r"\b[MN][A-Za-z\d]{23,28}\.[\w-]{6}\.[\w-]{27,}\b")),
        ("MAILGUN_KEY", re.compile(r"\bkey-[0-9a-fA-F]{32}\b")),
        ("AZURE_SAS_SIG", re.compile(r"(?i)(?<=[?&]sig=)[A-Za-z0-9%+/=]{24,}")),
        ("SUPABASE_KEY", re.compile(r"\bsbp_[0-9a-fA-F]{40}\b")),
    )

    EMAIL_PII_PATTERN: re.Pattern[str] = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    IPV4_PII_PATTERN: re.Pattern[str] = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")

    # Connection URI with embedded credentials: scheme://user:password@host...
    URI_CREDENTIAL_PATTERN: re.Pattern[str] = re.compile(
        r"\b((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|ftp|sftp|http|https)://[^:/@\s]+:)([^@\s]+)(@[^\s\"']+)",
        re.IGNORECASE,
    )

    # Candidate credit card pattern (13 to 19 digits, optionally separated by spaces or dashes)
    CREDIT_CARD_CANDIDATE: re.Pattern[str] = re.compile(
        r"\b(?:\d[ -]*?){13,19}\b"
    )

    # UUID pattern to avoid false positives
    UUID_PATTERN: re.Pattern[str] = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )

    # Git SHA pattern to avoid false positives
    GIT_SHA_PATTERN: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{40}$")

    def __init__(
        self,
        strict_mode: bool = False,
        custom_sensitive_keys: Optional[Iterable[str]] = None,
        custom_safe_keys: Optional[Iterable[str]] = None,
        enable_entropy_detection: bool = True,
        entropy_threshold: float = 4.35,
        redact_pii: bool = False,
    ) -> None:
        self.strict_mode = strict_mode
        self.custom_sensitive_keys = {k.lower() for k in (custom_sensitive_keys or [])}
        self.custom_safe_keys = {k.lower() for k in (custom_safe_keys or [])}
        self.enable_entropy_detection = enable_entropy_detection
        self.entropy_threshold = entropy_threshold
        self.redact_pii = redact_pii
        self.redacted_count: int = 0
        self.redacted_keys: List[str] = []

    def _record_redaction(self, key_label: str) -> None:
        self.redacted_count += 1
        if key_label and key_label not in self.redacted_keys:
            self.redacted_keys.append(key_label)

    def make_placeholder(self, raw_value: str, category: str = "SECRET") -> str:
        """Creates a deterministic redaction placeholder so equality comparisons still work."""
        if not raw_value:
            return f"[REDACTED:{category}:EMPTY]"
        if self.strict_mode:
            return "[REDACTED]"
        digest = hashlib.sha256(raw_value.encode("utf-8", errors="replace")).hexdigest()[:6]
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

    def is_sensitive_key(self, key: str, value: Any = None) -> bool:
        """Determines whether a dictionary/header/env key name represents a secret."""
        if not key:
            return False
        key_clean = key.strip()
        key_lower = key_clean.lower()

        if key_lower in self.custom_safe_keys:
            return False
        if key_lower in self.custom_sensitive_keys:
            return True

        # Special case: POSIX 'PWD' environment variable is working directory (starts with / or C:\)
        if key_clean == "PWD" and isinstance(value, str) and (
            value.startswith("/") or re.match(r"^[A-Za-z]:\\", value)
        ):
            return False

        if key_lower in self.SAFE_KEY_WHITELIST:
            return False

        for pattern in self.SENSITIVE_KEY_PATTERNS:
            if pattern.search(key_lower):
                return True
        return False

    def _looks_like_high_entropy_secret(self, value: str) -> bool:
        """Checks if a standalone token looks like a random cryptographic secret."""
        if not self.enable_entropy_detection:
            return False
        val = value.strip()
        if len(val) < 24 or len(val) > 512 or " " in val or "\n" in val:
            return False
        if (
            val.startswith("/")
            or val.startswith("./")
            or val.startswith("../")
            or val.startswith("http://")
            or val.startswith("https://")
            or self.UUID_PATTERN.match(val)
            or self.GIT_SHA_PATTERN.match(val)
        ):
            return False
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
            self._record_redaction(key_hint or "URI_PASSWORD")
            return f"{prefix}{self.make_placeholder(secret_part, 'URI_PASSWORD')}{suffix}"

        result = self.URI_CREDENTIAL_PATTERN.sub(_replace_uri, result)

        # 2. Scrub known secret patterns
        for category, pattern in self.VALUE_PATTERNS:
            def _replace_pat(match: re.Match[str], cat: str = category) -> str:
                raw = match.group(0)
                self._record_redaction(key_hint or cat)
                return self.make_placeholder(raw, cat)

            result = pattern.sub(_replace_pat, result)

        # 3. Scrub Luhn-valid credit card numbers
        def _replace_cc(match: re.Match[str]) -> str:
            candidate = match.group(0)
            if self.is_luhn_valid(candidate):
                self._record_redaction(key_hint or "CREDIT_CARD")
                return self.make_placeholder(candidate, "CREDIT_CARD")
            return candidate

        result = self.CREDIT_CARD_CANDIDATE.sub(_replace_cc, result)

        # 4. Check high-entropy standalone token
        if result == text and self._looks_like_high_entropy_secret(result):
            self._record_redaction(key_hint or "HIGH_ENTROPY_TOKEN")
            return self.make_placeholder(result, "HIGH_ENTROPY")

        # 5. Optional PII scrubbing (emails and non-loopback IPv4 addresses)
        if self.redact_pii:
            def _sub_email(m: re.Match[str]) -> str:
                self._record_redaction(key_hint or "pii.email")
                return self.make_placeholder(m.group(0), "PII_EMAIL")

            def _sub_ip(m: re.Match[str]) -> str:
                ip = m.group(0)
                if ip in ("127.0.0.1", "0.0.0.0"):
                    return ip
                self._record_redaction(key_hint or "pii.ipv4")
                return self.make_placeholder(ip, "PII_IP")

            result = self.EMAIL_PII_PATTERN.sub(_sub_email, result)
            result = self.IPV4_PII_PATTERN.sub(_sub_ip, result)

        return result

    def scrub_url(self, url: str) -> str:
        """Scrubs credentials and sensitive query parameters from a URL."""
        if not url or not isinstance(url, str):
            return url
        try:
            # First scrub any embedded user:password@host credentials via URI_CREDENTIAL_PATTERN
            # (handles passwords containing '#' or '?' before urlsplit runs)
            def _replace_uri(match: re.Match[str]) -> str:
                prefix, secret_part, suffix = match.group(1), match.group(2), match.group(3)
                if secret_part.startswith("[REDACTED"):
                    return match.group(0)
                self._record_redaction("URI_PASSWORD")
                return f"{prefix}{self.make_placeholder(secret_part, 'URI_PASSWORD')}{suffix}"

            pre_scrubbed = self.URI_CREDENTIAL_PATTERN.sub(_replace_uri, url)
            parts = urlsplit(pre_scrubbed)
            netloc = parts.netloc
            if "@" in netloc:
                userinfo, hostinfo = netloc.rsplit("@", 1)
                if ":" in userinfo:
                    user, pwd = userinfo.split(":", 1)
                    if not pwd.startswith("[REDACTED"):
                        self._record_redaction("URL_PASSWORD")
                        pwd = self.make_placeholder(pwd, "URI_PASSWORD")
                    netloc = f"{user}:{pwd}@{hostinfo}"
            query = parts.query
            if query:
                q_pairs = parse_qsl(query, keep_blank_values=True)
                scrubbed_pairs = []
                for k, v in q_pairs:
                    if self.is_sensitive_key(k, v):
                        self._record_redaction(f"query.{k}")
                        scrubbed_pairs.append((k, self.make_placeholder(v, "QUERY_SECRET")))
                    else:
                        scrubbed_pairs.append((k, self.scrub_string(v, key_hint=f"query.{k}")))
                query = urlencode(scrubbed_pairs)
            return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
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
                try:
                    parsed = json.loads(value)
                    scrubbed_json = self.scrub_value(parsed, key_hint=key_hint)
                    return json.dumps(scrubbed_json, sort_keys=True)
                except Exception:
                    pass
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
                        self._record_redaction(full_key)
                        out[k_str] = self.make_placeholder(str(v), "SECRET")
                else:
                    out[k_str] = self.scrub_value(v, key_hint=full_key)
            return out

        if isinstance(value, list):
            return [self.scrub_value(item, key_hint=key_hint) for item in value]

        if isinstance(value, tuple):
            return [self.scrub_value(item, key_hint=key_hint) for item in value]

        return str(value)

    def scrub_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Scrubs HTTP request or response headers."""
        if not headers:
            return {}
        scrubbed: Dict[str, str] = {}
        for k, v in headers.items():
            if self.is_sensitive_key(k, v):
                self._record_redaction(f"header.{k}")
                scrubbed[k] = self.make_placeholder(str(v), "HEADER_SECRET")
            else:
                scrubbed[k] = self.scrub_string(str(v), key_hint=f"header.{k}")
        return scrubbed

    def scrub_http_body(self, body: Optional[str], content_type: str = "") -> Optional[str]:
        """Scrubs an HTTP request or response body (JSON, form-urlencoded, or raw text)."""
        if body is None or body == "":
            return body

        ctype = (content_type or "").lower()
        stripped = body.strip()

        if "application/json" in ctype or (
            stripped.startswith("{") and stripped.endswith("}")
        ) or (stripped.startswith("[") and stripped.endswith("]")):
            try:
                parsed = json.loads(body)
                scrubbed = self.scrub_value(parsed, key_hint="body")
                return json.dumps(scrubbed, indent=2, sort_keys=True)
            except Exception:
                pass

        if "application/x-www-form-urlencoded" in ctype or (
            "=" in stripped and "&" in stripped and "\n" not in stripped and not stripped.startswith("<")
        ):
            try:
                pairs = parse_qsl(body, keep_blank_values=True)
                if pairs:
                    out_pairs = []
                    for k, v in pairs:
                        if self.is_sensitive_key(k, v):
                            self._record_redaction(f"form.{k}")
                            out_pairs.append((k, self.make_placeholder(v, "FORM_SECRET")))
                        else:
                            out_pairs.append((k, self.scrub_string(v, key_hint=f"form.{k}")))
                    return urlencode(out_pairs)
            except Exception:
                pass

        return self.scrub_string(body, key_hint="body")

    def scrub_env_dict(self, env: Dict[str, str]) -> Dict[str, str]:
        """Scrubs a dictionary of environment variables."""
        out: Dict[str, str] = {}
        for k, v in sorted(env.items()):
            if self.is_sensitive_key(k, v):
                self._record_redaction(f"env.{k}")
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
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and (
                (val.startswith('"') and val.endswith('"'))
                or (val.startswith("'") and val.endswith("'"))
            ):
                val = val[1:-1]
            elif " #" in val:
                val = val.split(" #", 1)[0].strip()
            if key:
                result[key] = val
        return result
