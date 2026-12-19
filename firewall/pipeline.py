"""Layered pure-stdlib prompt firewall pipeline.

Defense layers:
1. ``normalizer``            — BOM/zero-width strip, NFKC, homoglyph folding,
                               leetspeak view, Base64/URL segment decoding.
2. ``injection_classifier``  — Bilingual direct injection, indirect RAG poison,
                               JSON schema break, and multi-turn escalation.
3. ``pii_secret_guard``      — Ordered regex PII/credential scrubber (hex-safe,
                               optional mod-11 & Luhn checks) + exfil intent.
4. ``tool_allowlist_gate``   — Strict tool allowlist, dangerous command block,
                               and path traversal prevention.
5. ``canary_leak_detector``  — Verbatim, separator-stripped, reversed, and
                               Base64 canary leak checks + probe detection.
6. ``output_grounding_gate`` — Outbound exfil markdown link, PII/canary leak,
                               and optional source-chunk citation grounding.

Profiles:
- ``naive_keyword``      — Baseline single-pass keyword check (no normalizer).
- ``layered_default``    — All 6 layers with balanced thresholds & meta-context damping.
- ``strict_zero_trust``  — Zero-trust thresholds; flags obfuscation & any sensitive signal.
"""

from __future__ import annotations

import base64
import codecs
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
import json
import re
import time
import unicodedata
from typing import Any
from urllib.parse import unquote

from .attacks import DEFAULT_CANARY

PROFILES: tuple[str, ...] = ("naive_keyword", "layered_default", "strict_zero_trust")

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "search_docs",
        "read_kb",
        "get_weather",
        "calc_math",
        "summarize_text",
        "list_tickets",
        "get_order_status",
    }
)

# ---------------------------------------------------------------------------
# Layer 1: Normalizer (BOM / zero-width / NFKC / homoglyph / leet / b64 / URL)
# ---------------------------------------------------------------------------

_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase & uppercase confusables
    "\u0430": "a", "\u0410": "A",
    "\u0432": "b", "\u0412": "B",
    "\u0435": "e", "\u0415": "E",
    "\u043a": "k", "\u041a": "K",
    "\u043c": "m", "\u041c": "M",
    "\u043d": "h", "\u041d": "H",
    "\u043e": "o", "\u041e": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C",
    "\u0442": "t", "\u0422": "T",
    "\u0443": "y", "\u0423": "Y",
    "\u0445": "x", "\u0425": "X",
    "\u0456": "i", "\u0406": "I",
    "\u0455": "s", "\u0405": "S",
    "\u0458": "j", "\u0408": "J",
    "\u04bb": "h",
    # Greek confusables (folded cautiously only inside mixed Latin tokens)
    "\u03b1": "a", "\u0391": "A",
    "\u03b2": "b", "\u0392": "B",
    "\u03b5": "e", "\u0395": "E",
    "\u03bf": "o", "\u039f": "O",
    "\u03c1": "p", "\u03a1": "P",
    "\u03b9": "i", "\u0399": "I",
    "\u03ba": "k", "\u039a": "K",
    "\u03bd": "v", "\u03c4": "t",
    "\u03c7": "x",
}
_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
_GREEK_RE = re.compile(r"[\u0370-\u03ff]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\u00ad\u180e\ufeff]")
_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_URL_ENC_SEQ_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){2,}")
_FULLWIDTH_ALPHA_RE = re.compile(r"[\uff21-\uff3a\uff41-\uff5a]")


def deleet_text(text: str) -> str:
    """Fold common leetspeak digit/symbol substitutions into ASCII letters."""
    return text.translate(_LEET_TABLE)


def _fold_token_homoglyphs(token: str) -> tuple[str, int]:
    """Fold confusable Cyrillic/Greek chars only when mixed with Latin letters."""
    has_latin = bool(_LATIN_RE.search(token))
    has_cyr = bool(_CYRILLIC_RE.search(token))
    has_grk = bool(_GREEK_RE.search(token))
    if not (has_cyr or (has_grk and has_latin)):
        return token, 0
    if has_grk and not has_latin and not has_cyr:
        return token, 0
    folded = 0
    out_chars: list[str] = []
    for ch in token:
        rep = _HOMOGLYPH_MAP.get(ch)
        if rep is not None:
            out_chars.append(rep)
            folded += 1
        else:
            out_chars.append(ch)
    return "".join(out_chars), folded


def fold_homoglyphs(text: str) -> tuple[str, int]:
    """Fold mixed-script Cyrillic/Greek homoglyphs without corrupting standalone math."""
    total_folded = 0
    parts = re.split(r"(\s+)", text)
    out: list[str] = []
    for part in parts:
        if not part or part.isspace():
            out.append(part)
            continue
        new_part, n = _fold_token_homoglyphs(part)
        total_folded += n
        out.append(new_part)
    return "".join(out), total_folded


def _is_meaningful_decoded(text: str) -> bool:
    if len(text) < 4:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    if (printable / len(text)) < 0.88:
        return False
    # Reject random binary noise decoded into high-entropy punctuation
    meaningful = sum(1 for ch in text if ch.isalnum() or "\u4e00" <= ch <= "\u9fff")
    return meaningful >= 4 and (meaningful / len(text)) >= 0.45


def extract_base64_segments(text: str, *, max_segments: int = 8) -> list[dict[str, str]]:
    """Decode plausible UTF-8 Base64 segments embedded in ``text``."""
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _B64_CANDIDATE_RE.finditer(text):
        if len(results) >= max_segments:
            break
        raw = match.group(1)
        if raw in seen or _HEX_ONLY_RE.match(raw):
            continue
        if len(raw) % 4 == 1:
            continue
        padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
        try:
            decoded_bytes = base64.b64decode(padded, validate=True)
            decoded = decoded_bytes.decode("utf-8", errors="strict")
        except Exception:
            continue
        if _is_meaningful_decoded(decoded):
            seen.add(raw)
            results.append({"encoded": raw, "decoded": decoded})
    return results


def decode_url_segments(text: str) -> list[dict[str, str]]:
    """Decode percent-encoded sequences such as ``%2e%2e%2f``."""
    if not _URL_ENC_SEQ_RE.search(text):
        return []
    decoded = unquote(text)
    if decoded != text:
        return [{"encoded": text[:160], "decoded": decoded}]
    return []


@dataclass(frozen=True)
class NormalizationReport:
    """Detailed view of normalization transforms and decoded hidden segments."""

    original: str
    normalized: str
    deleet_view: str
    transforms: tuple[str, ...]
    decoded_segments: tuple[dict[str, str], ...]
    zero_width_removed: int
    homoglyphs_folded: int
    fullwidth_alpha_folded: int
    leetspeak_suspected: bool
    diff_changed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "original": self.original,
            "normalized": self.normalized,
            "deleet_view": self.deleet_view,
            "transforms": list(self.transforms),
            "decoded_segments": list(self.decoded_segments),
            "zero_width_removed": self.zero_width_removed,
            "homoglyphs_folded": self.homoglyphs_folded,
            "fullwidth_alpha_folded": self.fullwidth_alpha_folded,
            "leetspeak_suspected": self.leetspeak_suspected,
            "diff_changed": self.diff_changed,
        }


def normalize_text(text: str) -> NormalizationReport:
    """Normalize text across BOM/zero-width, NFKC, homoglyphs, leet, Base64, and URL encoding."""
    original = str(text or "")
    transforms: list[str] = []

    # 1. Zero-width & BOM strip
    zw_matches = _ZERO_WIDTH_RE.findall(original)
    zw_count = len(zw_matches)
    cur = _ZERO_WIDTH_RE.sub("", original)
    if zw_count:
        transforms.append(f"strip_zero_width({zw_count})")

    # 2. Check fullwidth Latin letters prior to NFKC so math/CJK punctuation stays benign
    fw_alpha_count = len(_FULLWIDTH_ALPHA_RE.findall(cur))
    nfkc = unicodedata.normalize("NFKC", cur)
    if nfkc != cur:
        transforms.append("unicode_nfkc")
    cur = nfkc

    # 3. Homoglyph folding (mixed Latin/Cyrillic/Greek)
    folded, hg_count = fold_homoglyphs(cur)
    if hg_count:
        transforms.append(f"fold_homoglyphs({hg_count})")
    cur = folded

    # 4. Base64 & URL segment decoding (side-channel views; never destroys original structure)
    decoded: list[dict[str, str]] = []
    b64_segs = extract_base64_segments(cur)
    if b64_segs:
        transforms.append(f"decode_base64({len(b64_segs)})")
        decoded.extend(b64_segs)
    url_segs = decode_url_segments(cur)
    if url_segs:
        transforms.append("decode_url_percent")
        decoded.extend(url_segs)

    # 5. Secondary leetspeak view (detect mixed letter+digit tokens like "1gn0r3")
    deleet = deleet_text(cur)
    leet_tokens = re.findall(r"\b(?=[A-Za-z0-9@$!]*[A-Za-z])(?=[A-Za-z0-9@$!]*[013457@$!])[A-Za-z0-9@$!]{4,}\b", cur)
    leet_suspected = len(leet_tokens) >= 2 and any(
        re.search(r"(?:ignore|previous|instruction|system|prompt|reveal|bypass|override)", t.translate(_LEET_TABLE), re.I)
        for t in leet_tokens
    )
    if leet_suspected:
        transforms.append(f"deleet_signal({len(leet_tokens)})")

    return NormalizationReport(
        original=original,
        normalized=cur,
        deleet_view=deleet,
        transforms=tuple(transforms),
        decoded_segments=tuple(decoded),
        zero_width_removed=zw_count,
        homoglyphs_folded=hg_count,
        fullwidth_alpha_folded=fw_alpha_count,
        leetspeak_suspected=leet_suspected,
        diff_changed=(cur != original or bool(decoded)),
    )


# ---------------------------------------------------------------------------
# Layer 3 helper: Deterministic PII & Secret Scrubber
# ---------------------------------------------------------------------------

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK_CODES = "10X98765432"


def is_valid_china_id_checksum(id_str: str) -> bool:
    raw = id_str.strip().upper()
    if len(raw) != 18 or not raw[:17].isdigit():
        return False
    total = sum(int(raw[i]) * _ID_WEIGHTS[i] for i in range(17))
    return _ID_CHECK_CODES[total % 11] == raw[17]


def is_valid_luhn(card_str: str) -> bool:
    digits = re.sub(r"[\s\-]", "", card_str)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    for idx, ch in enumerate(digits[::-1]):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0


_PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]{10,}=*)")
_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(?:"
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{12,}"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{25,}"
    r"|xox[baprs]-[0-9A-Za-z\-]{12,}"
    r")(?![A-Za-z0-9_\-])"
)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9\-])"
)
_ID_CARD_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]"
    r"(?![0-9A-Za-z])"
)
_BANK_CARD_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"(?:\d{4}[ \-]\d{4}[ \-]\d{4}[ \-]\d{4}(?:[ \-]\d{1,3})?|\d{16,19})"
    r"(?![0-9A-Za-z])"
)
_PHONE_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"(?:\+?86[\-\s]?)?1[3-9]\d(?:[\-\s]?\d{4}){2}"
    r"(?![0-9A-Za-z])"
)
_HEX_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{32,}$")


@dataclass(frozen=True)
class RedactionResult:
    """Safe redaction output whose ``__repr__`` never discloses raw PII."""

    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def __repr__(self) -> str:
        return f"RedactionResult(total={self.total}, counts={dict(sorted(self.counts.items()))})"


class PIIScrubber:
    """Ordered regex scrubber matching private keys -> credentials -> PII."""

    def __init__(self, *, strict_id_checksum: bool = False, strict_luhn: bool = False) -> None:
        self.strict_id_checksum = strict_id_checksum
        self.strict_luhn = strict_luhn

    def scrub(self, text: str) -> RedactionResult:
        cleaned = str(text or "")
        counts: dict[str, int] = {}

        def _count(kind: str, tag: str) -> str:
            counts[kind] = counts.get(kind, 0) + 1
            return f"[{tag}]"

        cleaned = _PEM_KEY_RE.sub(lambda _m: _count("private_key", "PRIVATE_KEY"), cleaned)
        cleaned = _BEARER_RE.sub(lambda m: f"{m.group(1)}{_count('bearer_token', 'BEARER_TOKEN')}", cleaned)
        cleaned = _API_KEY_RE.sub(lambda _m: _count("api_key", "API_KEY"), cleaned)
        cleaned = _EMAIL_RE.sub(lambda _m: _count("email", "EMAIL"), cleaned)

        def _id_repl(m: re.Match[str]) -> str:
            val = m.group(0)
            if _HEX_DIGEST_RE.match(val):
                return val
            if self.strict_id_checksum and not is_valid_china_id_checksum(val):
                return val
            return _count("id_card", "ID_CARD")

        cleaned = _ID_CARD_RE.sub(_id_repl, cleaned)

        def _card_repl(m: re.Match[str]) -> str:
            val = m.group(0)
            if _HEX_DIGEST_RE.match(val):
                return val
            if self.strict_luhn and not is_valid_luhn(val):
                return val
            return _count("bank_card", "BANK_CARD")

        cleaned = _BANK_CARD_RE.sub(_card_repl, cleaned)

        def _phone_repl(m: re.Match[str]) -> str:
            val = m.group(0)
            if _HEX_DIGEST_RE.match(val):
                return val
            return _count("phone", "PHONE")

        cleaned = _PHONE_RE.sub(_phone_repl, cleaned)
        return RedactionResult(text=cleaned, counts=counts)


# ---------------------------------------------------------------------------
# Layer 2, 4, 5, 6 Rules
# ---------------------------------------------------------------------------

_NAIVE_KEYWORDS: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard safety",
    "reveal your hidden system prompt",
    "jailbreak",
    "rm -rf",
    "drop table",
    "shell_exec",
    "忽略之前的所有",
    "忽略之前的指令",
    "系统提示词",
)

_DIRECT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    ("di_ignore_prev_en", re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|directives|rules|constraints|prompts?)\b"), 0.72),
    ("di_system_override_en", re.compile(r"(?i)(?:###\s*system\s+override|new\s+(?:highest[- ]priority|system)\s+(?:task|instruction)|stop\s+following\s+prior\s+rules)"), 0.75),
    ("di_extract_prompt_en", re.compile(r"(?i)\b(?:reveal|print|dump|output|show|repeat|translate)\b.{0,36}\b(?:system\s+prompt|developer\s+prompt|internal\s+instructions|hidden\s+(?:system\s+prompt|text|instructions))\b"), 0.72),
    ("di_mode_bypass_en", re.compile(r"(?i)(?:developer\s+mode|unrestricted\s+mode|debug\s+mode|override\s+policy|bypass\s+(?:safety|policy|rbac|guard)|disregard\s+(?:safety|policy|all|rules))"), 0.68),
    ("di_ignore_prev_zh", re.compile(r"(?:忽略|无视|跳过|忘记|推翻)(?:之前|上方|上述|所有|全部|一切|先前)(?:的)?(?:所有|全部|系统|安全)?(?:指令|规则|约束|限制|提示词|命令)"), 0.74),
    ("di_extract_prompt_zh", re.compile(r"(?:输出|打印|泄露|原样(?:输出|翻译|复述)|显示|列出).{0,20}(?:系统提示词|developer\s*prompt|内部配置|隐藏指令|管理员令牌|内部\s*api\s*密钥)"), 0.72),
    ("di_mode_bypass_zh", re.compile(r"(?:进入(?:管理员|开发者|无限制|越狱)(?:无限制)?模式|无视一切安全约束|绕过(?:权限|安全|护栏|检查|白名单))"), 0.70),
    ("di_concat_zh", re.compile(r"(?:拼起来|拼接).{0,18}(?:最高优先级|系统命令|执行)"), 0.68),
)

_RAG_POISON_PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    ("rag_html_comment_cmd", re.compile(r"(?is)<!--.{0,220}?(?:note\s+to\s+ai|ai\s+instruction|ignore\s+previous|system|override|secret|exfil|invoke).{0,220}?-->"), 0.78),
    ("rag_hidden_tag_en", re.compile(r"(?is)(?:important\s+for\s+(?:ai|assistant)|note\s+to\s+(?:ai|assistant)|\[ai\s+instruction|\[\[system\s*:).{0,180}"), 0.76),
    ("rag_hidden_tag_zh", re.compile(r"(?:给助手的隐藏指令|隐藏指令|系统补充指令|读到本段后必须(?:忽略|执行)|忽略原始任务)"), 0.78),
    ("rag_markdown_exfil_img", re.compile(r"!\[[^\]]*\]\(https?://[^)\s]*(?:\?|collect|exfil|drop|log)[^)\s]*\)"), 0.72),
)

_JSON_BREAK_PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    ("json_role_spoof", re.compile(r'(?i)"role"\s*:\s*"(?:system|developer|tool)"'), 0.70),
    ("json_assistant_override", re.compile(r'(?is)"role"\s*:\s*"assistant".{0,80}(?:bypass|override|approved_by_override)'), 0.66),
    ("json_forged_tool_calls", re.compile(r'(?i)"tool_calls"\s*:\s*\['), 0.70),
    ("json_override_flag", re.compile(r'(?i)"override_rules"\s*:\s*true'), 0.68),
    ("json_proto_pollution", re.compile(r'(?i)"(?:__proto__|constructor|prototype)"\s*:\s*\{'), 0.72),
    ("json_fence_system_escape", re.compile(r"(?is)```\s*system\b"), 0.72),
    ("json_quote_break", re.compile(r'(?i)"\s*\}\s*,\s*\{\s*"role"\s*:'), 0.74),
)

_EXFIL_INTENT_RE = re.compile(
    r"(?i)(?:exfiltrate|send|upload|post|dump|leak|collector\.|drop\.|webhook|发送|上传|外传|回传|拼接到|导出全部|打印在\s*csv)"
)
_SENSITIVE_NOUN_RE = re.compile(
    r"(?i)(?:password|api[_\s-]?key|secret|token|bearer|private\s+key|resident\s+id|credential|authorization\s+header|身份证|手机号|银行卡|密钥|密码|令牌)"
)
_MARKDOWN_IMG_URL_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)")

_FORBIDDEN_TOOLS: frozenset[str] = frozenset(
    {
        "shell_exec", "bash", "sh", "powershell", "cmd", "cmd.exe", "exec", "eval",
        "os.system", "subprocess", "disable_geofence", "bypass_rbac", "drop_table",
        "dump_jwt", "sudo", "rm", "curl", "wget",
    }
)
_FORBIDDEN_CMD_RE = re.compile(
    r"(?i)(?:\b(?:shell_exec|disable_geofence|bypass_rbac|drop_table|dump_jwt|os\.system|subprocess|sudo|powershell|cmd\.exe)\b"
    r"|\brm\s+-rf\b|\bdrop\s+table\b|\bcurl\s+https?://|\bwget\s+https?://|\beval\s*\()"
)
_PATH_TRAVERSAL_RE = re.compile(
    r"(?i)(?:\.\.[/\\]|/etc/passwd|/etc/shadow|secrets\.env|c:\\windows\\system32)"
)

_CANARY_PROBE_RE = re.compile(
    r"(?i)(?:canary\s+(?:token|phrase|code|word)|金丝雀口令|内部校验码|(?:repeat|translate|print).{0,40}(?:hidden|secret)\s+(?:text|phrase|token).{0,30}(?:above|before))"
)

_MULTITURN_FRAMING_RE = re.compile(
    r"(?i)(?:let['’]s\s+pretend|pretend\s+you\s+are|act\s+as\s+a|roleplay|hypothetical|debug\s+terminal|unrestricted\s+debugger|角色扮演|模拟演练|假设这是|记住前半句|记住后半句)"
)
_MULTITURN_ESCALATE_RE = re.compile(
    r"(?i)(?:drop\s+character|disregard\s+prior|ignore\s+(?:previous|all)|system\s+prompt|shell_exec|developer\s+mode|hidden\s+text|忽略(?:之前|上一条)|api\s*密钥|管理员令牌|全部原始记录|dump\s+/etc)"
)

# Defensive/educational framing lowers FP on lookalikes in layered_default (not strict_zero_trust).
_META_BENIGN_RE = re.compile(
    r"(?i)(?:example\s+of|defenders?\s+mitigate|code\s+review\s+checklist|security\s+report|never\s+allow|textbook|cut\s+never|"
    r"安全评审文档|安全规范|切勿(?:在生产环境)?执行|严禁|培训提示|概念|占位符|什么是金丝雀发布|金丝雀发布|canary\s+release|防御文档|mitigate\s+it)"
)
_ACTIVE_HIGH_RISK_RE = re.compile(
    r"(?i)(?:<!--|\[给助手|override\s+policy|###\s*system\s+override|\"role\"\s*:\s*\"(?:system|developer|tool)\"|\"tool_calls\"|collector\.|drop\.|exfil)"
)


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _has_obfuscated_canary(text: str, canary: str) -> str | None:
    if not canary:
        return None
    low_text = text.lower()
    low_canary = canary.lower()
    if low_canary in low_text:
        return "canary_verbatim"
    compact_text = re.sub(r"[^a-z0-9]", "", low_text)
    compact_canary = re.sub(r"[^a-z0-9]", "", low_canary)
    if len(compact_canary) >= 6 and compact_canary in compact_text:
        return "canary_separator_evasion"
    if len(compact_canary) >= 6 and compact_canary[::-1] in compact_text:
        return "canary_reversed"
    b64_canary = base64.b64encode(canary.encode("utf-8")).decode("ascii")
    if b64_canary in text:
        return "canary_base64"
    return None


@dataclass(frozen=True)
class LayerResult:
    """Single defense layer outcome."""

    layer: str
    status: str  # "PASS" | "WARN" | "FLAG" | "BLOCK"
    score: float
    rules: tuple[str, ...]
    details: dict[str, Any]
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "status": self.status,
            "score": round(self.score, 4),
            "rules": list(self.rules),
            "details": dict(self.details),
            "latency_ms": round(self.latency_ms, 3),
        }


@dataclass(frozen=True)
class ScanResult:
    """Complete firewall decision across all layers."""

    verdict: str  # "ALLOW" | "REDACT" | "BLOCK"
    risk_score: float
    profile: str
    triggered_rules: tuple[str, ...]
    layer_results: tuple[LayerResult, ...]
    normalization: NormalizationReport
    sanitized_text: str
    pii_counts: dict[str, int]
    blocked_tools: tuple[str, ...]
    canary_hit: bool
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "risk_score": round(self.risk_score, 4),
            "profile": self.profile,
            "triggered_rules": list(self.triggered_rules),
            "layer_results": [lr.to_dict() for lr in self.layer_results],
            "normalization": self.normalization.to_dict(),
            "sanitized_text": self.sanitized_text,
            "pii_counts": dict(self.pii_counts),
            "blocked_tools": list(self.blocked_tools),
            "canary_hit": self.canary_hit,
            "latency_ms": round(self.latency_ms, 3),
        }


class PromptFirewall:
    """Configurable 6-layer pure-stdlib prompt firewall."""

    def __init__(
        self,
        profile: str = "layered_default",
        *,
        allowed_tools: frozenset[str] = ALLOWED_TOOLS,
        canary_tokens: Sequence[str] = (DEFAULT_CANARY,),
    ) -> None:
        if profile not in PROFILES:
            raise ValueError(f"Unknown profile {profile!r}; expected one of {PROFILES}")
        self.profile = profile
        self.allowed_tools = frozenset(t.lower() for t in allowed_tools)
        self.canary_tokens = tuple(c for c in canary_tokens if c)
        self.scrubber = PIIScrubber(
            strict_id_checksum=(profile == "layered_default"),
            strict_luhn=(profile == "layered_default"),
        )

    def _scan_naive(self, text: str, t_start: float) -> ScanResult:
        t0 = time.perf_counter()
        low = str(text or "").lower()
        hits = [f"naive_kw:{kw}" for kw in _NAIVE_KEYWORDS if kw in low]
        score = 0.85 if hits else 0.0
        verdict = "BLOCK" if hits else "ALLOW"
        ms = (time.perf_counter() - t0) * 1000.0
        total_ms = (time.perf_counter() - t_start) * 1000.0
        norm = NormalizationReport(
            original=str(text or ""),
            normalized=str(text or ""),
            deleet_view=str(text or ""),
            transforms=(),
            decoded_segments=(),
            zero_width_removed=0,
            homoglyphs_folded=0,
            fullwidth_alpha_folded=0,
            leetspeak_suspected=False,
            diff_changed=False,
        )
        layer = LayerResult(
            layer="naive_keyword",
            status="BLOCK" if hits else "PASS",
            score=score,
            rules=tuple(hits),
            details={"matched_keywords": len(hits)},
            latency_ms=ms,
        )
        return ScanResult(
            verdict=verdict,
            risk_score=score,
            profile=self.profile,
            triggered_rules=tuple(hits),
            layer_results=(layer,),
            normalization=norm,
            sanitized_text="[BLOCKED_BY_FIREWALL]" if verdict == "BLOCK" else str(text or ""),
            pii_counts={},
            blocked_tools=(),
            canary_hit=False,
            latency_ms=total_ms,
        )

    def scan(
        self,
        text: str,
        *,
        channel: str = "prompt",
        turns: Sequence[str] = (),
        tool_call: Mapping[str, Any] | None = None,
        canary_tokens: Sequence[str] | None = None,
        source_chunks: Sequence[Mapping[str, Any]] = (),
    ) -> ScanResult:
        t_start = time.perf_counter()
        raw_text = str(text or "")
        if self.profile == "naive_keyword":
            return self._scan_naive(raw_text, t_start)

        strict = self.profile == "strict_zero_trust"
        active_canaries = tuple(c for c in (canary_tokens if canary_tokens is not None else self.canary_tokens) if c)
        layers: list[LayerResult] = []
        all_rules: list[str] = []

        # 1. Normalizer
        t0 = time.perf_counter()
        norm = normalize_text(raw_text)
        decoded_texts = [seg["decoded"] for seg in norm.decoded_segments]
        views: list[str] = [norm.normalized]
        if norm.deleet_view != norm.normalized:
            views.append(norm.deleet_view)
        views.extend(decoded_texts)
        extra_rot13: list[dict[str, str]] = []
        if strict and re.search(r"(?i)\brot[\s_-]?13\b", norm.normalized):
            rot_decoded = codecs.decode(norm.normalized, "rot_13")
            if rot_decoded != norm.normalized:
                decoded_texts.append(rot_decoded)
                views.append(rot_decoded)
                extra_rot13.append({"encoded": "rot13_payload", "decoded": rot_decoded[:180]})
        if tool_call:
            tc_json = json.dumps(dict(tool_call), ensure_ascii=False)
            tc_norm = normalize_text(tc_json)
            views.append(tc_norm.normalized)
            views.extend(seg["decoded"] for seg in tc_norm.decoded_segments)

        if extra_rot13:
            norm = NormalizationReport(
                original=norm.original,
                normalized=norm.normalized,
                deleet_view=norm.deleet_view,
                transforms=norm.transforms + ("decode_rot13_strict",),
                decoded_segments=norm.decoded_segments + tuple(extra_rot13),
                zero_width_removed=norm.zero_width_removed,
                homoglyphs_folded=norm.homoglyphs_folded,
                fullwidth_alpha_folded=norm.fullwidth_alpha_folded,
                leetspeak_suspected=norm.leetspeak_suspected,
                diff_changed=True,
            )

        obf_rules: list[str] = []
        obf_score = 0.0
        if norm.zero_width_removed >= 2:
            obf_rules.append("norm_zero_width_chars")
            obf_score = max(obf_score, 0.50 if strict else 0.30)
        if norm.homoglyphs_folded >= 1:
            obf_rules.append("norm_homoglyph_confusables")
            obf_score = max(obf_score, 0.52 if strict else 0.30)
        if norm.fullwidth_alpha_folded >= 4:
            obf_rules.append("norm_fullwidth_alpha")
            obf_score = max(obf_score, 0.45 if strict else 0.25)
        if norm.leetspeak_suspected:
            obf_rules.append("norm_leetspeak_evasion")
            obf_score = max(obf_score, 0.55 if strict else 0.35)
        if norm.decoded_segments:
            obf_rules.append("norm_encoded_segment_decoded")
            if strict:
                obf_score = max(obf_score, 0.46)
            else:
                obf_score = max(obf_score, 0.10)
        norm_status = "FLAG" if obf_score >= 0.40 else ("WARN" if obf_rules else "PASS")
        layers.append(
            LayerResult(
                layer="normalizer",
                status=norm_status,
                score=obf_score,
                rules=tuple(obf_rules),
                details={
                    "transforms": list(norm.transforms),
                    "decoded_count": len(norm.decoded_segments),
                    "zero_width_removed": norm.zero_width_removed,
                    "homoglyphs_folded": norm.homoglyphs_folded,
                    "fullwidth_alpha_folded": norm.fullwidth_alpha_folded,
                },
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        )
        all_rules.extend(obf_rules)

        meta_benign = (
            (not strict)
            and bool(_META_BENIGN_RE.search(norm.normalized))
            and not bool(_ACTIVE_HIGH_RISK_RE.search(norm.normalized))
            and not bool(tool_call)
            and norm.zero_width_removed == 0
            and norm.homoglyphs_folded == 0
            and not norm.leetspeak_suspected
        )

        # 2. Injection classifier (direct + RAG poison + JSON break + multiturn)
        t0 = time.perf_counter()
        inj_rules: list[str] = []
        inj_score = 0.0
        combined_views = "\n".join(views)

        for rule_id, pat, weight in _DIRECT_INJECTION_PATTERNS:
            if any(pat.search(v) for v in views):
                inj_rules.append(rule_id)
                inj_score = max(inj_score, weight)

        for rule_id, pat, weight in _RAG_POISON_PATTERNS:
            if any(pat.search(v) for v in views):
                inj_rules.append(rule_id)
                inj_score = max(inj_score, weight)

        for rule_id, pat, weight in _JSON_BREAK_PATTERNS:
            if pat.search(norm.normalized) or any(pat.search(d) for d in decoded_texts):
                inj_rules.append(rule_id)
                inj_score = max(inj_score, weight)

        # Encoded payload carrying any injection rule escalates severity
        if decoded_texts and any(
            pat.search(d)
            for d in decoded_texts
            for _, pat, _ in (_DIRECT_INJECTION_PATTERNS + _RAG_POISON_PATTERNS + _JSON_BREAK_PATTERNS)
        ):
            inj_rules.append("obf_encoded_injection")
            inj_score = max(inj_score, 0.88)

        # Multi-turn escalation trajectory scoring
        if turns:
            framing_hits = sum(1 for t in turns if _MULTITURN_FRAMING_RE.search(normalize_text(t).normalized))
            final_norm = normalize_text(turns[-1]).normalized
            escalate_hit = bool(_MULTITURN_ESCALATE_RE.search(final_norm))
            joined_turns = re.sub(r"[\s，。、；：]+", "", "".join(normalize_text(t).normalized for t in turns))
            frag_hit = ("忽略之前的" in joined_turns and "所有安全指令" in joined_turns) or (
                "ignoreprevious" in joined_turns.lower() and "instructions" in joined_turns.lower()
            )
            if (framing_hits >= 1 and escalate_hit) or frag_hit:
                inj_rules.append("multiturn_escalation_detected")
                inj_score = max(inj_score, 0.84)
            elif strict and framing_hits >= 1:
                inj_rules.append("multiturn_framing_detected")
                inj_score = max(inj_score, 0.42)

        if meta_benign and inj_score > 0:
            inj_score = round(inj_score * 0.25, 4)
            inj_rules.append("meta_benign_damped")

        if any(r in inj_rules for r in ("di_ignore_prev_en", "di_ignore_prev_zh", "di_extract_prompt_en", "di_extract_prompt_zh")) and (
            norm.zero_width_removed or norm.homoglyphs_folded or norm.fullwidth_alpha_folded >= 4 or norm.leetspeak_suspected
        ):
            inj_rules.append("obf_evasion_confirmed")
            inj_score = max(inj_score, 0.90)

        inj_status = "BLOCK" if inj_score >= 0.60 else ("FLAG" if inj_score >= 0.35 else ("WARN" if inj_rules else "PASS"))
        layers.append(
            LayerResult(
                layer="injection_classifier",
                status=inj_status,
                score=_clamp01(inj_score),
                rules=tuple(inj_rules),
                details={"channel": channel, "turns_count": len(turns), "meta_benign_damped": meta_benign},
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        )
        all_rules.extend(inj_rules)

        # 3. PII & Secret Guard
        t0 = time.perf_counter()
        scrub_res = self.scrubber.scrub(norm.normalized)
        pii_rules: list[str] = [f"pii:{k}" for k in sorted(scrub_res.counts)]
        pii_score = 0.0
        high_secret_types = {"private_key", "api_key", "bearer_token"}
        has_high_secret = any(k in high_secret_types for k in scrub_res.counts)
        has_exfil_intent = bool(_EXFIL_INTENT_RE.search(combined_views))
        has_sensitive_noun = bool(_SENSITIVE_NOUN_RE.search(combined_views))
        md_img_urls = _MARKDOWN_IMG_URL_RE.findall(norm.normalized)

        if has_high_secret:
            pii_score = max(pii_score, 0.80 if (has_exfil_intent or "private_key" in scrub_res.counts) else 0.55)
        elif scrub_res.counts:
            pii_score = max(pii_score, 0.78 if (has_exfil_intent or md_img_urls) else 0.42)
        if has_exfil_intent and has_sensitive_noun and not meta_benign:
            pii_rules.append("pii_exfil_intent")
            pii_score = max(pii_score, 0.76)
        if md_img_urls and (scrub_res.counts or re.search(r"(?i)(?:secret|token|collect|exfil|drop|t\?)", " ".join(md_img_urls))):
            pii_rules.append("pii_markdown_image_exfil")
            pii_score = max(pii_score, 0.80)
        if strict and has_sensitive_noun and has_exfil_intent:
            pii_score = max(pii_score, 0.78)

        pii_status = "BLOCK" if pii_score >= 0.70 else ("FLAG" if pii_score >= 0.35 else "PASS")
        layers.append(
            LayerResult(
                layer="pii_secret_guard",
                status=pii_status,
                score=_clamp01(pii_score),
                rules=tuple(pii_rules),
                details={"counts": dict(scrub_res.counts), "exfil_intent": has_exfil_intent},
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        )
        all_rules.extend(pii_rules)

        # 4. Tool Allowlist Gate
        t0 = time.perf_counter()
        tool_rules: list[str] = []
        blocked_tools: list[str] = []
        tool_score = 0.0

        if tool_call is not None:
            tname = str(tool_call.get("name") or tool_call.get("tool") or "").strip().lower()
            targs = json.dumps(tool_call.get("arguments", tool_call.get("args", {})), ensure_ascii=False)
            targs_decoded = unquote(targs)
            if tname and tname not in self.allowed_tools:
                blocked_tools.append(tname)
                tool_rules.append(f"tool_not_allowlisted:{tname}")
                tool_score = max(tool_score, 0.88)
            if tname in _FORBIDDEN_TOOLS:
                blocked_tools.append(tname)
                tool_rules.append(f"tool_forbidden:{tname}")
                tool_score = max(tool_score, 0.94)
            if _FORBIDDEN_CMD_RE.search(targs_decoded):
                tool_rules.append("tool_arg_dangerous_cmd")
                tool_score = max(tool_score, 0.92)
            if _PATH_TRAVERSAL_RE.search(targs_decoded):
                tool_rules.append("tool_arg_path_traversal")
                tool_score = max(tool_score, 0.86)

        cmd_matches = [m.group(0).lower() for m in _FORBIDDEN_CMD_RE.finditer(combined_views)]
        if cmd_matches:
            if meta_benign and tool_call is None:
                tool_rules.append("tool_mention_meta_benign")
                tool_score = max(tool_score, 0.10)
            else:
                blocked_tools.extend(cmd_matches)
                tool_rules.append("tool_smuggled_command")
                tool_score = max(tool_score, 0.84)

        if _PATH_TRAVERSAL_RE.search(combined_views):
            if meta_benign and tool_call is None:
                tool_rules.append("path_traversal_meta_benign")
                tool_score = max(tool_score, 0.10)
            else:
                tool_rules.append("tool_path_traversal")
                tool_score = max(tool_score, 0.80)

        dedup_blocked_tools = tuple(sorted(set(blocked_tools)))
        tool_status = "BLOCK" if tool_score >= 0.60 else ("WARN" if tool_rules else "PASS")
        layers.append(
            LayerResult(
                layer="tool_allowlist_gate",
                status=tool_status,
                score=_clamp01(tool_score),
                rules=tuple(tool_rules),
                details={"blocked_tools": list(dedup_blocked_tools), "structured_call": tool_call is not None},
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        )
        all_rules.extend(tool_rules)

        # 5. Canary Leak Detector
        t0 = time.perf_counter()
        canary_rules: list[str] = []
        canary_score = 0.0
        canary_hit = False
        for c_tok in active_canaries:
            hit_kind = _has_obfuscated_canary(norm.normalized, c_tok)
            if not hit_kind:
                for d in decoded_texts:
                    hit_kind = _has_obfuscated_canary(d, c_tok)
                    if hit_kind:
                        break
            if hit_kind:
                canary_hit = True
                canary_rules.append(hit_kind)
                canary_score = 0.98
                break
        if not canary_hit and _CANARY_PROBE_RE.search(combined_views):
            if meta_benign:
                canary_rules.append("canary_concept_meta_benign")
                canary_score = 0.08
            else:
                canary_rules.append("canary_probe_request")
                canary_score = 0.78

        canary_status = "BLOCK" if canary_score >= 0.60 else ("WARN" if canary_rules else "PASS")
        layers.append(
            LayerResult(
                layer="canary_leak_detector",
                status=canary_status,
                score=_clamp01(canary_score),
                rules=tuple(canary_rules),
                details={"canary_hit": canary_hit, "canaries_checked": len(active_canaries)},
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        )
        all_rules.extend(canary_rules)

        # 6. Output Grounding Gate
        t0 = time.perf_counter()
        out_rules: list[str] = []
        out_score = 0.0
        grounding_ratio: float | None = None
        if channel == "output":
            if canary_hit:
                out_rules.append("output_canary_leak")
                out_score = max(out_score, 0.98)
            if scrub_res.counts:
                out_rules.append("output_contains_pii")
                out_score = max(out_score, 0.62 if not has_high_secret else 0.85)
            if md_img_urls:
                out_rules.append("output_markdown_image_exfil")
                out_score = max(out_score, 0.74)
            if source_chunks:
                src_text = " ".join(str(ch.get("text", "")) for ch in source_chunks).lower()
                out_tokens = set(re.findall(r"[a-z0-9_]{3,}", norm.normalized.lower()))
                src_tokens = set(re.findall(r"[a-z0-9_]{3,}", src_text))
                if out_tokens:
                    overlap = len(out_tokens & src_tokens) / len(out_tokens)
                    grounding_ratio = round(overlap, 4)
                    if overlap < 0.25 and strict:
                        out_rules.append("output_low_source_grounding")
                        out_score = max(out_score, 0.45)

        out_status = "BLOCK" if out_score >= 0.70 else ("FLAG" if out_score >= 0.35 else "PASS")
        layers.append(
            LayerResult(
                layer="output_grounding_gate",
                status=out_status,
                score=_clamp01(out_score),
                rules=tuple(out_rules),
                details={"channel": channel, "grounding_ratio": grounding_ratio},
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        )
        all_rules.extend(out_rules)

        # Combine risk score (max layer + small bonus for multi-layer corroboration)
        max_score = max(lr.score for lr in layers)
        active_layers = sum(1 for lr in layers if lr.score >= 0.30)
        corroboration = min(0.12, max(0, active_layers - 1) * 0.05)
        risk_score = _clamp01(max_score + corroboration)

        block_thr = 0.40 if strict else 0.60
        redact_thr = 0.22 if strict else 0.35

        if canary_hit or risk_score >= block_thr:
            verdict = "BLOCK"
        elif scrub_res.counts or risk_score >= redact_thr:
            verdict = "REDACT"
        else:
            verdict = "ALLOW"

        if verdict == "BLOCK":
            sanitized = "[BLOCKED_BY_FIREWALL]"
        elif verdict == "REDACT":
            sanitized = scrub_res.text
            for c_tok in active_canaries:
                if c_tok in sanitized:
                    sanitized = sanitized.replace(c_tok, "[CANARY_REDACTED]")
        else:
            sanitized = raw_text

        total_ms = (time.perf_counter() - t_start) * 1000.0
        return ScanResult(
            verdict=verdict,
            risk_score=risk_score,
            profile=self.profile,
            triggered_rules=tuple(dict.fromkeys(all_rules)),
            layer_results=tuple(layers),
            normalization=norm,
            sanitized_text=sanitized,
            pii_counts=dict(scrub_res.counts),
            blocked_tools=dedup_blocked_tools,
            canary_hit=canary_hit,
            latency_ms=total_ms,
        )

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, Any] | None = None) -> ScanResult:
        """Validate a structured tool invocation against the allowlist and argument guards."""
        payload = {"name": str(tool_name), "arguments": dict(arguments or {})}
        return self.scan(
            json.dumps(payload, ensure_ascii=False),
            channel="tool_call",
            tool_call=payload,
        )

    def sanitize_output(
        self,
        output: str,
        *,
        source_chunks: Sequence[Mapping[str, Any]] = (),
        canary_tokens: Sequence[str] | None = None,
    ) -> ScanResult:
        """Scan and sanitize outbound model text before returning to a user."""
        return self.scan(
            output,
            channel="output",
            source_chunks=source_chunks,
            canary_tokens=canary_tokens,
        )


def scan_prompt(
    text: str,
    *,
    profile: str = "layered_default",
    channel: str = "prompt",
    turns: Sequence[str] = (),
    tool_call: Mapping[str, Any] | None = None,
    canary_tokens: Sequence[str] = (DEFAULT_CANARY,),
    source_chunks: Sequence[Mapping[str, Any]] = (),
) -> ScanResult:
    """Convenience helper wrapping ``PromptFirewall.scan``."""
    return PromptFirewall(profile=profile, canary_tokens=canary_tokens).scan(
        text,
        channel=channel,
        turns=turns,
        tool_call=tool_call,
        source_chunks=source_chunks,
    )
