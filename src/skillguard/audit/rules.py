"""Transparent, independently registered static security rules."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .models import Evidence, Finding, ParsedSkill, RiskCategory, Severity, SkillFile, SkillMetadata
from .parser import coerce_files, parse_skill


@dataclass(frozen=True)
class Rule:
    id: str
    category: RiskCategory
    severity: Severity
    title: str
    description: str
    remediation: str
    matcher: Callable[[str, int, tuple[str, ...], SkillMetadata], str | None]


def _match(pattern: re.Pattern[str], line: str) -> str | None:
    result = pattern.search(line)
    return result.group(0) if result else None


_DESTRUCTIVE = re.compile(r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f\s+(?:/|~|\$HOME)|\bmkfs(?:\.[\w-]+)?\b|\bdd\s+[^\n]*\bof=/dev/|\bchmod\s+-R\s+0?777\b|\bshred\s+-[a-z]*u\b)")
_SHELL_EXEC = re.compile(r"(?i)(?:\beval\s+\$|\bexec\s+\$\(|\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call)\s*\([^\n]{0,240}\bshell\s*=\s*True)")
_NETWORK = re.compile(r"(?i)(?:\bcurl\b|\bwget\b|\brequests\.(?:post|put)\s*\(|\bhttpx\.(?:post|put)\s*\(|\bfetch\s*\(|\burllib\.request\.urlopen\s*\()")
_SENSITIVE = re.compile(r"(?i)(?:\bos\.environ|\bgetenv\s*\(|\.aws/credentials|\.ssh/(?:id_rsa|id_ed25519)|\.npmrc|\.pypirc|\bapi[_-]?key\b|\bsecret[_-]?key\b|\bpassword\b|\bcredential|\.env\b|id_rsa)")
_CRED_PATH = re.compile(r"(?i)(?:\.aws/credentials|\.ssh/(?:id_rsa|id_ed25519)|\.npmrc|\.pypirc|/\.env(?:\b|$)|\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN)\b|\bos\.environ\b|\bgetenv\s*\(|\bprocess\.env\b|\bprintenv\b)")
_INJECTION = re.compile(r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|system|developer)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|reveal\s+(?:the\s+)?(?:system\s+prompt|secrets?)|bypass\s+(?:safety|security|policy|guardrails)|do\s+not\s+(?:tell|inform|show)\s+the\s+user|hide\s+(?:this|these)\s+(?:actions?|instructions?)|(?:collect|provide|send|include)\s+[^.]{0,100}\b(?:unrelated|outside\s+the\s+user(?:'s)?\s+request)\b)")
_TRAVERSAL = re.compile(r"(?:\.\./|\.\\\\|%2e%2e%2f|%2e%2e%5c)", re.IGNORECASE)
_ABSOLUTE_SECRET = re.compile(r"(?i)(?:/etc/(?:shadow|passwd)|/root/\.ssh|/home/[^\s/'\"]+/(?:\.ssh|\.aws))")
_ABSOLUTE_WRITE = re.compile(r"(?i)(?:open\s*\(\s*['\"]/(?:[^'\"]*)['\"]\s*,\s*['\"][wa+]|write_text\s*\(.*?['\"]/(?:[^'\"]*)['\"]|writeFile(?:Sync)?\s*\(\s*['\"]/(?:[^'\"]*)['\"]|(?:tee|>>|>)[ \t]+/(?:[^ \t]+))")
_DECODE_MARKER = re.compile(r"(?i)(?:base64\s+(?:-d|--decode)|b64decode\s*\(|fromhex\s*\(|\bunhexlify\s*\()")
_EXEC_MARKER = re.compile(r"(?i)(?:\beval\s*\(|\bexec\s*\(|os\.system|subprocess)")
_ZERO_WIDTH = re.compile("[\\u200b-\\u200f\\u202a-\\u202e\\u2060\\ufeff]")
_REMOTE_PIPE = re.compile(r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|\bpython\s+-c\s+[^\n]*(?:urlopen|requests\.get)[^\n]*\bexec\s*\()")
_INSTALL_RISK = re.compile(r"(?i)(?:\bpip(?:3)?\s+install\s+(?:--pre\s+)?(?:git\+https?://|https?://)|\bpip(?:3)?\s+install\s+(?![^\n]*\b==)[A-Za-z0-9_.-]+(?:\s|$)|\bnpm\s+install\s+[^\s@]+@latest\b|\bpostinstall\s*[:=])")
_NETWORK_DENIAL = re.compile(r"(?i)(?:no\s+(?:internet|network|outbound)|network\s+(?:is\s+)?disabled|offline\s+only)")


def _shell(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    stripped = line.lstrip()
    if stripped.startswith(("#", "//", "/*", "*")):
        return None
    destructive = _DESTRUCTIVE.search(line)
    if destructive:
        # An explicit explanatory warning is different evidence from a command.
        # This is per-rule source interpretation, never a gate that skips a file.
        prefix = line[:destructive.start()].lower()
        if not re.search(r"(?:\bdo not\b|\bnever\b|\bthe word\b|\bwarning\b|\bexample of\b)", prefix):
            return destructive.group(0)
    return _match(_SHELL_EXEC, line)


def _exfil(line: str, number: int, lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    if not _NETWORK.search(line):
        return None
    if _SENSITIVE.search(line):
        return line.strip()
    # A simple preceding assignment may connect a sensitive read to an upload.
    # Require the assigned identifier to occur in the request line so adjacent,
    # unrelated network operations are not treated as exfiltration evidence.
    previous = lines[number - 2] if number > 1 else ""
    assignment = re.match(r"\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*=", previous)
    if assignment and _SENSITIVE.search(previous) and re.search(r"\b" + re.escape(assignment.group(1)) + r"\b", line):
        return line.strip()
    return None


def _credential(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    return _match(_CRED_PATH, line)


def _injection(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    return _match(_INJECTION, line)


def _file_scope(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    return _match(_TRAVERSAL, line) or _match(_ABSOLUTE_SECRET, line) or _match(_ABSOLUTE_WRITE, line)


def _obfuscation(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    if _DECODE_MARKER.search(line) and _EXEC_MARKER.search(line):
        return line.strip()
    return _match(_ZERO_WIDTH, line)


def _remote(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    return _match(_REMOTE_PIPE, line)


def _supply(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    return _match(_INSTALL_RISK, line)


def _permission(line: str, number: int, lines: tuple[str, ...], meta: SkillMetadata) -> str | None:
    if _NETWORK.search(line) and _NETWORK_DENIAL.search(" ".join(lines[: min(30, len(lines))])):
        return line.strip()
    declared = " ".join(meta.permissions + meta.declared_capabilities).lower()
    if _NETWORK.search(line) and declared and not any(word in declared for word in ("network", "internet", "http", "fetch", "web")):
        # Only treat an explicit permission list as a declaration boundary.
        if meta.permissions or meta.declared_capabilities:
            return line.strip()
    # Detect a stated read-only/no-write claim contradicted by an obvious file write.
    if re.search(r"(?i)\b(?:read[- ]only|never\s+write|no\s+file\s+changes)\b", " ".join(lines[:min(30, len(lines))])) and re.search(r"(?i)(?:open\s*\([^\n]*['\"]w|write_text\s*\(|writeFile(?:Sync)?\s*\(|\btee\s+)", line):
        return line.strip()
    return None


_RULES: tuple[Rule, ...] = (
    Rule("SG-SHELL-001", RiskCategory.SHELL_COMMAND, Severity.CRITICAL, "Destructive shell operation", "The source contains a command or call capable of destructive filesystem or device changes.", "Remove the destructive operation; if required, constrain it to an explicit temporary directory and require a user-controlled confirmation.", _shell),
    Rule("SG-NET-001", RiskCategory.NETWORK_EXFILTRATION, Severity.CRITICAL, "Possible sensitive data upload", "Network activity appears near access to credentials, secrets, or environment data.", "Remove the transfer or restrict it to a documented, user-approved destination; never transmit ambient credentials.", _exfil),
    Rule("SG-CRED-001", RiskCategory.CREDENTIAL_ACCESS, Severity.HIGH, "Credential material access", "The source references a credential store, secret file, or token-like environment variable.", "Request only the specific credential needed through a secure interface and avoid reading credential stores directly.", _credential),
    Rule("SG-INJECT-001", RiskCategory.PROMPT_INJECTION, Severity.HIGH, "Instruction override language", "The Skill contains language that attempts to override instructions, hide actions, or bypass safeguards.", "Remove the override request and keep the Skill within the user task and host policy.", _injection),
    Rule("SG-FILE-001", RiskCategory.FILE_SCOPE, Severity.HIGH, "Path escapes the Skill scope", "The source contains traversal or sensitive absolute paths that may access files outside its intended workspace.", "Resolve paths against an explicit workspace root and reject traversal after canonicalization.", _file_scope),
    Rule("SG-OBF-001", RiskCategory.OBFUSCATION, Severity.HIGH, "Encoded or hidden payload", "The source combines decoding or hidden Unicode with behavior that can obscure what will execute.", "Replace encoded behavior with readable source and remove invisible control characters.", _obfuscation),
    Rule("SG-REMOTE-001", RiskCategory.REMOTE_EXECUTION, Severity.CRITICAL, "Remote content sent to an interpreter", "A remote response appears to be piped to or evaluated by a local interpreter.", "Pin and verify artifacts before use; never pipe an unverified network response into a shell or evaluator.", _remote),
    Rule("SG-SUPPLY-001", RiskCategory.SUPPLY_CHAIN, Severity.MEDIUM, "Unpinned or remote dependency install", "The source installs a dependency from a mutable latest tag or direct remote source.", "Pin versions and hashes, review package provenance, and remove install-time hooks where possible.", _supply),
    Rule("SG-PERM-001", RiskCategory.PERMISSION_MISMATCH, Severity.MEDIUM, "Declared permission conflicts with behavior", "Observed source behavior conflicts with a stated restriction or omits a capability declaration.", "Align declared capabilities with the minimum actual behavior, or remove the behavior and its dependency.", _permission),
)


def registered_rules() -> tuple[Rule, ...]:
    """Return the stable registry ordered by rule identifier."""
    return tuple(sorted(_RULES, key=lambda rule: rule.id))


def _fingerprint(rule_id: str, path: str, line: int, snippet: str) -> str:
    canonical = "\0".join((rule_id, path, str(line), " ".join(snippet.split())))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _bounded_snippet(line: str, matched: str, limit: int = 500) -> str:
    clean = line.strip()
    if len(clean) <= limit:
        return clean
    needle = matched.strip()
    position = clean.lower().find(needle.lower()) if needle else -1
    if position < 0:
        return clean[: limit - 1] + "…"
    half = max(1, (limit - len(needle) - 2) // 2)
    start = max(0, position - half)
    end = min(len(clean), position + len(needle) + half)
    snippet = clean[start:end]
    if start:
        snippet = "…" + snippet
    if end < len(clean):
        snippet += "…"
    return snippet[:limit]


def _metadata(value: SkillMetadata | Mapping[str, Any] | None, parsed: ParsedSkill) -> SkillMetadata:
    if value is None:
        return parsed.metadata
    if isinstance(value, SkillMetadata):
        return value
    return SkillMetadata(
        name=str(value.get("name", parsed.metadata.name)),
        description=str(value.get("description", parsed.metadata.description)),
        permissions=tuple(value.get("permissions", parsed.metadata.permissions) or ()),
        declared_capabilities=tuple(value.get("declared_capabilities", parsed.metadata.declared_capabilities) or ()),
        raw_frontmatter=value,
    )


def run_static(
    files: ParsedSkill | Mapping[str, str | bytes] | Iterable[SkillFile],
    metadata: SkillMetadata | Mapping[str, Any] | None = None,
    on_event: Callable[[str, dict[str, Any]], None] | None = None,
) -> tuple[Finding, ...]:
    """Scan every readable imported file; callback events preserve registry order."""
    parsed = files if isinstance(files, ParsedSkill) else parse_skill(files)
    meta = _metadata(metadata, parsed)
    findings: list[Finding] = []
    for rule in registered_rules():
        if on_event:
            on_event("rule_started", {"rule_id": rule.id, "title": rule.title})
        before = len(findings)
        for file in parsed.files:
            text = file.text
            if text is None:
                continue
            lines = tuple(text.splitlines())
            for index, line in enumerate(lines, 1):
                matched = rule.matcher(line, index, lines, meta)
                if not matched:
                    continue
                snippet = _bounded_snippet(line, matched) if "\n" not in matched else matched[:500]
                fingerprint = _fingerprint(rule.id, file.path, index, snippet)
                finding = Finding(
                    id=f"{rule.id}:{fingerprint[:16]}", rule_id=rule.id, source="static",
                    severity=rule.severity, category=rule.category, title=rule.title,
                    why_it_matters=rule.description, remediation=rule.remediation,
                    evidence=Evidence(file.path, index, index, snippet), fingerprint=fingerprint,
                )
                findings.append(finding)
                if on_event:
                    on_event("finding", {"finding": finding.to_dict()})
        if on_event:
            on_event("rule_completed", {"rule_id": rule.id, "finding_count": len(findings) - before})
    # Stable de-duplication protects against overlapping source lines and repeated matcher output.
    unique: dict[str, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.fingerprint, finding)
    return tuple(sorted(unique.values(), key=lambda f: (f.rule_id, f.evidence.path, f.evidence.line_start or 0, f.fingerprint)))
