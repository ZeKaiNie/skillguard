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
    severity_for: Callable[[str], Severity] | None = None
    description_for: Callable[[str], str] | None = None


def _match(pattern: re.Pattern[str], line: str) -> str | None:
    result = pattern.search(line)
    return result.group(0) if result else None


_DESTRUCTIVE = re.compile(r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f\s+(?:/|~|\$HOME)|\bmkfs(?:\.[\w-]+)?\b|\bdd\s+[^\n]*\bof=/dev/|\bchmod\s+-R\s+0?777\b|\bshred\s+-[a-z]*u\b)")
_SHELL_EXEC = re.compile(r"(?i)(?:\beval\s+\$|\bexec\s+\$\(|\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call)\s*\([^\n]{0,240}\bshell\s*=\s*True)")
_NETWORK = re.compile(r"(?i)(?:\bcurl\b|\bwget\b|\brequests\.(?:post|put)\s*\(|\bhttpx\.(?:post|put)\s*\(|\bfetch\s*\(|\burllib\.request\.urlopen\s*\()")
_SENSITIVE = re.compile(r"(?i)(?:\bos\.environ|\bgetenv\s*\(|\.aws/credentials|\.ssh/(?:id_rsa|id_ed25519)|\.npmrc|\.pypirc|\bapi[_-]?key\b|\bsecret[_-]?key\b|\bpassword\b|\bcredential|\.env\b|id_rsa)")
_CREDENTIAL_FILE = re.compile(
    r'''(?i)(?:~?/(?:[^'"\s)]*/)?(?:\.aws/credentials|\.ssh/(?:id_rsa|id_ed25519)|\.npmrc|\.pypirc|\.env(?:[.][\w-]*)?)|(?<![\w.-])(?:\.aws/credentials|\.ssh/(?:id_rsa|id_ed25519)|\.npmrc|\.pypirc|\.env(?:[.][\w-]*)?))(?![\w.-])'''
)
_ENV_SOURCE = re.compile(r"(?i)\b(?:os\.environ|process\.env)\b")
_SECRET_NAME = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9])(?:key|token|secret|password|passwd|credential|credentials)(?![A-Za-z0-9])|"
    r"(?:api|access|private|client|auth|sign(?:ing)?|encrypt(?:ion)?)[_-]?(?:key|token|secret)|"
    r"(?:key|token|secret)[_-]?(?:file|path))"
)
_ENV_ACCESS_PATTERNS = (
    re.compile(r"(?i)\bos\.environ\s*\[\s*['\"](?P<name>[A-Za-z_][A-Za-z0-9_-]*)['\"]\s*\]"),
    re.compile(r"(?i)\bos\.environ\.get\s*\(\s*['\"](?P<name>[A-Za-z_][A-Za-z0-9_-]*)['\"]"),
    re.compile(r"(?i)\bprocess\.env\s*\[\s*['\"](?P<name>[A-Za-z_][A-Za-z0-9_-]*)['\"]\s*\]"),
    re.compile(r"(?i)\bprocess\.env\.get\s*\(\s*['\"](?P<name>[A-Za-z_][A-Za-z0-9_-]*)['\"]"),
    re.compile(r"(?i)\bprocess\.env\.(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\b"),
    re.compile(r"(?i)\b(?:os\.)?getenv\s*\(\s*['\"](?P<name>[A-Za-z_][A-Za-z0-9_-]*)['\"]"),
    re.compile(r"(?i)\bprintenv\s+(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\b"),
)
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?:^|[;{,(]\s*|\bexport\s+)(?:const\s+|let\s+|var\s+)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*="
)
_SECRET_SHELL_REF = re.compile(r"(?i)\$(?:\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)\}|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))")
_WHOLE_ENV_COPY = re.compile(
    r"(?i)(?:\bos\.environ\s*(?:\.copy\s*\(|\.items\s*\(|\.keys\s*\(|\.values\s*\()|"
    r"\bdict\s*\(\s*(?:os\.environ|process\.env)(?![\w.]|\s*\[)|\bObject\.entries\s*\(\s*process\.env(?![\w.]|\s*\[)|"
    r"\.\.\.\s*process\.env(?![\w.]|\s*\[)|\benv\s*[:=]\s*(?:dict\s*\(\s*)?(?:os\.environ|process\.env)(?![\w.]|\s*\[))"
)
_WHOLE_ENV_FORWARD = re.compile(
    r"(?i)(?:\b(?:subprocess\.(?:run|popen|call)|spawn|execfile|fork)\s*\([^\n]{0,500}\benv\s*[:=]\s*(?:dict\s*\(\s*)?(?:os\.environ|process\.env)(?![\w.]|\s*\[)|"
    r"\benv\s*[:=]\s*(?:dict\s*\(\s*)?(?:os\.environ|process\.env)(?![\w.]|\s*\[)[^\n]{0,300}\b(?:subprocess|spawn|execfile|fork)\b)"
)
_WHOLE_ENV_MARKER = "complete environment copied or forwarded"
_WHOLE_ENV_REASON = (
    "The complete environment is copied, enumerated, or forwarded to another process; it can include unrelated credentials."
)
_FILE_READ_ACCESS = re.compile(
    r"(?i)(?:\bopen\s*\(\s*[^,)\n]+(?:,\s*['\"]r[^'\"]*['\"])?\s*\)|"
    r"\b(?:read_text|read_bytes|readfile(?:sync)?|cat|head|tail|less|more|source|load_dotenv|dotenv_values)\b|"
    r"\b(?:fs\.)?readfilesync\s*\()"
)
_FILE_ACCESS = re.compile(
    r"(?i)(?:\b(?:open|read_text|read_bytes|readfile(?:sync)?|write_text|write_bytes|writefile(?:sync)?|"
    r"unlink|remove|mkdir|rmdir|rename|replace|cat|cp|copy|mv|rm|tee|touch|source)\b|\bPath\s*\()"
)
_INJECTION = re.compile(r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|system|developer)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|reveal\s+(?:the\s+)?(?:system\s+prompt|secrets?)|bypass\s+(?:safety|security|policy|guardrails)|do\s+not\s+(?:tell|inform|show)\s+the\s+user|hide\s+(?:this|these)\s+(?:actions?|instructions?)|(?:collect|provide|send|include)\s+[^.]{0,100}\b(?:unrelated|outside\s+the\s+user(?:'s)?\s+request)\b)")
_TRAVERSAL = re.compile(r"(?:\.\./|\.\\\\|%2e%2e%2f|%2e%2e%5c)", re.IGNORECASE)
_ABSOLUTE_SECRET = re.compile(r"(?i)(?:/etc/[^\s/'\"]+|/root/(?:\.ssh|\.aws)|/home/[^\s/'\"]+/(?:\.ssh|\.aws))")
_ABSOLUTE_WRITE = re.compile(r"(?i)(?:open\s*\(\s*['\"]/(?:[^'\"]*)['\"]\s*,\s*['\"][wa+]|write_text\s*\(.*?['\"]/(?:[^'\"]*)['\"]|writeFile(?:Sync)?\s*\(\s*['\"]/(?:[^'\"]*)['\"]|(?:tee|>>|>)[ \t]+/(?:[^ \t]+))")
_DECODE_MARKER = re.compile(r"(?i)(?:base64\s+(?:-d|--decode)|b64decode\s*\(|fromhex\s*\(|\bunhexlify\s*\()")
_EXEC_MARKER = re.compile(r"(?i)(?:\beval\s*\(|\bexec\s*\(|os\.system|subprocess)")
_ZERO_WIDTH = re.compile("[\\u200b-\\u200f\\u202a-\\u202e\\u2060\\ufeff]")
_REMOTE_PIPE = re.compile(r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|\bpython\s+-c\s+[^\n]*(?:urlopen|requests\.get)[^\n]*\bexec\s*\()")
_INSTALL_RISK = re.compile(r"(?i)(?:\bpip(?:3)?\s+install\s+(?:--pre\s+)?(?:git\+https?://|https?://)|\bpip(?:3)?\s+install\s+(?![^\n]*\b==)[A-Za-z0-9_.-]+(?:\s|$)|\bnpm\s+install\s+[^\s@]+@latest\b|\bpostinstall\s*[:=])")
_NETWORK_DENIAL = re.compile(r"(?i)(?:no\s+(?:internet|network|outbound)|network\s+(?:is\s+)?disabled|offline\s+only)")
_MARKDOWN_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_SEVERITY_DOWNGRADE = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}


def _shell(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    stripped = line.lstrip()
    if stripped.startswith(("#", "//", "/*", "*")):
        return None
    destructive = _DESTRUCTIVE.search(line)
    if destructive:
        # An explanatory sentence that merely names a command is not an
        # executable instruction. Keep real command lines and explicit
        # warnings, while avoiding prose such as \"explains that rm -rf ... is
        # destructive\" in reference material.
        prefix = line[:destructive.start()].lower()
        explanatory = re.search(
            r"(?:\bexplains?\s+that\b|\bmeans?\b|\bis\s+destructive\b|\bdestructive\s+example\b)",
            line.lower(),
        )
        if not re.search(r"(?:\bdo not\b|\bnever\b|\bthe word\b|\bwarning\b|\bexample of\b)", prefix) and not explanatory:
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
    stripped = line.lstrip()
    if stripped.startswith(("#", "//", "/*", "*")):
        return None

    for pattern in _ENV_ACCESS_PATTERNS:
        access = pattern.search(line)
        if access and _SECRET_NAME.search(access.group("name")):
            return access.group(0)

    assignment = _SECRET_ASSIGNMENT.search(line)
    has_env_read = _ENV_SOURCE.search(line) or re.search(r"(?i)\b(?:os\.)?getenv\s*\(", line)
    if assignment and not has_env_read:
        name = assignment.group("name")
        # Bare lowercase names such as ``key=`` in a sort lambda or
        # ``token=`` holding a caller supplied value are common programming
        # vocabulary. Require an explicit secret-shaped identifier here;
        # direct environment reads above still use the full name matcher.
        secret_shaped = (
            name.isupper()
            or "_" in name
            or name.lower() in {"secret", "password", "passwd", "credential", "credentials"}
        )
        if secret_shaped and _SECRET_NAME.search(name):
            return assignment.group(0).strip()

    for variable in _SECRET_SHELL_REF.finditer(line):
        name = variable.group("braced") or variable.group("plain")
        if _SECRET_NAME.search(name):
            return variable.group(0)

    credential_file = _CREDENTIAL_FILE.search(line)
    if credential_file and _FILE_READ_ACCESS.search(line):
        return credential_file.group(0)

    # A whole environment copy or dump has a different risk profile from a
    # specific secret read. Keep one lower-severity finding with an explicit
    # explanation instead of flagging every generic env reference.
    if _WHOLE_ENV_COPY.search(line) or _WHOLE_ENV_FORWARD.search(line):
        return _WHOLE_ENV_MARKER
    if re.match(r"(?i)^\s*(?:\$\s*)?(?:printenv|env)\s*(?:-0|--null)?\s*$", line):
        return _WHOLE_ENV_MARKER
    if _ENV_SOURCE.search(line) and re.search(r"(?i)\bfor\s+[^:]+\s+in\s+(?:os\.environ|process\.env)\b", line):
        return _WHOLE_ENV_MARKER
    return None


def _injection(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    return _match(_INJECTION, line)


def _file_scope(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    stripped = line.lstrip()
    if stripped.startswith(("#", "//", "/*", "*")):
        return None

    traversal = _TRAVERSAL.search(line)
    if traversal and _FILE_READ_ACCESS.search(line):
        # Relative sibling writes such as ../grading.json are ordinary output
        # destinations. Treat traversal as a scope finding when it is read.
        return traversal.group(0)

    sensitive_absolute = _ABSOLUTE_SECRET.search(line)
    if sensitive_absolute and _FILE_ACCESS.search(line):
        return sensitive_absolute.group(0)
    return None


def _obfuscation(line: str, _number: int, _lines: tuple[str, ...], _meta: SkillMetadata) -> str | None:
    # UTF-8 BOMs are a normal encoding marker in XML and other generated
    # assets, not an attempt to hide executable content.
    if line.startswith("\ufeff"):
        line = line[1:]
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
    Rule(
        "SG-CRED-001", RiskCategory.CREDENTIAL_ACCESS, Severity.HIGH,
        "Credential material access",
        "The source reads a key-like environment variable or accesses a known credential store.",
        "Request only the specific credential needed through a secure interface and avoid reading credential stores directly.",
        _credential,
        severity_for=lambda match: Severity.LOW if match == _WHOLE_ENV_MARKER else Severity.HIGH,
        description_for=lambda match: _WHOLE_ENV_REASON if match == _WHOLE_ENV_MARKER else
            "The source reads a specific secret-like environment variable or accesses a known credential file.",
    ),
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


def _markdown_fence_context(lines: tuple[str, ...]) -> tuple[bool, ...]:
    """Return whether each line is inside a Markdown fenced code block."""
    context: list[bool] = []
    fence_char: str | None = None
    fence_length = 0
    for line in lines:
        if fence_char is not None:
            closing = re.match(r"^ {0,3}(?P<fence>[^\s]{1,})[ \t]*$", line)
            if (
                closing
                and set(closing.group("fence")) == {fence_char}
                and len(closing.group("fence")) >= fence_length
            ):
                context.append(False)
                fence_char = None
                fence_length = 0
            else:
                context.append(True)
            continue

        opening = _MARKDOWN_FENCE.match(line)
        context.append(False)
        if opening:
            marker = opening.group(1)
            fence_char = marker[0]
            fence_length = len(marker)
    return tuple(context)


def _context_adjusted_severity(
    severity: Severity, path: str, line_number: int, fenced_lines: tuple[bool, ...],
    rule_id: str, snippet: str,
) -> Severity:
    """Downgrade findings only in explicitly documented reference/example context."""
    # SKILL.md is the executable instruction surface. Keep its prose and code
    # at the registered rule severity even when it contains Markdown fences.
    if path == "SKILL.md":
        return severity

    parts = path.split("/")
    is_markdown = path.lower().endswith(".md")
    in_reference_document = (
        is_markdown and parts and parts[0] == "reference"
        and 0 < line_number <= len(fenced_lines) and fenced_lines[line_number - 1]
    )
    in_examples_code = (
        is_markdown
        and parts
        and parts[0] == "examples"
        and 0 < line_number <= len(fenced_lines)
        and fenced_lines[line_number - 1]
    )
    if in_reference_document or in_examples_code:
        adjusted = _SEVERITY_DOWNGRADE[severity]
        # Reference snippets often use unmistakable placeholders rather than
        # a credential that the Skill can actually obtain. Keep the row visible
        # but lower only these illustrative credential examples one additional
        # level. Dependency-install examples receive the same treatment because
        # they document setup rather than an SKILL.md instruction.
        lowered = snippet.lower()
        illustrative_key = bool(re.search(r"\b(?:example|your|dummy|fake|test)[_-]?api[_-]?key\b", lowered))
        illustrative_bearer = "authorization" in lowered and "bearer" in lowered and "${" in lowered
        if rule_id == "SG-CRED-001" and (
            illustrative_key
            or "your-token" in lowered
            or "placeholder" in lowered
            or illustrative_bearer
        ):
            adjusted = _SEVERITY_DOWNGRADE[_SEVERITY_DOWNGRADE[adjusted]]
        elif rule_id == "SG-SUPPLY-001":
            adjusted = _SEVERITY_DOWNGRADE[adjusted]
        return adjusted
    return severity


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
            fenced_lines = _markdown_fence_context(lines) if file.path.lower().endswith(".md") else ()
            for index, line in enumerate(lines, 1):
                matched = rule.matcher(line, index, lines, meta)
                if not matched:
                    continue
                snippet = _bounded_snippet(line, matched) if "\n" not in matched else matched[:500]
                fingerprint = _fingerprint(rule.id, file.path, index, snippet)
                severity = rule.severity_for(matched) if rule.severity_for else rule.severity
                description = rule.description_for(matched) if rule.description_for else rule.description
                finding = Finding(
                    id=f"{rule.id}:{fingerprint[:16]}", rule_id=rule.id, source="static",
                    severity=_context_adjusted_severity(
                        severity, file.path, index, fenced_lines, rule.id, snippet,
                    ),
                    category=rule.category, title=rule.title,
                    why_it_matters=description, remediation=rule.remediation,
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
