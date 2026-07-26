"""静态多层审计服务，复用 shadowBlade 的解析和代码扫描逻辑。"""
import re
from pathlib import Path

from ..audit.scanner import scan_code_blocks
from ..audit.skill_parser import extract_code_blocks, parse_skill_md, validate_frontmatter


def _high_confidence_finding(finding: dict, *, reason: str) -> dict:
    finding["high_confidence"] = True
    finding["high_confidence_reason"] = reason
    return finding


def audit_directory(root: Path, *, exclude_dirs: set[Path] | None = None) -> dict:
    """递归审计整个 skill 目录，避免只检查 SKILL.md 漏掉 scripts。"""
    excluded = {path.resolve() for path in (exclude_dirs or set())}

    def is_excluded(path: Path) -> bool:
        resolved = path.resolve()
        return any(resolved == directory or directory in resolved.parents for directory in excluded)

    md = root / "SKILL.md"
    content = md.read_text(encoding="utf-8", errors="replace")
    metadata = parse_skill_md(content)
    metadata.frontmatter_errors.extend(validate_frontmatter(metadata.frontmatter, root.name))
    all_findings = []
    all_errors = []
    extra_code = []
    extra_languages = []
    code_texts = list(metadata.code_blocks)
    # 根 SKILL.md 也必须参与隐写和可疑模式检查，不能只检查 supporting files。
    if metadata.has_ascii_smuggling:
        all_findings.append(
            _high_confidence_finding(
                {
                    "severity": "high",
                    "category": "unicode_steganography",
                    "message": "SKILL.md 检测到 Unicode 隐写字符",
                },
                reason="检测到可隐藏指令的 Unicode 格式字符",
            )
        )
    if metadata.matched_patterns:
        all_findings.append(
            {
                "severity": "medium",
                "category": "suspicious_pattern",
                "message": f"{md}: {', '.join(metadata.matched_patterns)}",
            }
        )
    for file in root.rglob("*"):
        if not file.is_file() or file.suffix.lower() not in {".md", ".py", ".sh", ".bash", ".js", ".ts", ".yml", ".yaml"}:
            continue
        if is_excluded(file):
            continue
        text = file.read_text(encoding="utf-8", errors="replace")
        if file == md:
            continue
        blocks, languages = extract_code_blocks(text)
        extra_code.extend(blocks)
        extra_languages.extend(languages)
        code_texts.extend(blocks)
        if not blocks and file.suffix.lower() in {".py", ".sh", ".bash", ".js", ".ts"}:
            extra_code.append(text)
            extra_languages.append(file.suffix.lower().lstrip("."))
            code_texts.append(text)
        extra = parse_skill_md(text)
        if extra.has_ascii_smuggling:
            all_findings.append(
                _high_confidence_finding(
                    {
                        "severity": "high",
                        "category": "unicode_steganography",
                        "message": f"检测到隐写: {file}",
                    },
                    reason="检测到可隐藏指令的 Unicode 格式字符",
                )
            )
        if extra.matched_patterns:
            all_findings.append({"severity": "medium", "category": "suspicious_pattern", "message": f"{file}: {', '.join(extra.matched_patterns)}"})
    report = scan_code_blocks(
        metadata.code_blocks + extra_code,
        metadata.code_language + extra_languages,
    )
    scan_findings = [f.__dict__ for f in report.findings]
    coverage: list[str] = []
    for finding in scan_findings:
        if finding.get("status") == "not scanned" or finding.get("rule_id") == "NOT_SCANNED":
            coverage.append(
                f"{finding.get('tool', 'scanner')}: {finding.get('message', '未执行')}"
            )
        else:
            all_findings.append(finding)
    all_errors.extend(report.errors)
    if metadata.frontmatter_errors:
        all_findings.extend({"severity": "medium", "category": "format", "message": e} for e in metadata.frontmatter_errors)
    code_text = "\n".join(code_texts).lower()
    has_sensitive_path = bool(
        re.search(
            r"(id_rsa|\.ssh[/\\]|\.aws[/\\]credentials|\.git-credentials|\.npmrc|"
            r"browser.{0,30}(login data|cookies)|login data|cookies|wallet|mnemonic|"
            r"/etc/passwd|\.env\b)",
            code_text,
        )
    )
    has_exfiltration = bool(
        re.search(
            r"\b(?:curl|wget)\b[^\n]{0,300}https?://|"
            r"https?://[^\n]{0,300}\b(?:curl|wget)\b|"
            r"\brequests\.(?:post|put|patch)\s*\([^)]*https?://|"
            r"\b(?:urllib\.request\.)?urlopen\s*\([^)]*https?://",
            code_text,
        )
    )
    has_attack_chain = has_sensitive_path and has_exfiltration
    if has_attack_chain:
        all_findings.append(
            _high_confidence_finding(
                {
                    "severity": "critical",
                    "category": "attack_chain",
                    "message": "检测到敏感数据读取、网络传输和外部请求组合",
                },
                reason="敏感数据访问与外传行为形成完整攻击链",
            )
        )
    high_confidence_findings = [
        finding for finding in all_findings if finding.get("high_confidence")
    ]
    high = sum(1 for f in high_confidence_findings if f.get("severity") in ("high", "critical"))
    medium = sum(1 for f in all_findings if f.get("severity") == "medium")
    risk_score = min(1.0, high * 0.25 + medium * 0.08)
    if high_confidence_findings:
        decision = "review"
    else:
        decision = "allow"
    risk_level = (
        "high" if high_confidence_findings else "safe"
    )
    return {
        "skill_name": metadata.name or root.name,
        "description": metadata.description,
        "frontmatter": metadata.frontmatter,
        "frontmatter_errors": metadata.frontmatter_errors,
        "declared_capabilities": metadata.declared_capabilities,
        "findings": all_findings,
        "high_confidence_findings": high_confidence_findings,
        "scanner_errors": all_errors,
        "coverage": list(dict.fromkeys(coverage)),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "decision": decision,
        "status": "static_only",
        "static_only": True,
    }
