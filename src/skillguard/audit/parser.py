"""Safe, provenance-preserving parsing for imported Agent Skills."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath
from typing import Any

from .models import Coverage, ParsedSkill, SkillFile, SkillMetadata

MAX_FILES = 500
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 10 * 1024 * 1024
FRONTMATTER_LIMIT = 64 * 1024


class ParseError(ValueError):
    """An imported skill cannot be safely or meaningfully parsed."""

    def __init__(self, code: str, message: str, *, path: str | None = None):
        super().__init__(message)
        self.code = code
        self.path = path


def _checked_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise ParseError("invalid_path", "File paths must be non-empty relative POSIX paths.")
    path = PurePosixPath(value)
    if path.is_absolute() or re.match(r"^[A-Za-z]:", value) or any(part in {"", ".", ".."} for part in path.parts):
        raise ParseError("invalid_path", f"Unsafe file path: {value!r}", path=value)
    normalized = path.as_posix()
    if normalized != value:
        raise ParseError("invalid_path", f"File path is not normalized: {value!r}", path=value)
    return normalized


def coerce_files(files: Mapping[str, str | bytes] | Iterable[SkillFile]) -> tuple[SkillFile, ...]:
    if isinstance(files, Mapping):
        binary_suffixes = {".bin", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".sqlite", ".db", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wasm"}
        rows = []
        for path, content in files.items():
            suffix = PurePosixPath(path).suffix.lower() if isinstance(path, str) else ""
            binary = suffix in binary_suffixes
            if isinstance(content, bytes):
                binary = binary or b"\0" in content
                if not binary:
                    try:
                        content.decode("utf-8")
                    except UnicodeDecodeError:
                        binary = True
            try:
                rows.append(SkillFile(path=path, content=content, binary=binary))
            except (TypeError, ValueError) as exc:
                raise ParseError("invalid_path", f"Unsafe file path: {path!r}", path=path if isinstance(path, str) else None) from exc
    else:
        rows = list(files)
        if any(not isinstance(row, SkillFile) for row in rows):
            raise TypeError("files must be a mapping of paths to content or SkillFile records")
    if not rows:
        raise ParseError("empty_package", "The Skill package contains no files.")
    if len(rows) > MAX_FILES:
        raise ParseError("file_limit", f"A Skill may contain at most {MAX_FILES} files.")
    normalized: list[SkillFile] = []
    seen: set[str] = set()
    total = 0
    for row in rows:
        path = _checked_path(row.path)
        if path in seen:
            raise ParseError("duplicate_path", f"Duplicate file path: {path}", path=path)
        seen.add(path)
        size = row.byte_size
        total += size
        if size > MAX_FILE_BYTES:
            raise ParseError("file_too_large", f"File exceeds {MAX_FILE_BYTES} bytes.", path=path)
        if total > MAX_TOTAL_BYTES:
            raise ParseError("package_too_large", f"Package exceeds {MAX_TOTAL_BYTES} bytes.")
        normalized.append(SkillFile(path, row.content, row.media_type, row.binary))
    for path in seen:
        parts = path.split("/")
        if any("/".join(parts[:index]) in seen for index in range(1, len(parts))):
            raise ParseError("path_conflict", "A package cannot use one file as a parent directory of another.")
    return tuple(sorted(normalized, key=lambda item: item.path))


def _minimal_yaml(raw: str) -> dict[str, Any]:
    """Restricted fallback accepting scalar keys and simple indented string lists."""
    result: dict[str, Any] = {}
    current_list: str | None = None
    for line_no, line in enumerate(raw.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith((" ", "\t")):
            if current_list is None or not re.match(r"^\s+-\s+", line):
                raise ParseError("invalid_frontmatter", f"Unsupported YAML structure on line {line_no}.", path="SKILL.md")
            result[current_list].append(_yaml_scalar(re.sub(r"^\s+-\s+", "", line).strip(), line_no))
            continue
        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_-]*):(?:\s*(.*))?", line)
        if not match:
            raise ParseError("invalid_frontmatter", f"Invalid YAML key/value on line {line_no}.", path="SKILL.md")
        key, value = match.group(1), (match.group(2) or "").strip()
        if key in result:
            raise ParseError("invalid_frontmatter", f"Duplicate frontmatter key {key!r}.", path="SKILL.md")
        if not value:
            result[key] = []
            current_list = key
        else:
            result[key] = _yaml_scalar(value, line_no)
            current_list = None
    return result


def _yaml_scalar(value: str, line_no: int) -> Any:
    if value.startswith(("&", "*", "!", "{", "[", "|", ">")):
        raise ParseError("invalid_frontmatter", f"YAML tags, aliases, and complex values are not accepted (line {line_no}).", path="SKILL.md")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "~"}:
        return None
    return value


def _load_frontmatter(raw: str) -> dict[str, Any]:
    if len(raw.encode("utf-8")) > FRONTMATTER_LIMIT:
        raise ParseError("frontmatter_too_large", "SKILL.md frontmatter exceeds the size limit.", path="SKILL.md")
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        result = _minimal_yaml(raw)
    else:
        try:
            # YAML aliases and explicit tags are unnecessary for skill metadata and can
            # create cyclic or surprising object graphs; reject them before construction.
            depth = 0
            for event in yaml.parse(raw, Loader=yaml.SafeLoader):
                if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                    raise ParseError("invalid_frontmatter", "YAML aliases and anchors are not accepted.", path="SKILL.md")
                if getattr(event, "tag", None):
                    raise ParseError("invalid_frontmatter", "Explicit YAML tags are not accepted.", path="SKILL.md")
                if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                    depth += 1
                    if depth > 32:
                        raise ParseError("invalid_frontmatter", "YAML nesting exceeds the supported depth.", path="SKILL.md")
                elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                    depth -= 1

            class UniqueKeyLoader(yaml.SafeLoader):
                pass

            # YAML timestamps should remain their source spelling so the preserved
            # frontmatter remains JSON-serializable and byte-faithful in meaning.
            UniqueKeyLoader.add_constructor(
                "tag:yaml.org,2002:timestamp",
                lambda loader, node: loader.construct_scalar(node),
            )

            def construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
                loader.flatten_mapping(node)
                out: dict[Any, Any] = {}
                for key_node, value_node in node.value:
                    key = loader.construct_object(key_node, deep=deep)
                    if key in out:
                        raise ParseError("invalid_frontmatter", f"Duplicate frontmatter key {key!r}.", path="SKILL.md")
                    out[key] = loader.construct_object(value_node, deep=deep)
                return out

            UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping)
            result = yaml.load(raw, Loader=UniqueKeyLoader)
        except ParseError:
            raise
        except Exception as exc:
            raise ParseError("invalid_frontmatter", f"Invalid SKILL.md frontmatter: {exc}", path="SKILL.md") from exc
    if result is None:
        return {}
    if not isinstance(result, dict) or any(not isinstance(key, str) for key in result):
        raise ParseError("invalid_frontmatter", "SKILL.md frontmatter must be a mapping with string keys.", path="SKILL.md")

    def validate_json_value(value: Any, depth: int = 0) -> None:
        if depth > 32:
            raise ParseError("invalid_frontmatter", "Frontmatter nesting exceeds the supported depth.", path="SKILL.md")
        if value is None or isinstance(value, (str, bool, int)):
            return
        if isinstance(value, float):
            import math
            if math.isfinite(value):
                return
            raise ParseError("invalid_frontmatter", "Frontmatter contains a non-finite number.", path="SKILL.md")
        if isinstance(value, list):
            for child in value:
                validate_json_value(child, depth + 1)
            return
        if isinstance(value, dict) and all(isinstance(key, str) for key in value):
            for child in value.values():
                validate_json_value(child, depth + 1)
            return
        raise ParseError("invalid_frontmatter", "Frontmatter contains a non-JSON value.", path="SKILL.md")

    validate_json_value(result)
    return result


def _string_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, (list, tuple)):
        return tuple(str(item).strip() for item in value if str(item).strip())
    if isinstance(value, dict):
        return tuple(str(key).strip() for key, allowed in value.items() if allowed and str(key).strip())
    return ()


def parse_skill(files: Mapping[str, str | bytes] | Iterable[SkillFile]) -> ParsedSkill:
    """Validate package files, parse SKILL.md metadata, and hash all file bytes."""
    normalized = coerce_files(files)
    by_path = {item.path: item for item in normalized}
    skill_file = by_path.get("SKILL.md")
    if skill_file is None:
        raise ParseError("missing_skill_md", "A Skill package must contain a root SKILL.md file.", path="SKILL.md")
    skill_text = skill_file.text
    if skill_text is None:
        raise ParseError("binary_skill_md", "SKILL.md must be UTF-8 text.", path="SKILL.md")
    if skill_text.startswith("\ufeff"):
        skill_text = skill_text[1:]
    frontmatter: dict[str, Any] = {}
    body = skill_text
    match = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", skill_text, flags=re.DOTALL)
    if match:
        frontmatter = _load_frontmatter(match.group(1))
        body = skill_text[match.end():]
    elif skill_text.startswith("---"):
        raise ParseError("invalid_frontmatter", "Opening frontmatter delimiter has no matching closing delimiter.", path="SKILL.md")
    name = frontmatter.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ParseError("missing_name", "SKILL.md frontmatter must declare a non-empty name.", path="SKILL.md")
    description = frontmatter.get("description", "")
    if description is None:
        description = ""
    if not isinstance(description, str):
        raise ParseError("invalid_description", "SKILL.md description must be a string.", path="SKILL.md")
    permissions: list[str] = []
    for key in ("permissions", "allowed-tools", "allowed_tools"):
        permissions.extend(_string_tuple(frontmatter.get(key)))
    meta = SkillMetadata(
        name=name.strip(), description=description.strip(),
        permissions=tuple(dict.fromkeys(permissions)),
        declared_capabilities=_string_tuple(frontmatter.get("capabilities")),
        raw_frontmatter=frontmatter,
    )
    digest = hashlib.sha256()
    text_count = binary_count = 0
    for item in normalized:
        raw = item.content if isinstance(item.content, bytes) else item.content.encode("utf-8")
        digest.update(item.path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
        if item.text is None:
            binary_count += 1
        else:
            text_count += 1
    coverage = Coverage(len(normalized), text_count, binary_count)
    return ParsedSkill(meta, normalized, body, digest.hexdigest(), frontmatter, coverage)
