"""
SKILL.md 数据模型
定义一个"技能"被解析后的结构化表示

白话讲解：
- SKILL.md 是 OpenClaw 生态里每个技能的说明文件（类似 README）
- 我们需要把它从纯文本变成结构化数据，才能做后续分析
- 比如提取出"这个技能要什么权限""代码在哪""描述了什么功能"
"""
from pydantic import BaseModel, Field


class SkillMetadata(BaseModel):
    """
    从 SKILL.md 中解析出的技能元数据

    白话讲解：这就像一个技能的"身份证"，把散落在 Markdown 里的信息
    提取成一个个字段，方便后续代码直接用。
    """
    # 基本信息
    name: str = Field(default="", description="技能名称")
    description: str = Field(default="", description="技能功能描述")
    author: str = Field(default="", description="作者")
    version: str = Field(default="", description="版本号")

    # 权限相关（S6 权限审计的核心输入）
    declared_capabilities: list[str] = Field(
        default_factory=list,
        description="技能声明的权限列表，如 network_access, file_system_write"
    )
    prerequisites: str = Field(
        default="",
        description="prerequisites 段落原文（ClawHavoc 主要攻击入口）"
    )

    # 代码相关
    code_blocks: list[str] = Field(
        default_factory=list,
        description="从 SKILL.md 提取的所有代码块"
    )
    code_language: list[str] = Field(
        default_factory=list,
        description="每个代码块的语言标记（python/bash/yaml等）"
    )
    entry_file: str = Field(
        default="",
        description="技能入口文件路径（通常在 SKILL.md 里有说明）"
    )

    # 原始内容
    raw_content: str = Field(default="", description="SKILL.md 原始全文")
    char_count: int = Field(default=0, description="原始文本字符数")

    # 安全扫描标记
    has_suspicious_patterns: bool = Field(
        default=False,
        description="是否包含可疑关键词（curl/wget/eval等）"
    )
    matched_patterns: list[str] = Field(
        default_factory=list,
        description="匹配到的可疑关键词列表"
    )
    has_ascii_smuggling: bool = Field(
        default=False,
        description="是否检测到不可见 Unicode 字符隐写"
    )
    frontmatter: dict = Field(default_factory=dict, description="YAML frontmatter")
    frontmatter_errors: list[str] = Field(default_factory=list, description="规范校验错误")
