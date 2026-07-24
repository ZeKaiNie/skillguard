# SkillGuard

SkillGuard 是一个本地部署的 Agent Skills 安全审计与可视化管理平台。本轮实现后端，前端目录预留在 `frontend/`。

## 架构

```text
FastAPI REST API
    ├── SQLite/SQLModel 技能库
    ├── ~/.skillguard/library 技能文件库
    ├── 静态多层审计（frontmatter、Unicode、模式、代码扫描、能力声明）
    ├── 深度审计（Docker 沙箱、随机蜜罐、sys.addaudithook、能力一致性）
    ├── OpenAI 兼容 LLM 审计和 Skill 草稿生成
    └── Claude Code / Codex / Antigravity / Cursor / Windsurf 安装适配
```

## 快速开始

```bash
cd /home/ubuntu/repos/skillguard
uv sync --extra dev
uv run uvicorn app.main:app --app-dir backend --reload
```

打开 <http://127.0.0.1:8000/docs> 查看 OpenAPI。

本项目暂时没有 remote。GitHub 上传功能需要用户先创建并授权目标仓库。
