# SkillGuard 后端

## 运行

```bash
uv sync --extra dev
uv run uvicorn app.main:app --app-dir backend --reload
```

默认数据库和技能库：

```text
~/.skillguard/skillguard.db
~/.skillguard/library/
~/.skillguard/config.json
```

## API

- `GET /api/health`：健康检查
- `GET /api/skills`：技能列表
- `POST /api/skills/import/github`：导入 GitHub 仓库、tree 子目录或 raw SKILL.md
- `POST /api/skills/import/local`：导入本地技能目录
- `POST /api/skills/{id}/audit`：静态审计，可选 `{"use_llm": true}`
- `GET /api/skills/{id}/audit`：读取审计报告
- `GET /api/providers`：Agent 路径与已发现技能
- `POST /api/skills/{id}/install`：安装到指定 Agent
- `DELETE /api/skills/{id}/install/{installation_id}`：卸载
- `POST /api/skills/generate`：生成 LLM skill 草稿
- `POST /api/skills/{id}/approve`：批准草稿
- `POST /api/skills/{id}/publish`：复制到已认证 Git 仓库并推送
- `GET/PUT /api/settings`：LLM 设置

审计复用了 shadowBlade 的解析、Semgrep/Bandit/pip-audit 和能力模型，并将未安装扫描器标记为 `not scanned`，不会伪造安全发现。第二阶段再接入 Docker 动态沙箱。
