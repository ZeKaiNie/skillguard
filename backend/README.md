# SkillGuard 后端

后端是 FastAPI 应用，真实业务入口位于 `app/routers/skills.py`，由
`app/services/` 编排审计、导入、LLM、数据库和 provider；底层审计能力位于
`app/audit/`。项目整体架构、五层级联、quick/deep 差异和桌面版说明见仓库根目录
`README.md`，本文件只保留后端运行和接口要点，避免两份架构说明漂移。

## 运行

在仓库根目录执行：

```bash
uv sync --extra dev
uv run uvicorn app.main:app --app-dir backend --reload
```

默认数据目录：

```text
~/.skillguard/skillguard.db
~/.skillguard/library/
~/.skillguard/config.json
```

LLM 默认配置是 DeepSeek：

```text
base_url: https://api.deepseek.com/v1
model: deepseek-v4-pro
api_key: 空（需要用户自行配置）
```

设置 API 会永远掩码返回 key，配置文件保存为 `0600`；不要打印或提交 key。

## API

- `GET /api/health`：健康检查。
- `GET /api/system/status`：Docker 与 LLM 配置状态。
- `GET /api/skills`、`GET /api/skills/{id}`：技能列表和详情。
- `POST /api/skills/import/github`：导入 GitHub 仓库、tree 子目录、blob 或 raw SKILL.md。
- `POST /api/skills/import/local`：导入本地技能目录。
- `POST /api/skills/{id}/audit`：执行 quick/deep 审计，默认 quick 静态模式。
- `GET /api/skills/{id}/audit`：读取审计报告。
- `GET /api/providers`：Agent 路径和已发现技能。
- `POST /api/skills/{id}/install`、`DELETE /api/skills/{id}/install/{installation_id}`：
  安装和卸载。
- `DELETE /api/skills/{id}`：删除技能及其安装记录。
- `POST /api/skills/generate`：生成并静态审计 LLM skill 草稿。
- `POST /api/skills/{id}/approve`：批准草稿。
- `POST /api/skills/{id}/publish`：复制到已认证 Git 仓库并推送。
- `GET/PUT /api/settings`：读取/保存 LLM 设置。

未安装的 Semgrep、Bandit 或 pip-audit 会记录到报告的 `coverage` 字段，不会作为
finding 参与风险分和 decision。

## 深度审计安全默认值

```json
{
  "mode": "deep",
  "use_llm": false,
  "allow_unsafe_subprocess": false
}
```

深度模式优先使用 Docker 沙箱、随机蜜罐、`sys.addaudithook` 和声明-观测一致性核验，
并运行纯内存 agent-sim。Docker 不可用时返回 `status=deep_unavailable`；只有在可信测试
环境显式设置 `allow_unsafe_subprocess=true` 才允许非隔离子进程兜底。

## 后端门禁

```bash
uv sync --extra dev
uv run pytest -q
uv run ruff check backend scripts
```
