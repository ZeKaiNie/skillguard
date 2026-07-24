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
- `GET /api/system/status`：Docker 与 LLM 配置状态
- `GET /api/skills`：技能列表
- `POST /api/skills/import/github`：导入 GitHub 仓库、tree 子目录或 raw SKILL.md
- `POST /api/skills/import/local`：导入本地技能目录
- `POST /api/skills/{id}/audit`：审计，默认快速静态模式
- `GET /api/skills/{id}/audit`：读取审计报告
- `GET /api/providers`：Agent 路径与已发现技能
- `POST /api/skills/{id}/install`：安装到指定 Agent
- `DELETE /api/skills/{id}/install/{installation_id}`：卸载
- `POST /api/skills/generate`：生成 LLM skill 草稿
- `POST /api/skills/{id}/approve`：批准草稿
- `POST /api/skills/{id}/publish`：复制到已认证 Git 仓库并推送
- `GET/PUT /api/settings`：LLM 设置

审计复用了 shadowBlade 的解析、Semgrep/Bandit/pip-audit 和能力模型。未安装扫描器会记录到报告的
`coverage` 字段（状态为 `not scanned`），不会进入 `findings`，也不会参与风险分和决策。

### 深度审计

审计接口支持：

```json
{
  "mode": "deep",
  "use_llm": false,
  "allow_unsafe_subprocess": false
}
```

深度模式会优先使用 Docker 沙箱，并在每次运行生成随机蜜罐文件和环境变量，通过
`sys.addaudithook` 记录文件读取、子进程、网络和身份文件写入等行为，再核验
`SKILL.md` 声明能力与实际观测能力是否一致。

安全默认值是不执行宿主机子进程。Docker 不可用时，接口返回
`status=deep_unavailable`；只有在可信测试环境显式设置
`allow_unsafe_subprocess=true` 才允许使用非隔离子进程兜底。

深度报告包含：

- `dynamic`：执行后端、蜜罐命中、凭据读取、网络目标、子进程、动态风险；
- `conformance`：声明能力、观测能力、未声明敏感能力、偏差分和解释理由；
- 顶层融合后的 `decision`、`risk_level`、`risk_score`。

融合决策严格程度为 `deny > review > allow`。蜜罐命中或一致性核验 deny
会直接阻断，蜜罐命中时风险等级为 `critical`。
