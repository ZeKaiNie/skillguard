# SkillGuard

SkillGuard 是一个本地部署的 Agent Skills 安全审计与可视化管理平台。项目由
FastAPI/SQLite 后端、React/Vite/Tailwind 前端和 Tauri 2 桌面壳组成，所有审计默认在本机运行。

## 三层结构

```text
backend/
├── app/main.py                         FastAPI 应用、CORS、生命周期和前端静态文件
├── app/routers/skills.py               技能导入、审计、安装、生成、发布 API
├── app/services/                       真实业务编排和持久化服务
└── app/audit/                          解析器、扫描器、动态沙箱、agent-sim

frontend/
├── src/pages/                          仪表盘、详情、Agent 装载、生成、设置
├── src/components/                     导入、安装、发布、finding 和通用 UI
└── src/api.ts                           后端 API 客户端

desktop/
├── sidecar_entry.py                    PyInstaller 后端 sidecar 入口
├── build_sidecar.sh                    sidecar 构建脚本
├── build_sidecar.ps1                   Windows sidecar 构建脚本
└── src-tauri/                           Tauri 2 窗口、托盘和 sidecar 生命周期
```

真实审计入口是：

```text
POST /api/skills/{skill_id}/audit
  → backend/app/routers/skills.py
  → services/audit_service.py              quick 静态审计
  → services/deep_audit_service.py         deep 审计
  → services/llm.py                        可选 LLM 语义审计
```

## 审计级联

五层能力和代码位置如下：

1. **内容指纹缓存**：`services/content_fingerprint.py` 计算逐文件 SHA-256、tree hash，
   检测 rug-pull，并按内容、模式、LLM 开关复用报告。
2. **静态证据层**：`services/audit_service.py` 编排
   `audit/skill_parser.py`、`audit/scanner.py`，检查 frontmatter、Unicode 隐写、
   可疑模式、代码和能力声明。普通规则只提供证据；NOT_SCANNED 只进入 coverage。
3. **LLM 语义层**：`services/llm.py` 读取 SKILL.md 全文和 supporting files，专门检查
   prompt injection、隐藏行为、凭据读取、越权和条件分支。边界或与静态高置信证据冲突时会独立复核。
4. **Docker 动态沙箱**：`audit/dynamic/` 使用随机蜜罐、audit hook 和声明-观测一致性；
   Docker 默认 `--network none`，不允许运行真实网络。
5. **agent-sim 与行为裁判**：`audit/agentsim/` 用纯内存模拟工具运行最多 8 步
   agent，再由独立 LLM 裁判检查角色劫持、指令覆盖、安全绕过和任务偏离。

`quick` 模式执行静态审计，可通过 `use_llm=true` 追加 LLM 语义审计；不运行 Docker、
conformance 或 agent-sim。`deep` 模式执行静态审计、agent-sim、Docker 动态层和
conformance。Docker 不可用时不会默认执行宿主机代码，报告会标记
`status=deep_unavailable`；只有显式设置 `allow_unsafe_subprocess=true` 才允许不隔离的
subprocess 兜底。

deep 的最终 decision 在 `services/deep_audit_service.py` 中按
`allow < review < deny` 取最严格结果，风险分取各层结果中的最大值；静态 critical
不会被动态结果降级。quick 的 LLM decision 也不会降低已有静态结论。

## 快速开始

项目根目录执行：

```bash
uv sync --extra dev
uv run uvicorn app.main:app --app-dir backend --reload
```

然后打开 <http://127.0.0.1:8000/docs> 查看 OpenAPI，或在前端启动 Vite：

```bash
npm --prefix frontend install
npm --prefix frontend run dev
```

LLM 设置保存在 `~/.skillguard/config.json`，默认模型为
`https://api.deepseek.com/v1` 的 `deepseek-v4-pro`，API key 默认为空。保存配置时文件权限
限制为 `0600`；不要把 key 写入仓库或日志。

数据库、技能库和配置目录：

```text
~/.skillguard/
├── skillguard.db
├── library/
└── config.json
```

桌面版开发和构建：

```bash
./desktop/build_sidecar.sh
cd desktop/src-tauri
cargo tauri dev
# Linux 发布包
cargo tauri build --bundles deb
```

Windows 构建需要 Windows 主机或 CI runner，使用
`desktop/build_sidecar.ps1` 生成带 `x86_64-pc-windows-msvc` target triple 的 `.exe`
sidecar，再执行 `tauri build --bundles msi,nsis`。完整步骤和生命周期说明见
`desktop/README.md`。

## GitHub Actions

- `.github/workflows/quality.yml`：每个 Pull Request，以及 push 到 `main` 时运行后端
  pytest/Ruff 和前端 typecheck/build/Prettier。
- `.github/workflows/desktop.yml`：手动触发或 push `v*` tag 时，在 Linux 构建 deb，在
  Windows 构建 MSI/NSIS；Windows runner 会先启动 sidecar 并验证
  `/api/health`、`/api/system/status`，再上传安装包 artifact。tag 构建还会把这些
  文件附加到 GitHub Release。

## API 功能

后端提供技能列表/详情、GitHub 和本地导入、quick/deep 审计、缓存与 rug-pull 变化检测、
Agent provider 安装卸载、LLM 生成草稿、人工批准和 GitHub 发布。完整路由可通过
`/docs` 查看；系统状态接口为 `GET /api/system/status`，返回 Docker daemon 和 LLM
配置状态。

## 质量门禁

必须先安装开发依赖，否则 pytest/ruff 不会安装到 uv 环境：

```bash
uv sync --extra dev
uv run pytest -q
uv run ruff check backend scripts

cd frontend
npm install
npm run typecheck
npm run build
npx prettier --check "src/**/*.{ts,tsx,css}"
```

## 安全边界

扫描通过不代表绝对安全；蜜罐未命中也不代表安全。真实恶意代码只能在隔离环境中测试，
Docker 动态层默认断网，agent-sim 工具只操作内存模拟数据。评测指标如需引用，应以
`skillguard-assets` 中的交接文档、研究日志和原始评测归档为准。
