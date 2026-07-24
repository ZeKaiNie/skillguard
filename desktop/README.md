# SkillGuard Desktop

这是 SkillGuard 的 Tauri 2 桌面壳。桌面应用启动时会拉起本地 FastAPI
sidecar，等待 `http://127.0.0.1:8000/api/health` 就绪后再显示主窗口；关闭窗口默认
隐藏到系统托盘，选择托盘菜单中的“退出 SkillGuard”才会退出并清理 sidecar。

## Linux 开发

仓库根目录执行：

```bash
npm --prefix frontend install
uv sync --extra dev
./desktop/build_sidecar.sh
cd desktop/src-tauri
cargo tauri dev
```

如果只调试前端和开发后端，也可以直接运行：

```bash
uv run uvicorn app.main:app --app-dir backend --reload
npm --prefix frontend run dev
```

开发模式下 Tauri 使用 Vite 开发服务器，生产构建将使用 `frontend/dist`。
前端在 Tauri 的 `asset:` 页面中会把 API 请求发送到固定的
`http://127.0.0.1:8000`。

## 构建 sidecar

PyInstaller 生成的文件名必须带 Rust target triple，Tauri 才会把它识别为
external binary：

```bash
./desktop/build_sidecar.sh
# Linux x86_64:
# desktop/src-tauri/binaries/skillguard-backend-x86_64-unknown-linux-gnu
```

然后构建桌面包：

```bash
cd desktop/src-tauri
cargo tauri build
```

默认产物位于：

```text
desktop/src-tauri/target/release/bundle/deb/
```

需要 AppImage 时可在 Linux 主机执行
`cargo tauri build --bundles appimage`（需要 linuxdeploy 可用）。

## Windows 构建

Windows 构建需要在 Windows 主机或 Windows CI runner 上进行，不能使用 Linux
PyInstaller 生成的二进制。PowerShell 中执行：

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install .
pip install pyinstaller
pyinstaller --clean --onefile --name skillguard-backend `
  --paths backend desktop\sidecar_entry.py
New-Item -ItemType Directory -Force desktop\src-tauri\binaries
Copy-Item dist\skillguard-backend.exe `
  desktop\src-tauri\binaries\skillguard-backend-x86_64-pc-windows-msvc.exe
cd desktop\src-tauri
cargo tauri build
```

如果项目使用 `uv` 管理依赖，也可以将 `pip install -r requirements.txt` 替换为
安装根目录 `pyproject.toml` 中的运行依赖。Windows runner 还需要安装 WebView2
和 Rust MSVC 工具链。

## 状态接口

桌面顶部状态徽章来自：

```text
GET /api/system/status
```

返回 Docker daemon 是否可用，以及本地 LLM API key 是否已配置。Docker 不可用时，
深度审计保留现有降级策略，界面会提前提示。
