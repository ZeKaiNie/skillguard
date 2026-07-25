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
`externalBin`。脚本会把依赖、源码路径和输出目录处理成与平台匹配的产物：

```bash
./desktop/build_sidecar.sh
# Linux x86_64:
# desktop/src-tauri/binaries/skillguard-backend-x86_64-unknown-linux-gnu
```

Windows 使用等价的 PowerShell 脚本，并且必须保留 `.exe` 扩展名：

```powershell
.\desktop\build_sidecar.ps1 -Target x86_64-pc-windows-msvc
# desktop\src-tauri\binaries\skillguard-backend-x86_64-pc-windows-msvc.exe
```

`tauri.conf.json` 中的 `externalBin` 保持不带 target 和扩展名；Tauri 会按照当前
平台寻找上述 target triple 文件。不要把 Linux sidecar 复制到 Windows 包中。

然后构建桌面包：

```bash
cd desktop/src-tauri
cargo tauri build --bundles deb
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
uv sync --extra dev
npm ci --prefix frontend
npm install --global @tauri-apps/cli@2
.\desktop\build_sidecar.ps1 -Target x86_64-pc-windows-msvc
cd desktop\src-tauri
tauri build --bundles msi,nsis
```

`windows-latest` runner 已提供 WebView2、Rust MSVC 工具链和 PowerShell。仓库中的
`.github/workflows/desktop.yml` 会在构建安装包前直接启动
`skillguard-backend-*-pc-windows-msvc.exe`，检查：

```text
GET /api/health
GET /api/system/status
```

检查完成后无论成功或失败都会终止 sidecar。Linux 端 sidecar 通过父进程 PID 轮询退出；
Windows 端 sidecar 会持有桌面壳进程句柄并等待它退出。桌面壳正常退出时，Tauri 退出
事件会调用 `CommandChild::kill` 清理子进程。sidecar 只绑定 `127.0.0.1:8000`，
不会对外监听。

工作流会上传 MSI 和 NSIS 安装包 artifact；打 `v*` tag 时还会自动附加到 GitHub
Release。GitHub Actions 只能验证安装包文件已经生成，不能在 runner 中替用户完成
交互式安装、桌面启动和卸载验证。

## 状态接口

桌面顶部状态徽章来自：

```text
GET /api/system/status
```

返回 Docker daemon 是否可用，以及本地 LLM API key 是否已配置。Docker 不可用时，
深度审计保留现有降级策略，界面会提前提示。
