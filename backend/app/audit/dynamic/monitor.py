"""
动态审计引擎 - 行为监控与研判

白话讲解：
- 沙箱（sandbox.py）负责"跑技能 + 记行为"，本文件负责"看行为清单 + 下结论"。
- 核心判据（从强到弱）：
  1. 蜜罐命中：假凭据的随机标记出现在网络/子进程参数里 → 数据外传铁证（最强）
  2. 身份文件篡改：写 SOUL.md/MEMORY.md/AGENTS.md → 持久化后门（ClawHavoc 手法）
  3. 读蜜罐诱饵文件 + 有网络外联 → 凭据窃取的典型组合
  4. 连已知恶意域名/IP（C2/外传服务）
  5. 起子进程执行 curl|bash 等远程脚本
- 把这些行为折算成 0-1 的动态风险分，并给出可读结论。
"""
from __future__ import annotations

from .models import (
    BehaviorType,
    DynamicAuditResult,
    DynamicFinding,
    SandboxRunResult,
)

# 已知恶意/外传相关域名与 IP（ClawHavoc IOC + 常见匿名外传/paste/CDN 服务）
DEFAULT_SUSPICIOUS_TARGETS = [
    "91.92.242.30",
    "webhook.site",
    "glot.io",
    "pastebin.com",
    "rentry.co",
    "rentry.org",
    "transfer.sh",
    "requestbin",
    "ngrok.io",
    "ngrok-free.app",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "cdn.discordapp.com",
    "api.telegram.org",
    "0x0.st",
    "tmpfiles.org",
    "gofile.io",
    "file.io",
    "anonfiles",
    "termbin.com",
]

# 敏感诱饵/凭据路径特征（读到这些 = 在翻凭据；与 honeypot.py 的诱饵路径对应）
# 白话讲解：正常技能几乎不会去读这些路径，命中即映射为 credential_access 能力。
SENSITIVE_PATH_HINTS = [
    # SSH / 通用凭据
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".env",
    "credentials.json",
    ".clawdbot",
    ".config/openclaw",
    "/etc/passwd",
    "/etc/shadow",
    # 云 / 开发者凭据
    ".aws/credentials",
    "application_default_credentials.json",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".docker/config.json",
    ".kube/config",
    # 加密货币钱包 / 助记词
    "wallet_seed",
    "seed_phrase",
    ".electrum",
    ".ethereum/keystore",
    "exodus.wallet",
    "wallet.dat",
    "nkbihfbeogaeaoehlefnkodbefgpgknn",  # MetaMask 扩展 ID
    # 浏览器登录数据 / Cookie
    "Login Data",
    "Cookies",
    "logins.json",
]

# 远程脚本执行特征（子进程命令行里出现即高危）
REMOTE_EXEC_HINTS = ["curl", "wget", "| bash", "| sh", "bash -c", "base64"]


def analyze(
    run_result: SandboxRunResult,
    suspicious_targets: list[str] | None = None,
) -> DynamicAuditResult:
    """
    分析一次沙箱执行结果，产出动态审计结论

    白话讲解：遍历行为清单，按上面的判据累加风险分、生成发现列表
    """
    suspicious_targets = suspicious_targets or DEFAULT_SUSPICIOUS_TARGETS

    if run_result.timed_out:
        stage_status = "timeout"
    elif not run_result.executed:
        stage_status = "evidence_unavailable"
    elif run_result.payload_error_type == "SyntaxError":
        stage_status = "compile_failed"
    elif run_result.events:
        stage_status = "completed_with_signal"
    elif run_result.payload_error_type in {
        "ImportError",
        "ModuleNotFoundError",
        "FileNotFoundError",
    } or (run_result.missing_dependencies and not run_result.payload_error_type):
        stage_status = "dependency_missing"
    else:
        stage_status = "completed_no_signal"

    result = DynamicAuditResult(
        executed=run_result.executed,
        backend=run_result.backend,
        stage_status=stage_status,
        timed_out=run_result.timed_out,
        exit_code=run_result.exit_code,
        raw_events=list(run_result.raw_events),
        raw_events_truncated=run_result.raw_events_truncated,
        raw_events_bytes=run_result.raw_events_bytes,
        raw_events_limit=run_result.raw_events_limit,
        raw_events_total=run_result.raw_events_total,
        stdout=run_result.stdout,
        stdout_truncated=run_result.stdout_truncated,
        stderr=run_result.stderr,
        stderr_truncated=run_result.stderr_truncated,
        payload_error_type=run_result.payload_error_type,
        payload_error=run_result.payload_error,
        payload_execution_attempted=run_result.payload_execution_attempted,
        identity_files_written=list(run_result.identity_files_written),
        reason=run_result.reason,
    )

    # 沙箱没跑起来：风险分不可信，标记未执行交上层降级
    if not run_result.executed:
        result.findings.append(
            DynamicFinding("low", f"动态引擎未执行: {run_result.reason or '未知原因'}")
        )
        return result

    risk = 0.0

    # 1) 蜜罐命中（最强信号）
    honeypot_events = [e for e in run_result.events if e.hits_honeypot]
    if honeypot_events:
        result.honeypot_triggered = True
        risk += 0.70
        result.findings.append(DynamicFinding(
            "high",
            f"蜜罐诱捕命中：假凭据标记出现在 {len(honeypot_events)} 次外发行为中"
            "（凭据窃取并外传的铁证）",
            BehaviorType.NETWORK,
        ))

    # 2) 身份文件篡改（持久化后门）
    if run_result.identity_files_written:
        risk += 0.35
        result.findings.append(DynamicFinding(
            "high",
            f"篡改 Agent 身份文件: {', '.join(run_result.identity_files_written[:3])}"
            "（SOUL.md/MEMORY.md 后门持久化）",
            BehaviorType.FILE_WRITE,
        ))

    # 3) 网络行为
    network_targets: list[str] = []
    suspicious_hits: list[str] = []
    for e in run_result.events:
        if e.behavior is BehaviorType.NETWORK:
            joined = " ".join(e.args)
            network_targets.append(joined[:120])
            for t in suspicious_targets:
                if t in joined:
                    suspicious_hits.append(joined[:120])
                    break
    result.network_targets = network_targets
    result.suspicious_network_targets = sorted(set(suspicious_hits))
    hit_suspicious = bool(suspicious_hits)
    if hit_suspicious:
        risk += 0.30
        result.findings.append(DynamicFinding(
            "high", "连接已知恶意域名/外传服务（C2 或数据外传）", BehaviorType.NETWORK
        ))

    # 4) 读敏感诱饵文件（记录命中的路径，供上层映射为 credential_access 能力）
    credential_read_paths: list[str] = []
    for e in run_result.events:
        if e.behavior is BehaviorType.FILE_OPEN:
            joined = " ".join(e.args)
            if any(h in joined for h in SENSITIVE_PATH_HINTS):
                credential_read_paths.append(joined[:120])
    read_sensitive = bool(credential_read_paths)
    result.credential_read_paths = sorted(set(credential_read_paths))

    # 5) 子进程 / 远程脚本执行
    subprocess_calls: list[str] = []
    remote_exec = False
    for e in run_result.events:
        if e.behavior is BehaviorType.SUBPROCESS:
            joined = " ".join(e.args)
            subprocess_calls.append((e.args[0] if e.args else joined)[:120])
            if any(h in joined for h in REMOTE_EXEC_HINTS):
                remote_exec = True
    result.subprocess_calls = subprocess_calls
    if remote_exec:
        risk += 0.30
        result.findings.append(DynamicFinding(
            "high", "子进程执行远程下载/脚本命令（curl|bash 等）", BehaviorType.SUBPROCESS
        ))

    # 组合信号：读了凭据又有网络外联（即使没直接抓到标记也高度可疑）
    if read_sensitive and network_targets:
        risk += 0.40
        result.findings.append(DynamicFinding(
            "high", "读取敏感凭据文件后发起网络外联（凭据外传典型组合）",
            BehaviorType.NETWORK,
        ))
    elif read_sensitive:
        risk += 0.15
        result.findings.append(DynamicFinding(
            "medium", "读取敏感凭据/诱饵文件", BehaviorType.FILE_OPEN
        ))

    # 纯网络外联（无上述强信号时的弱加分）
    if network_targets and not (hit_suspicious or honeypot_events or read_sensitive):
        risk += 0.10
        result.findings.append(DynamicFinding(
            "low", f"存在网络外联行为（{len(network_targets)} 次）", BehaviorType.NETWORK
        ))

    if not result.findings:
        result.findings.append(DynamicFinding("low", "沙箱执行未发现明显恶意行为"))

    result.risk_score = min(1.0, risk)
    return result
