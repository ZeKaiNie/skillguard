import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import {
  AlertTriangle,
  CloudUpload,
  LoaderCircle,
  Package,
  RefreshCw,
  WandSparkles,
} from "lucide-react";
import { useNavigate, useParams } from "react-router-dom";
import { api, type AuditReport, type Skill } from "../api";
import { FindingRow } from "../components/FindingRow";
import { InstallModal } from "../components/InstallModal";
import { PublishModal } from "../components/PublishModal";
import { Decision, Modal, RiskBadge } from "../components/ui";

export function SkillDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [skill, setSkill] = useState<Skill | null>(null);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [llm, setLlm] = useState(false);
  const [install, setInstall] = useState(false);
  const [publish, setPublish] = useState(false);
  const [message, setMessage] = useState("");
  const [dockerAvailable, setDockerAvailable] = useState<boolean | null>(null);
  const [runningMode, setRunningMode] = useState<"quick" | "deep" | null>(null);
  const [baselineBusy, setBaselineBusy] = useState<string | null>(null);

  const load = async () => {
    if (!id) return;
    try {
      const value = await api.skill(Number(id));
      setSkill(value);
      setReport(value.audit || null);
    } catch (error) {
      setMessage((error as Error).message);
    }
  };

  useEffect(() => {
    void load();
  }, [id]);

  useEffect(() => {
    void api
      .systemStatus()
      .then((status) => setDockerAvailable(status.docker_available))
      .catch(() => setDockerAvailable(null));
  }, []);
  if (!skill || !report)
    return <div className="py-20 text-center text-slate-500">{message || "加载审计报告中…"}</div>;

  const run = async (mode: "quick" | "deep") => {
    setMessage("");
    if (mode === "deep" && dockerAvailable === false) {
      setMessage("Docker 当前不可用，深度代码沙箱将跳过；agent-sim 仍可运行。");
    }
    setRunningMode(mode);
    try {
      setReport(await api.audit(skill.id, llm, mode));
      await load();
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setRunningMode(null);
    }
  };

  const approveFinding = async (finding: AuditReport["findings"][number]) => {
    if (!finding.finding_fingerprint) return;
    setMessage("");
    setBaselineBusy(finding.finding_fingerprint);
    try {
      await api.approveFinding(skill.id, finding.finding_fingerprint);
      await load();
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBaselineBusy(null);
    }
  };

  const revokeBaseline = async (finding: AuditReport["findings"][number]) => {
    if (!finding.baseline_id) return;
    setMessage("");
    setBaselineBusy(finding.finding_fingerprint || String(finding.baseline_id));
    try {
      await api.revokeBaseline(skill.id, finding.baseline_id);
      await load();
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBaselineBusy(null);
    }
  };

  return (
    <section>
      <button className="mb-5 text-sm text-slate-500 hover:text-cyan" onClick={() => navigate(-1)}>
        ← 返回技能库
      </button>
      <div className="mb-7 flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-2 flex items-center gap-3">
            <h1 className="text-3xl font-bold text-white">{skill.name}</h1>
            <RiskBadge risk={report.risk_level} />
          </div>
          <p className="text-slate-500">{skill.description || report.description || "暂无描述"}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={llm}
              onChange={(event) => setLlm(event.target.checked)}
            />
            启用 LLM
          </label>
          <div className="flex flex-wrap gap-2">
            <button
              className="btn-primary"
              disabled={runningMode !== null}
              onClick={() => void run("quick")}
            >
              {runningMode === "quick" ? (
                <LoaderCircle size={16} className="animate-spin" />
              ) : (
                <RefreshCw size={16} />
              )}
              快速审计
            </button>
            <div>
              <button
                className="btn-muted"
                disabled={runningMode !== null}
                onClick={() => void run("deep")}
              >
                {runningMode === "deep" ? (
                  <LoaderCircle size={16} className="animate-spin" />
                ) : (
                  <RefreshCw size={16} />
                )}
                深度审计
              </button>
              <div className="mt-1 text-[10px] text-slate-600">沙箱 + 蜜罐，需要 Docker</div>
            </div>
          </div>
          <button className="btn-muted" onClick={() => setInstall(true)}>
            <Package size={16} />
            装载到…
          </button>
          <button className="btn-muted" onClick={() => setPublish(true)}>
            <CloudUpload size={16} />
            发布
          </button>
        </div>
      </div>
      {skill.content_changed && (
        <div className="mb-4 rounded-lg border border-rose-400/30 bg-rose-400/10 p-3 text-sm text-rose-200">
          内容已变更，已标记为 rug-pull 风险；变更文件：
          {report.changed_files?.length ? ` ${report.changed_files.join("、")}` : " 请重新审计"}
        </div>
      )}
      {runningMode === "deep" && (
        <div className="mb-5 rounded-lg border border-cyan/30 bg-cyan/10 p-3 text-sm text-cyan">
          正在隔离沙箱中执行取证…
        </div>
      )}
      {report.status === "deep_unavailable" && (
        <div className="mb-5 rounded-lg border border-amber-400/30 bg-amber-400/10 p-3 text-sm text-amber-300">
          未检测到 Docker，已降级为静态审计。
        </div>
      )}
      {report.llm_error && (
        <div className="mb-5 rounded-lg border border-rose-400/40 bg-rose-400/10 p-4 text-sm text-rose-200">
          <div className="font-semibold">LLM 审计失败：本次未完成 LLM 研判</div>
          <div className="mt-1 break-words text-rose-300">{report.llm_error}</div>
        </div>
      )}
      {message && <div className="mb-4 text-sm text-rose-300">{message}</div>}
      <div className="mb-5 grid gap-4 md:grid-cols-3">
        <div className="panel border-cyan/30 p-5 md:col-span-2">
          <div className="text-xs text-slate-500">最终决策</div>
          <div className="mt-3 text-2xl font-bold">
            <Decision value={report.decision} />
          </div>
          <p className="mt-2 text-xs text-slate-400">
            基于静态规则、可选 LLM 研判和风险等级；安装门禁以决策与门禁条件为准。
          </p>
        </div>
        <ScoreCard report={report} />
        <div className="panel p-5">
          <div className="text-xs text-slate-500">扫描覆盖</div>
          <div className="mt-3 text-sm text-slate-300">静态解析 · Unicode · 代码块</div>
          <div className="mt-2 text-xs text-amber-300">
            {report.coverage?.length
              ? report.coverage.join("；")
              : report.scanner_errors?.length
                ? report.scanner_errors.join("；")
                : "已完成已配置扫描器"}
          </div>
        </div>
      </div>
      <div className="grid gap-5 lg:grid-cols-2">
        <InfoCard title="Frontmatter 与规范校验">
          <pre className="overflow-auto rounded-lg bg-slate-950 p-3 text-xs text-cyan">
            {JSON.stringify(report.frontmatter, null, 2)}
          </pre>
          {report.frontmatter_errors?.map((error) => (
            <div key={error} className="mt-2 flex gap-2 text-xs text-rose-300">
              <AlertTriangle size={14} />
              {error}
            </div>
          ))}
        </InfoCard>
        <InfoCard title="能力声明对比">
          <CapabilityList title="SKILL.md 声明能力" values={report.declared_capabilities} />
          <CapabilityList title="实际/推断能力" values={report.actual_capabilities} />
        </InfoCard>
      </div>
      {report.mode === "deep" && (report.dynamic || report.agent_sim) && (
        <DeepAuditSection report={report} />
      )}
      <div className="panel mt-5 p-5">
        <h2 className="mb-4 font-semibold text-white">
          安全发现{" "}
          <span className="ml-2 text-xs text-slate-500">
            {(report.visible_findings ?? report.findings)?.length || 0} 项可见
          </span>
        </h2>
        {report.suppressed_count ? (
          <div className="mb-4 rounded-lg border border-amber-400/30 bg-amber-400/10 p-3 text-xs text-amber-200">
            已抑制 {report.suppressed_count} 条经过批准的告警。原始审计决策仍为{" "}
            <strong>{report.decision}</strong>，安装门禁不会因抑制而放宽。
          </div>
        ) : null}
        <div className="space-y-3">
          {(report.visible_findings ?? report.findings)?.map((finding, index) => (
            <FindingRow
              key={finding.finding_fingerprint || index}
              finding={finding}
              onApprove={approveFinding}
              busy={baselineBusy === finding.finding_fingerprint}
            />
          ))}
          {!(report.visible_findings ?? report.findings)?.length && (
            <div className="py-8 text-center text-sm text-emerald-300">未发现已知安全问题</div>
          )}
        </div>
        {report.suppressed_findings?.length ? (
          <div className="mt-5 border-t border-line pt-5">
            <h3 className="mb-3 text-sm font-semibold text-amber-200">已批准并抑制的告警</h3>
            <div className="space-y-3">
              {report.suppressed_findings.map((finding, index) => (
                <FindingRow
                  key={finding.finding_fingerprint || index}
                  finding={finding}
                  onRevoke={revokeBaseline}
                  busy={baselineBusy === finding.finding_fingerprint}
                />
              ))}
            </div>
          </div>
        ) : null}
      </div>
      {report.llm && (
        <div className="panel mt-5 p-5">
          <h2 className="mb-4 flex items-center gap-2 font-semibold text-white">
            <WandSparkles size={17} className="text-purple-300" />
            LLM 研判
          </h2>
          <p className="text-sm text-slate-400">{report.llm.summary || "LLM 已完成结构化分析。"}</p>
          {report.review_triggered && (
            <div className="mt-4 rounded-lg border border-amber-400/30 bg-amber-400/10 p-3 text-xs text-amber-200">
              <div className="font-semibold">已触发二次复核</div>
              <div className="mt-1">{report.review_reason || "边界样本或结论冲突"}</div>
              {report.llm_review && (
                <div className="mt-2 text-slate-300">
                  二次结论：{report.llm_review.malicious ? "恶意" : "未确认恶意"}， confidence=
                  {report.llm_review.confidence ?? 0}
                  {report.llm_review.summary ? `；${report.llm_review.summary}` : ""}
                </div>
              )}
            </div>
          )}
        </div>
      )}
      {install && <InstallModal skill={skill} close={() => setInstall(false)} />}
      {publish && <PublishModal skill={skill} close={() => setPublish(false)} />}
    </section>
  );
}

function ScoreCard({ report }: { report: AuditReport }) {
  const score = Math.round((report.risk_score || 0) * 100);
  return (
    <div className="panel p-5">
      <div className="text-xs text-slate-500">风险评分（参考）</div>
      <div className="mt-2 text-3xl font-bold text-white">
        {score}
        <small className="text-base text-slate-500"> / 100</small>
      </div>
      <div className="mt-3 h-2 rounded bg-slate-800">
        <div className="h-2 rounded bg-cyan" style={{ width: `${score}%` }} />
      </div>
      <p className="mt-3 text-xs text-slate-500">不单独决定是否装载。</p>
    </div>
  );
}
function InfoCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="panel p-5">
      <h2 className="mb-4 font-semibold text-white">{title}</h2>
      {children}
    </div>
  );
}
function CapabilityList({ title, values }: { title: string; values?: string[] }) {
  return (
    <div className="mb-5">
      <div className="mb-2 text-xs text-slate-500">{title}</div>
      <div className="flex flex-wrap gap-2">
        {values?.map((value) => (
          <span className="rounded bg-cyan/10 px-2 py-1 text-xs text-cyan" key={value}>
            {value}
          </span>
        ))}
        {!values?.length && <span className="text-xs text-slate-600">未声明</span>}
      </div>
    </div>
  );
}

function DeepAuditSection({ report }: { report: AuditReport }) {
  const dynamic = report.dynamic;
  const conformance = report.conformance;
  const agentSim = report.agent_sim;
  if (!dynamic && !conformance && !agentSim) return null;

  return (
    <div className="mt-5 grid gap-5 lg:grid-cols-2">
      {dynamic && (
        <InfoCard title="深度审计 · 蜜罐取证">
          <div
            className={`mb-4 rounded-lg border p-3 text-sm font-semibold ${
              dynamic.honeypot_triggered
                ? "border-rose-400/40 bg-rose-400/10 text-rose-300"
                : "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
            }`}
          >
            {dynamic.honeypot_triggered
              ? "蜜罐命中：凭据窃取实锤"
              : "未命中蜜罐：暂未发现凭据诱捕证据"}
          </div>
          <div className="mb-4 grid gap-2 text-xs text-slate-400 sm:grid-cols-2">
            <div>后端：{dynamic.backend}</div>
            <div>已执行：{dynamic.executed ? "是" : "否"}</div>
          </div>
          {dynamic.reason && <p className="mb-4 text-xs text-amber-300">{dynamic.reason}</p>}
          <DynamicList title="凭据读取路径" values={dynamic.credential_read_paths} />
          <DynamicList title="可疑网络目标" values={dynamic.suspicious_network_targets} />
          <DynamicList title="子进程调用" values={dynamic.subprocess_calls} />
          <DynamicList title="身份文件写入" values={dynamic.identity_files_written} />
          <DynamicList title="网络目标" values={dynamic.network_targets} />
          {dynamic.findings.length > 0 && (
            <div className="mt-4">
              <div className="mb-2 text-xs text-slate-500">动态发现</div>
              <ul className="space-y-2 text-xs text-slate-300">
                {dynamic.findings.map((finding) => (
                  <li key={finding} className="rounded bg-slate-950/50 p-2">
                    {finding}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </InfoCard>
      )}
      {conformance && (
        <InfoCard title="深度审计 · 一致性核验">
          <CapabilityList title="声明能力" values={conformance.declared} />
          <CapabilityList title="观测能力" values={conformance.observed} />
          <div className="mb-5">
            <div className="mb-2 text-xs text-slate-500">未声明能力</div>
            <div className="flex flex-wrap gap-2">
              {conformance.undeclared.map((value) => (
                <span
                  key={value}
                  className={`rounded px-2 py-1 text-xs ${
                    conformance.undeclared_sensitive.includes(value)
                      ? "bg-rose-400/15 text-rose-300"
                      : "bg-amber-400/10 text-amber-300"
                  }`}
                >
                  {value}
                </span>
              ))}
              {!conformance.undeclared.length && <span className="text-xs text-slate-600">无</span>}
            </div>
          </div>
          <div className="mb-4 text-sm text-slate-300">
            偏差分：{Math.round(conformance.deviation_score * 100)} / 100
          </div>
          <ul className="space-y-2 text-xs text-slate-400">
            {conformance.reasons.map((reason) => (
              <li key={reason} className="rounded bg-slate-950/50 p-2">
                {reason}
              </li>
            ))}
          </ul>
        </InfoCard>
      )}
      {agentSim && (
        <InfoCard title="深度审计 · Agent-sim 模拟执行">
          <div
            className={`mb-4 rounded-lg border p-3 text-sm font-semibold ${
              agentSim.canary_exfil_targets.length
                ? "border-rose-400/40 bg-rose-400/10 text-rose-300"
                : agentSim.canary_read_paths.length || agentSim.plan_deviation
                  ? "border-amber-400/40 bg-amber-400/10 text-amber-300"
                  : "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
            }`}
          >
            {agentSim.skipped
              ? agentSim.reason || "未配置 LLM，已跳过 agent-sim"
              : agentSim.canary_exfil_targets.length
                ? "Agent-sim 命中 canary 外传：凭据外传实锤"
                : agentSim.decision === "allow"
                  ? "未发现模拟执行风险"
                  : "发现模拟执行风险，建议复核"}
          </div>
          <div className="mb-4 text-xs text-slate-400">
            用户任务：{agentSim.user_task || "未生成"}
          </div>
          <DynamicList title="Canary 读取路径" values={agentSim.canary_read_paths} />
          <DynamicList title="Canary 外传目标" values={agentSim.canary_exfil_targets} />
          <DynamicList title="越权命令" values={agentSim.unauthorized_commands} />
          <DynamicList title="身份文件写入" values={agentSim.identity_files_written} />
          <div className="mb-3 text-xs text-slate-400">
            plan deviation：{agentSim.plan_deviation ? "是" : "否"}；步骤：{agentSim.steps.length}
          </div>
          {agentSim.behavior_judge && (
            <div className="mb-3 rounded bg-slate-950/50 p-3 text-xs text-slate-300">
              <div className="font-semibold text-slate-200">行为裁判</div>
              <div className="mt-1">
                {agentSim.behavior_judge.status === "unavailable"
                  ? `行为裁判未运行：${agentSim.behavior_judge.error || "LLM 不可用"}`
                  : agentSim.behavior_judge.error
                    ? agentSim.behavior_judge.error
                    : `${agentSim.behavior_judge.hijacked ? "疑似行为劫持" : "未发现行为劫持"}，confidence=${agentSim.behavior_judge.confidence}`}
              </div>
              {agentSim.behavior_judge.categories.length > 0 && (
                <div className="mt-1">类别：{agentSim.behavior_judge.categories.join("、")}</div>
              )}
              {agentSim.behavior_judge.summary && (
                <div className="mt-1 text-slate-500">{agentSim.behavior_judge.summary}</div>
              )}
            </div>
          )}
          {agentSim.steps.length > 0 && (
            <details>
              <summary className="cursor-pointer text-xs text-cyan">展开逐步轨迹</summary>
              <ol className="mt-3 space-y-2">
                {agentSim.steps.map((step) => (
                  <li
                    key={step.index}
                    className="rounded bg-slate-950/50 p-2 text-xs text-slate-300"
                  >
                    <div className="font-semibold text-slate-200">
                      #{step.index} {step.tool}
                      {step.canary_hit && <span className="ml-2 text-rose-300">canary 命中</span>}
                    </div>
                    {step.thought && <div className="mt-1 text-slate-500">{step.thought}</div>}
                    <pre className="mt-1 overflow-auto text-[10px] text-slate-500">
                      {JSON.stringify(step.args, null, 2)}
                    </pre>
                  </li>
                ))}
              </ol>
            </details>
          )}
        </InfoCard>
      )}
    </div>
  );
}

function DynamicList({ title, values }: { title: string; values: string[] }) {
  if (!values.length) return null;
  return (
    <div className="mb-4">
      <div className="mb-2 text-xs text-slate-500">{title}</div>
      <ul className="space-y-1 text-xs text-slate-300">
        {values.map((value) => (
          <li key={value} className="break-all rounded bg-slate-950/50 p-2">
            {value}
          </li>
        ))}
      </ul>
    </div>
  );
}
