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
  const [runningMode, setRunningMode] = useState<"quick" | "deep" | null>(null);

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
  if (!skill || !report)
    return <div className="py-20 text-center text-slate-500">{message || "加载审计报告中…"}</div>;

  const run = async (mode: "quick" | "deep") => {
    setRunningMode(mode);
    setMessage("");
    try {
      setReport(await api.audit(skill.id, llm, mode));
      await load();
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setRunningMode(null);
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
      {message && <div className="mb-4 text-sm text-rose-300">{message}</div>}
      <div className="mb-5 grid gap-4 md:grid-cols-3">
        <ScoreCard report={report} />
        <div className="panel p-5">
          <div className="text-xs text-slate-500">最终决策</div>
          <div className="mt-3 text-2xl font-bold">
            <Decision value={report.decision} />
          </div>
          <p className="mt-2 text-xs text-slate-500">基于静态规则与可选 LLM 研判</p>
        </div>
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
      {report.mode === "deep" && report.dynamic && report.conformance && (
        <DeepAuditSection report={report} />
      )}
      <div className="panel mt-5 p-5">
        <h2 className="mb-4 font-semibold text-white">
          安全发现{" "}
          <span className="ml-2 text-xs text-slate-500">{report.findings?.length || 0} 项</span>
        </h2>
        <div className="space-y-3">
          {report.findings?.map((finding, index) => (
            <FindingRow key={index} finding={finding} />
          ))}
          {!report.findings?.length && (
            <div className="py-8 text-center text-sm text-emerald-300">未发现已知安全问题</div>
          )}
        </div>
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
      <div className="text-xs text-slate-500">综合风险评分</div>
      <div className="mt-2 text-3xl font-bold text-white">
        {score}
        <small className="text-base text-slate-500"> / 100</small>
      </div>
      <div className="mt-3 h-2 rounded bg-slate-800">
        <div className="h-2 rounded bg-cyan" style={{ width: `${score}%` }} />
      </div>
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
  if (!dynamic || !conformance) return null;

  return (
    <div className="mt-5 grid gap-5 lg:grid-cols-2">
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
