import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { AlertTriangle, CloudUpload, Package, RefreshCw, WandSparkles } from "lucide-react";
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

  const run = async () => {
    try {
      setReport(await api.audit(skill.id, llm));
      await load();
    } catch (error) {
      setMessage((error as Error).message);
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
          <button className="btn-primary" onClick={() => void run()}>
            <RefreshCw size={16} />
            重新审计
          </button>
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
            {report.scanner_errors?.length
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
