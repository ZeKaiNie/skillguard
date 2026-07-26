import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Boxes,
  CheckCircle2,
  CloudUpload,
  Github,
  Package,
  RefreshCw,
  Shield,
  Trash2,
  Upload,
  XCircle,
} from "lucide-react";
import { Link } from "react-router-dom";
import { api, type Risk, type Skill } from "../api";
import { ImportModal } from "../components/ImportModal";
import { PublishModal } from "../components/PublishModal";
import { Decision, RiskBadge } from "../components/ui";
import { Stat } from "../components/Stat";

export function Dashboard() {
  const [skills, setSkills] = useState<Skill[]>([]);
  const [modal, setModal] = useState<"github" | "local" | null>(null);
  const [publishSkill, setPublishSkill] = useState<Skill | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const reload = async () => {
    try {
      setSkills(await api.skills());
    } catch (error) {
      setMessage((error as Error).message);
    }
  };

  useEffect(() => {
    void reload();
  }, []);

  const counts = useMemo(
    () => ({
      safe: skills.filter((skill) => skill.risk_level === "safe").length,
      review: skills.filter((skill) => ["medium", "low"].includes(skill.risk_level)).length,
      danger: skills.filter((skill) => ["high", "critical"].includes(skill.risk_level)).length,
    }),
    [skills],
  );
  const orderedSkills = useMemo(() => {
    const grouped = new Map<string, Skill[]>();
    skills.forEach((skill) => {
      const key = skill.import_group_id || `legacy-${skill.id}`;
      grouped.set(key, [...(grouped.get(key) || []), skill]);
    });
    const ordered: Array<{ skill: Skill; depth: number; groupSize: number }> = [];
    for (const group of grouped.values()) {
      const byParent = new Map<number | null, Skill[]>();
      group.forEach((skill) => {
        const children = byParent.get(skill.parent_skill_id ?? null) || [];
        children.push(skill);
        byParent.set(skill.parent_skill_id ?? null, children);
      });
      const walk = (skill: Skill, depth: number) => {
        ordered.push({ skill, depth, groupSize: group.length });
        (byParent.get(skill.id) || [])
          .sort((left, right) =>
            (left.relative_path || "").localeCompare(right.relative_path || ""),
          )
          .forEach((child) => walk(child, depth + 1));
      };
      (byParent.get(null) || group)
        .filter((skill, index, roots) => roots.findIndex((item) => item.id === skill.id) === index)
        .sort((left, right) => (left.relative_path || "").localeCompare(right.relative_path || ""))
        .forEach((skill) => walk(skill, 0));
    }
    return ordered;
  }, [skills]);

  const remove = async (skill: Skill) => {
    const groupSize = skill.import_group_id
      ? skills.filter((item) => item.import_group_id === skill.import_group_id).length
      : 1;
    const prompt =
      groupSize > 1
        ? `确认删除「${skill.name}」？\n\n这会同时删除同批次的 ${groupSize} 个技能及其安装记录，不能只删除当前节点。`
        : `确认删除「${skill.name}」？`;
    if (!confirm(prompt)) return;
    await api.remove(skill.id);
    await reload();
  };

  const audit = async (skill: Skill, useLlm = false) => {
    setBusy(true);
    try {
      await api.audit(skill.id, useLlm);
      await reload();
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const importSkill = async (value: string, kind: "github" | "local") => {
    setBusy(true);
    try {
      if (kind === "github") await api.importGithub(value);
      else await api.importLocal(value);
      setModal(null);
      await reload();
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <div className="mb-7 flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="mb-2 flex items-center gap-2 text-xs uppercase tracking-[.2em] text-cyan">
            <Shield size={14} />
            安全资产总览
          </div>
          <h1 className="text-3xl font-bold text-white">技能库</h1>
          <p className="mt-2 text-sm text-slate-500">集中审计、管理并安全装载你的 Agent Skills。</p>
        </div>
        <div className="flex gap-2">
          <button className="btn-muted" onClick={() => setModal("local")}>
            <Upload size={16} />
            本地导入
          </button>
          <button className="btn-primary" onClick={() => setModal("github")}>
            <Github size={16} />从 GitHub 导入
          </button>
        </div>
      </div>
      {message && (
        <div className="mb-4 rounded-lg border border-rose-400/30 bg-rose-400/10 p-3 text-sm text-rose-300">
          {message}
        </div>
      )}
      <div className="mb-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat icon={Boxes} label="技能总数" value={skills.length} accent="cyan" />
        <Stat icon={CheckCircle2} label="安全通过" value={counts.safe} accent="emerald" />
        <Stat icon={AlertTriangle} label="待复核" value={counts.review} accent="amber" />
        <Stat icon={XCircle} label="高风险" value={counts.danger} accent="rose" />
      </div>
      <div className="panel overflow-hidden">
        <div className="flex items-center justify-between border-b border-line px-5 py-4">
          <h2 className="font-semibold text-white">全部技能</h2>
          <button className="text-slate-500 hover:text-cyan" onClick={() => void reload()}>
            <RefreshCw size={16} />
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px] text-left text-sm">
            <thead className="bg-slate-950/40 text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-3">技能</th>
                <th className="px-5 py-3">风险</th>
                <th className="px-5 py-3">决策</th>
                <th className="px-5 py-3">来源</th>
                <th className="px-5 py-3">已装载</th>
                <th className="px-5 py-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {orderedSkills.map(({ skill, depth, groupSize }) => (
                <SkillRow
                  key={skill.id}
                  skill={skill}
                  depth={depth}
                  groupSize={groupSize}
                  busy={busy}
                  audit={audit}
                  remove={remove}
                  publish={() => setPublishSkill(skill)}
                />
              ))}
            </tbody>
          </table>
          {!skills.length && (
            <div className="p-12 text-center text-sm text-slate-500">
              还没有技能，先从 GitHub 或本地导入一个吧。
            </div>
          )}
        </div>
      </div>
      {modal && (
        <ImportModal kind={modal} close={() => setModal(null)} submit={importSkill} busy={busy} />
      )}
      {publishSkill && <PublishModal skill={publishSkill} close={() => setPublishSkill(null)} />}
    </section>
  );
}

function SkillRow({
  skill,
  depth,
  groupSize,
  busy,
  audit,
  remove,
  publish,
}: {
  skill: Skill;
  depth: number;
  groupSize: number;
  busy: boolean;
  audit: (skill: Skill, useLlm?: boolean) => void;
  remove: (skill: Skill) => void;
  publish: () => void;
}) {
  return (
    <tr className="hover:bg-white/[.025]">
      <td className="px-5 py-4">
        <Link
          to={`/skills/${skill.id}`}
          className="font-medium text-white hover:text-cyan"
          style={{ paddingLeft: `${depth * 20}px` }}
        >
          {skill.name}
        </Link>
        {skill.legacy_flattened && (
          <span className="ml-2 rounded bg-slate-800 px-2 py-1 text-[10px] text-slate-400">
            旧版平铺记录
          </span>
        )}
        {groupSize > 1 && depth === 0 && (
          <span className="ml-2 rounded bg-cyan/10 px-2 py-1 text-[10px] text-cyan-200">
            导入批次 · {groupSize} 个节点
          </span>
        )}
        <div className="mt-1 max-w-xs truncate text-xs text-slate-500">
          {skill.description || "暂无描述"}
        </div>
      </td>
      <td className="px-5 py-4">
        <div className="flex items-center gap-2">
          <RiskBadge risk={skill.risk_level} />
          {skill.honeypot_triggered && (
            <span
              className="inline-flex items-center gap-1 text-[10px] text-rose-300"
              title="最近一次深度审计命中蜜罐"
            >
              <span className="h-2 w-2 rounded-full bg-rose-400" />
              蜜罐命中
            </span>
          )}
          {skill.content_changed && (
            <span
              className="inline-flex items-center gap-1 text-[10px] text-rose-300"
              title="技能内容自上次导入后发生变化，需要重新审计"
            >
              <span className="h-2 w-2 rounded-full bg-rose-400" />
              内容已变更
            </span>
          )}
        </div>
      </td>
      <td className="px-5 py-4">
        <Decision value={skill.decision} />
      </td>
      <td className="max-w-[180px] truncate px-5 py-4 text-xs text-slate-500">
        {skill.source_url || "本地导入"}
      </td>
      <td className="px-5 py-4">
        <div className="flex gap-1">
          {(skill.installations || []).map((installation) => (
            <span
              key={installation.id}
              className="rounded bg-slate-800 px-2 py-1 text-[10px] text-cyan"
            >
              {installation.provider}
            </span>
          ))}
        </div>
      </td>
      <td className="px-5 py-4">
        <div className="flex justify-end gap-1">
          <button
            title="审计"
            className="btn-muted !p-2"
            disabled={busy}
            onClick={() => audit(skill)}
          >
            <Shield size={14} />
          </button>
          <button
            title="LLM 复审"
            className="btn-muted !p-2"
            disabled={busy}
            onClick={() => audit(skill, true)}
          >
            <RefreshCw size={14} />
          </button>
          <Link title="装载" className="btn-muted !p-2" to={`/skills/${skill.id}?install=1`}>
            <Package size={14} />
          </Link>
          <button title="发布" className="btn-muted !p-2" onClick={publish}>
            <CloudUpload size={14} />
          </button>
          <button
            title="删除"
            className="btn-muted !p-2 hover:!text-rose-300"
            onClick={() => void remove(skill)}
          >
            <Trash2 size={14} />
          </button>
        </div>
      </td>
    </tr>
  );
}
