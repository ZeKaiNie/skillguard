import { useState } from "react";
import { Loader2, Package } from "lucide-react";
import { useNavigate } from "react-router-dom";
import type { Skill } from "../api";
import { api } from "../api";
import { Modal } from "./ui";

const providers = {
  "claude-code": "Claude",
  codex: "Codex",
  antigravity: "Antigravity",
  cursor: "Cursor",
  windsurf: "Windsurf",
};

function installGateReasons(skill: Skill): string[] {
  const report = skill.audit;
  if (!report?.decision) return ["技能尚未完成审计，请先执行审计后再装载"];
  const reasons: string[] = [];
  if (report.status === "deep_unavailable") {
    reasons.push("深度审计未完成（Docker 不可用），不能按干净审计结果放行");
  }
  if (!report.content_fingerprint) {
    reasons.push("审计报告没有完整内容指纹，请先重新审计");
  }
  if (report.decision === "deny") {
    reasons.push("审计最终决策为 deny");
  }
  if (report.risk_level === "critical") {
    reasons.push("技能风险等级为 critical");
  }
  return reasons;
}

export function InstallModal({ skill, close }: { skill: Skill; close: () => void }) {
  const navigate = useNavigate();
  const [provider, setProvider] = useState("claude-code");
  const [scope, setScope] = useState("user");
  const [projectPath, setProjectPath] = useState("");
  const [force, setForce] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const preview = skill.installation_preview;
  const gateReasons =
    preview?.gate_reasons?.map((reason) => reason.message) || installGateReasons(skill);

  const submit = async () => {
    if (gateReasons.length > 0 && !force) {
      if (
        !confirm(
          `该技能存在安装门禁原因：\n${gateReasons.map((reason) => `· ${reason}`).join("\n")}\n\n确认使用 force 强制装载？`,
        )
      ) {
        return;
      }
    }
    setBusy(true);
    try {
      await api.install(skill.id, {
        provider,
        scope,
        project_path: scope === "project" ? projectPath || undefined : undefined,
        force,
      });
      close();
      navigate("/agents");
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="装载技能" close={close}>
      <div className="space-y-3">
        <select
          className="field"
          value={provider}
          onChange={(event) => setProvider(event.target.value)}
        >
          {Object.entries(providers).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <select className="field" value={scope} onChange={(event) => setScope(event.target.value)}>
          <option value="user">用户级（全局）</option>
          <option value="project">项目级</option>
        </select>
        {scope === "project" && (
          <input
            className="field"
            placeholder="项目路径，例如 /home/user/project"
            value={projectPath}
            onChange={(event) => setProjectPath(event.target.value)}
          />
        )}
        {preview && preview.tree_size > 1 && (
          <div className="rounded-lg border border-cyan/20 bg-cyan/5 p-3 text-xs text-cyan-100">
            <div className="font-semibold">
              {preview.is_tree_root
                ? `将整树装载，共 ${preview.tree_size} 个技能节点`
                : "这是嵌套技能节点，将按当前节点单独装载"}
            </div>
            {preview.shared_parent_files.length > 0 && (
              <p className="mt-2 text-amber-200">
                当前节点可能依赖父目录共享文件：
                {preview.shared_parent_files.join("、")}
                。单独装载后这些文件不会自动带入，请确认依赖关系。
              </p>
            )}
          </div>
        )}
        {gateReasons.length > 0 && (
          <div className="rounded-lg border border-amber-400/30 bg-amber-400/10 p-3 text-xs text-amber-200">
            <div className="font-semibold">安装需要显式确认</div>
            <ul className="mt-2 list-disc space-y-1 pl-4">
              {gateReasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          </div>
        )}
        {gateReasons.length > 0 && (
          <label className="flex gap-2 text-xs text-amber-300">
            <input
              type="checkbox"
              checked={force}
              onChange={(event) => setForce(event.target.checked)}
            />
            我理解上述原因并确认强制装载
          </label>
        )}
        {message && <p className="text-xs text-rose-300">{message}</p>}
        <button className="btn-primary w-full justify-center" onClick={submit} disabled={busy}>
          {busy ? <Loader2 className="animate-spin" size={16} /> : <Package size={16} />}
          确认装载
        </button>
      </div>
    </Modal>
  );
}
