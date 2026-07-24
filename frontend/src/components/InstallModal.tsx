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

export function InstallModal({ skill, close }: { skill: Skill; close: () => void }) {
  const navigate = useNavigate();
  const [provider, setProvider] = useState("claude-code");
  const [scope, setScope] = useState("user");
  const [projectPath, setProjectPath] = useState("");
  const [force, setForce] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const submit = async () => {
    if ((skill.risk_level === "high" || skill.risk_level === "critical") && !force) {
      if (!confirm("该技能为高风险，确认强制装载？")) return;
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
        {(skill.risk_level === "high" || skill.risk_level === "critical") && (
          <label className="flex gap-2 text-xs text-amber-300">
            <input
              type="checkbox"
              checked={force}
              onChange={(event) => setForce(event.target.checked)}
            />
            我理解风险并确认强制装载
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
