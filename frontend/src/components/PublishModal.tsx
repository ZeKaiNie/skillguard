import { useState } from "react";
import { CloudUpload, Loader2 } from "lucide-react";
import type { Skill } from "../api";
import { api } from "../api";
import { Modal } from "./ui";

export function PublishModal({ skill, close }: { skill: Skill; close: () => void }) {
  const [repoUrl, setRepoUrl] = useState("");
  const [subdir, setSubdir] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const submit = async () => {
    setBusy(true);
    try {
      await api.publish(skill.id, { repo_url: repoUrl, subdir: subdir || undefined });
      setMessage("已提交到 GitHub");
      setTimeout(close, 1000);
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`发布「${skill.name}」到 GitHub`} close={close}>
      <div className="space-y-3">
        <input
          className="field"
          placeholder="https://github.com/owner/skills-repo.git"
          value={repoUrl}
          onChange={(event) => setRepoUrl(event.target.value)}
        />
        <input
          className="field"
          placeholder="可选子目录，例如 skills/my-skill"
          value={subdir}
          onChange={(event) => setSubdir(event.target.value)}
        />
        {message && <p className="text-xs text-emerald-300">{message}</p>}
        <button
          className="btn-primary w-full justify-center"
          disabled={!repoUrl || busy}
          onClick={submit}
        >
          {busy ? <Loader2 className="animate-spin" size={16} /> : <CloudUpload size={16} />}
          提交并推送
        </button>
      </div>
    </Modal>
  );
}
