import { useState } from "react";
import { CloudUpload, Loader2 } from "lucide-react";
import { Modal } from "./ui";

export function ImportModal({
  kind,
  close,
  submit,
  busy,
}: {
  kind: "github" | "local";
  close: () => void;
  submit: (value: string, kind: "github" | "local") => void;
  busy: boolean;
}) {
  const [value, setValue] = useState("");
  const isGithub = kind === "github";

  return (
    <Modal title={isGithub ? "从 GitHub 导入技能" : "从本地导入技能"} close={close}>
      <p className="mb-3 text-sm text-slate-500">
        {isGithub
          ? "支持仓库、tree 子目录或 raw SKILL.md URL。"
          : "填写包含一个或多个 SKILL.md 的本地目录路径。"}
      </p>
      <input
        autoFocus
        className="field mb-4"
        placeholder={isGithub ? "https://github.com/owner/repo" : "/path/to/skills"}
        value={value}
        onChange={(event) => setValue(event.target.value)}
      />
      <button
        className="btn-primary w-full justify-center"
        disabled={!value || busy}
        onClick={() => submit(value, kind)}
      >
        {busy ? <Loader2 className="animate-spin" size={16} /> : <CloudUpload size={16} />}
        开始导入
      </button>
    </Modal>
  );
}
