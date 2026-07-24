import { useState } from "react";
import { CheckCircle2, FilePlus2, Loader2, Trash2, WandSparkles } from "lucide-react";
import { api, type Skill } from "../api";
import { PageTitle, RiskBadge } from "../components/ui";

export function Generate() {
  const [tab, setTab] = useState<"description" | "conversation">("description");
  const [text, setText] = useState("");
  const [draft, setDraft] = useState<Skill | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const generate = async () => {
    setBusy(true);
    try {
      setDraft(
        await api.generate(tab === "description" ? { description: text } : { conversation: text }),
      );
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <PageTitle
        eyebrow="SKILL FORGE"
        title="生成技能"
        subtitle="从需求描述或对话经验中提炼可复用的 Agent Skill。"
      />
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="panel p-5">
          <div className="mb-5 flex gap-1 rounded-lg bg-slate-950 p-1">
            <TabButton active={tab === "description"} onClick={() => setTab("description")}>
              描述需求
            </TabButton>
            <TabButton active={tab === "conversation"} onClick={() => setTab("conversation")}>
              粘贴对话历史
            </TabButton>
          </div>
          <textarea
            className="field min-h-[290px] resize-y"
            placeholder={
              tab === "description"
                ? "例如：创建一个帮助团队审查 Python 依赖漏洞的技能…"
                : "粘贴一段完整的 Agent 对话历史…"
            }
            value={text}
            onChange={(event) => setText(event.target.value)}
          />
          <button
            className="btn-primary mt-4 w-full justify-center"
            disabled={!text || busy}
            onClick={() => void generate()}
          >
            {busy ? <Loader2 className="animate-spin" size={16} /> : <WandSparkles size={16} />}
            生成草稿
          </button>
          {message && <p className="mt-3 text-xs text-rose-300">{message}</p>}
        </div>
        <div className="panel p-5">
          <h2 className="mb-4 font-semibold text-white">草稿预览</h2>
          {draft ? (
            <DraftPreview draft={draft} clear={() => setDraft(null)} setMessage={setMessage} />
          ) : (
            <div className="flex h-[390px] flex-col items-center justify-center text-center text-slate-600">
              <FilePlus2 size={40} className="mb-3" />
              <p className="text-sm">生成后的 SKILL.md 草稿和审计报告会显示在这里</p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: string;
}) {
  return (
    <button
      className={`flex-1 rounded px-3 py-2 text-sm ${active ? "bg-cyan text-slate-950" : "text-slate-500"}`}
      onClick={onClick}
    >
      {children}
    </button>
  );
}
function DraftPreview({
  draft,
  clear,
  setMessage,
}: {
  draft: Skill;
  clear: () => void;
  setMessage: (value: string) => void;
}) {
  return (
    <>
      <div className="mb-3 flex items-center justify-between">
        <span className="text-sm text-cyan">{draft.name}</span>
        <RiskBadge risk={draft.risk_level} />
      </div>
      <pre className="max-h-[350px] overflow-auto rounded-lg bg-slate-950 p-4 text-xs leading-6 text-slate-300">
        {draft.description}
      </pre>
      <div className="mt-4 rounded-lg bg-slate-950/50 p-3 text-xs text-slate-400">
        自动审计：
        <RiskBadge risk={draft.risk_level} /> · {draft.audit?.decision || "待判定"}
      </div>
      <div className="mt-4 flex gap-2">
        <button
          className="btn-primary flex-1 justify-center"
          onClick={() => void api.approve(draft.id).then(() => setMessage("已确认入库"))}
        >
          <CheckCircle2 size={16} />
          确认入库
        </button>
        <button className="btn-muted" onClick={() => void api.remove(draft.id).then(clear)}>
          <Trash2 size={16} />
          放弃
        </button>
      </div>
    </>
  );
}
