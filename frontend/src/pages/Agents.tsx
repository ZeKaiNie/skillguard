import { useEffect, useState } from "react";
import { Bot } from "lucide-react";
import { Link } from "react-router-dom";
import { api, type Provider, type Skill } from "../api";
import { PageTitle } from "../components/ui";

const labels: Record<string, string> = {
  "claude-code": "Claude",
  codex: "Codex",
  antigravity: "Antigravity",
  cursor: "Cursor",
  windsurf: "Windsurf",
};

export function Agents() {
  const [providers, setProviders] = useState<Provider[]>([]);
  const [skills, setSkills] = useState<Skill[]>([]);
  const [message, setMessage] = useState("");

  const load = async () => {
    try {
      const [providerList, skillList] = await Promise.all([api.providers(), api.skills()]);
      setProviders(providerList);
      setSkills(skillList);
    } catch (error) {
      setMessage((error as Error).message);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const uninstall = async (skill: Skill, installationId: number) => {
    await api.uninstall(skill.id, installationId);
    await load();
  };

  return (
    <section>
      <PageTitle
        eyebrow="RUNTIME TARGETS"
        title="Agent 装载"
        subtitle="查看各 Agent 的技能目录和当前装载状态。"
      />
      <div className="grid gap-5 xl:grid-cols-2">
        {providers.map((provider) => {
          const installed = skills.flatMap((skill) =>
            (skill.installations || [])
              .filter((item) => item.provider === provider.provider)
              .map((item) => ({ skill, item })),
          );
          return (
            <div className="panel overflow-hidden" key={provider.provider}>
              <div className="flex items-center justify-between border-b border-line p-5">
                <div className="flex items-center gap-3">
                  <div className="rounded-lg bg-cyan/10 p-2 text-cyan">
                    <Bot size={19} />
                  </div>
                  <div>
                    <h2 className="font-semibold text-white">
                      {labels[provider.provider] || provider.provider}
                    </h2>
                    <span className="text-xs text-slate-500">{installed.length} 个技能已装载</span>
                  </div>
                </div>
                <span className="rounded-full bg-emerald-400/10 px-2 py-1 text-xs text-emerald-300">
                  已连接
                </span>
              </div>
              <div className="space-y-3 p-5">
                <div className="text-xs uppercase tracking-wider text-slate-500">检测到的目录</div>
                {provider.paths.length ? (
                  provider.paths.map((path) => (
                    <div
                      className="flex items-center gap-2 rounded-lg bg-slate-950/50 p-3 text-xs"
                      key={path.path}
                    >
                      <span className="h-2 w-2 rounded-full bg-emerald-400" />
                      <span className="text-slate-400">{path.scope}</span>
                      <code className="truncate text-cyan/80">{path.path}</code>
                    </div>
                  ))
                ) : (
                  <div className="rounded-lg border border-dashed border-line p-3 text-xs text-slate-600">
                    尚未检测到目录
                  </div>
                )}
                <div className="pt-2 text-xs uppercase tracking-wider text-slate-500">
                  已装载技能
                </div>
                {installed.length ? (
                  installed.map(({ skill, item }) => (
                    <div
                      className="flex items-center justify-between rounded-lg bg-slate-950/50 p-3 text-sm"
                      key={item.id}
                    >
                      <Link
                        to={`/skills/${skill.id}`}
                        className="truncate text-slate-300 hover:text-cyan"
                      >
                        {skill.name}
                      </Link>
                      <button
                        className="text-xs text-slate-500 hover:text-rose-300"
                        onClick={() => void uninstall(skill, item.id)}
                      >
                        卸载
                      </button>
                    </div>
                  ))
                ) : (
                  <div className="text-xs text-slate-600">暂无技能</div>
                )}
              </div>
            </div>
          );
        })}
      </div>
      {message && <p className="mt-4 text-sm text-rose-300">{message}</p>}
    </section>
  );
}
