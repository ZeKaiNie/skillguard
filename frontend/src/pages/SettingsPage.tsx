import { useEffect, useState } from "react";
import { Settings } from "lucide-react";
import { api } from "../api";
import { PageTitle } from "../components/ui";

export function SettingsPage() {
  const [form, setForm] = useState({
    base_url: "",
    model: "",
    api_key: "",
    judge_consensus: 2,
  });
  const [apiKeyChanged, setApiKeyChanged] = useState(false);
  const [saved, setSaved] = useState("");

  useEffect(() => {
    void api
      .settings()
      .then((settings) => setForm(settings))
      .catch(() => undefined);
  }, []);

  const save = async () => {
    const payload: {
      base_url: string;
      model: string;
      judge_consensus: number;
      api_key?: string;
    } = {
      base_url: form.base_url,
      model: form.model,
      judge_consensus: form.judge_consensus,
    };
    // 未编辑 key 时完全不发送，避免把后端返回的打码值保存进去。
    if (apiKeyChanged) payload.api_key = form.api_key;
    await api.saveSettings(payload);
    setSaved("设置已保存");
    setTimeout(() => setSaved(""), 2500);
  };

  return (
    <section>
      <PageTitle
        eyebrow="SYSTEM CONFIGURATION"
        title="设置"
        subtitle="配置用于深度审计与技能生成的 DeepSeek 模型。"
      />
      <div className="panel max-w-3xl p-6">
        <div className="space-y-5">
          <label className="block">
            <span className="mb-2 block text-sm text-slate-300">Base URL</span>
            <input
              className="field"
              value={form.base_url}
              onChange={(event) => setForm({ ...form, base_url: event.target.value })}
              placeholder="https://api.deepseek.com/v1"
            />
          </label>
          <label className="block">
            <span className="mb-2 block text-sm text-slate-300">模型名称</span>
            <input
              className="field"
              value={form.model}
              onChange={(event) => setForm({ ...form, model: event.target.value })}
              placeholder="deepseek-v4-pro"
            />
          </label>
          <label className="block">
            <span className="mb-2 block text-sm text-slate-300">
              行为裁判次数 <span className="text-xs text-slate-600">（1–5，默认 2）</span>
            </span>
            <input
              className="field"
              type="number"
              min={1}
              max={5}
              value={form.judge_consensus}
              onChange={(event) =>
                setForm({ ...form, judge_consensus: Number(event.target.value) || 1 })
              }
            />
          </label>
          <label className="block">
            <span className="mb-2 block text-sm text-slate-300">
              API Key <span className="text-xs text-slate-600">（只有编辑后才会保存）</span>
            </span>
            <input
              className="field"
              type="password"
              value={form.api_key}
              onChange={(event) => {
                setApiKeyChanged(true);
                setForm({ ...form, api_key: event.target.value });
              }}
              placeholder="输入新 API key"
            />
          </label>
          <div className="rounded-xl border border-line bg-slate-950/50 p-4">
            <div className="mb-3 text-xs font-medium text-slate-400">常见预设</div>
            <div className="flex flex-wrap gap-2 text-xs">
              {[
                "DeepSeek · https://api.deepseek.com/v1",
                "Ollama · http://localhost:11434/v1",
                "vLLM · http://localhost:8000/v1",
              ].map((preset) => (
                <button
                  className="rounded-lg border border-line px-2 py-1.5 text-slate-500 hover:border-cyan/50 hover:text-cyan"
                  key={preset}
                  onClick={() => setForm({ ...form, base_url: preset.split(" · ")[1] || "" })}
                >
                  {preset}
                </button>
              ))}
            </div>
          </div>
          <div className="flex items-center gap-4">
            <button className="btn-primary" onClick={() => void save()}>
              <Settings size={16} />
              保存设置
            </button>
            {saved && <span className="text-sm text-emerald-300">{saved}</span>}
          </div>
        </div>
      </div>
    </section>
  );
}
