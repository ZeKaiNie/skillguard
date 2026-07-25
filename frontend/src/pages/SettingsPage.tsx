import { useEffect, useRef, useState } from "react";
import { Settings } from "lucide-react";
import { api, type SystemStatus } from "../api";
import { PageTitle } from "../components/ui";

export function SettingsPage({
  onStatusChange,
}: {
  onStatusChange: (status: SystemStatus) => void;
}) {
  const [form, setForm] = useState({
    base_url: "",
    model: "",
    api_key: "",
    judge_consensus: 2,
  });
  const [maskedApiKey, setMaskedApiKey] = useState("");
  const apiKeyRef = useRef<HTMLInputElement>(null);
  const [saved, setSaved] = useState("");
  const [error, setError] = useState("");
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState("");

  useEffect(() => {
    void api
      .settings()
      .then((settings) => {
        setForm({
          base_url: settings.base_url,
          model: settings.model,
          api_key: settings.api_key,
          judge_consensus: settings.judge_consensus,
        });
        setMaskedApiKey(settings.api_key);
      })
      .catch(() => undefined);
  }, []);

  const payload = () => {
    const currentApiKey = apiKeyRef.current?.value ?? form.api_key;
    const value: {
      base_url: string;
      model: string;
      judge_consensus: number;
      api_key?: string;
    } = {
      base_url: form.base_url,
      model: form.model,
      judge_consensus: form.judge_consensus,
    };
    if (currentApiKey !== maskedApiKey) value.api_key = currentApiKey;
    return value;
  };

  const save = async () => {
    setError("");
    try {
      const savedSettings = await api.saveSettings(payload());
      setForm((current) => ({
        ...current,
        api_key: savedSettings.api_key,
        base_url: savedSettings.base_url,
        model: savedSettings.model,
        judge_consensus: savedSettings.judge_consensus,
      }));
      setMaskedApiKey(savedSettings.api_key);
      onStatusChange(await api.systemStatus());
      setSaved(
        savedSettings.api_key_configured
          ? "设置已保存，LLM API key 已配置"
          : "设置已保存，但 LLM API key 未配置",
      );
    } catch (caught) {
      setError((caught as Error).message);
    }
    setTimeout(() => setSaved(""), 2500);
  };

  const testConnection = async () => {
    setError("");
    setTestResult("");
    setTesting(true);
    try {
      const result = await api.testSettingsConnection(payload());
      setTestResult(
        result.ok
          ? result.message
          : `${result.message}${result.http_status ? `（HTTP ${result.http_status}）` : ""}`,
      );
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setTesting(false);
    }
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
              API Key <span className="text-xs text-slate-600">（保持掩码则保留现有 key）</span>
            </span>
            <input
              className="field"
              type="password"
              ref={apiKeyRef}
              value={form.api_key}
              onChange={(event) => {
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
            <button className="btn-muted" disabled={testing} onClick={() => void testConnection()}>
              {testing ? "测试中…" : "测试连接"}
            </button>
            {saved && <span className="text-sm text-emerald-300">{saved}</span>}
          </div>
          {testResult && (
            <div
              className={`rounded-lg border p-3 text-sm ${
                testResult === "LLM 连接成功"
                  ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
                  : "border-rose-400/30 bg-rose-400/10 text-rose-300"
              }`}
            >
              {testResult}
            </div>
          )}
          {error && (
            <div className="rounded-lg border border-rose-400/30 bg-rose-400/10 p-3 text-sm text-rose-300">
              {error}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
