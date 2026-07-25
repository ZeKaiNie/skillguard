import {
  Activity,
  Bot,
  CircleAlert,
  LayoutDashboard,
  Settings,
  Shield,
  WandSparkles,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, NavLink, Route, Routes } from "react-router-dom";
import { api, type SystemStatus } from "./api";
import { Agents } from "./pages/Agents";
import { Dashboard } from "./pages/Dashboard";
import { Generate } from "./pages/Generate";
import { SettingsPage } from "./pages/SettingsPage";
import { SkillDetail } from "./pages/SkillDetail";

const links = [
  { to: "/", label: "技能库", icon: LayoutDashboard },
  { to: "/agents", label: "Agent 装载", icon: Bot },
  { to: "/generate", label: "生成技能", icon: WandSparkles },
  { to: "/settings", label: "设置", icon: Settings },
];

/** 页面骨架只负责导航，具体业务代码放在 pages 和 components 中。 */
function Layout() {
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);

  useEffect(() => {
    void api
      .systemStatus()
      .then(setSystemStatus)
      .catch(() => setSystemStatus(null));
  }, []);

  return (
    <div className="min-h-screen bg-[radial-gradient(circle_at_80%_0%,#103047_0,transparent_30%),#07111f]">
      <aside className="fixed inset-y-0 left-0 hidden w-64 border-r border-line bg-ink/90 px-5 py-6 md:block">
        <Link to="/" className="mb-12 flex items-center gap-3">
          <div className="rounded-xl bg-cyan/15 p-2 text-cyan">
            <Shield />
          </div>
          <div>
            <div className="font-bold tracking-wide">SkillGuard</div>
            <div className="text-[10px] uppercase tracking-[.25em] text-slate-500">
              Security Console
            </div>
          </div>
        </Link>
        <nav className="space-y-2">
          {links.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-xl px-3 py-3 text-sm transition ${isActive ? "bg-cyan/10 text-cyan" : "text-slate-400 hover:bg-white/5 hover:text-white"}`
              }
            >
              <Icon size={18} />
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="absolute bottom-6 left-5 right-5 rounded-xl border border-line bg-slate-900/50 p-3 text-xs text-slate-500">
          <div className="mb-2 flex items-center gap-2 text-emerald-300">
            <Activity size={14} />
            本地审计引擎在线
          </div>
          静态多层 · 可解释决策
        </div>
      </aside>
      <main className="md:pl-64">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-line bg-ink/80 px-5 backdrop-blur md:px-8">
          <div className="flex items-center gap-3 md:hidden">
            <Shield className="text-cyan" />
            <b>SkillGuard</b>
          </div>
          <div className="hidden text-sm text-slate-500 md:block">
            Agent Skills / <span className="text-slate-300">安全控制台</span>
          </div>
          <div className="flex items-center gap-3 text-xs text-slate-500">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            本地模式
            {systemStatus && (
              <>
                <span
                  className={`rounded-full border px-2 py-1 ${
                    systemStatus.docker_available
                      ? "border-emerald-400/30 text-emerald-300"
                      : "border-amber-400/30 text-amber-300"
                  }`}
                >
                  Docker {systemStatus.docker_available ? "可用" : "不可用"}
                </span>
                <span
                  className={`rounded-full border px-2 py-1 ${
                    systemStatus.llm_configured
                      ? "border-emerald-400/30 text-emerald-300"
                      : "border-slate-400/30 text-slate-500"
                  }`}
                >
                  LLM {systemStatus.llm_configured ? "已配置" : "未配置"}
                </span>
              </>
            )}
            {!systemStatus && <CircleAlert size={14} className="text-amber-300" />}
          </div>
        </header>
        <div className="p-5 md:p-8">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/skills/:id" element={<SkillDetail />} />
            <Route path="/agents" element={<Agents />} />
            <Route path="/generate" element={<Generate />} />
            <Route path="/settings" element={<SettingsPage onStatusChange={setSystemStatus} />} />
          </Routes>
        </div>
      </main>
    </div>
  );
}

export default function App() {
  return <Layout />;
}
