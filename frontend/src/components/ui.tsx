import type { ReactNode } from "react";
import { XCircle } from "lucide-react";
import type { Risk } from "../api";

export const riskLabels: Record<Risk, string> = {
  safe: "安全",
  low: "低风险",
  medium: "中风险",
  high: "高风险",
  critical: "严重",
  unknown: "未审计",
};

const riskClasses: Record<Risk, string> = {
  safe: "bg-emerald-400/15 text-emerald-300 border-emerald-400/30",
  low: "bg-sky-400/15 text-sky-300 border-sky-400/30",
  medium: "bg-amber-400/15 text-amber-300 border-amber-400/30",
  high: "bg-orange-400/15 text-orange-300 border-orange-400/30",
  critical: "bg-rose-400/15 text-rose-300 border-rose-400/30",
  unknown: "bg-slate-400/15 text-slate-400 border-slate-400/30",
};

/** 风险徽章：统一显示风险等级和颜色。 */
export function RiskBadge({ risk }: { risk: Risk }) {
  return (
    <span
      className={`rounded-full border px-2 py-1 text-xs ${
        riskClasses[risk] || riskClasses.unknown
      }`}
    >
      {riskLabels[risk] || risk}
    </span>
  );
}

/** 审计决策使用简短的英文枚举，便于和后端结果对应。 */
export function Decision({ value }: { value?: string }) {
  const colors: Record<string, string> = {
    allow: "text-emerald-300",
    review: "text-amber-300",
    deny: "text-rose-300",
  };
  return (
    <span className={`font-mono text-xs uppercase ${colors[value || ""] || "text-slate-500"}`}>
      {value || "—"}
    </span>
  );
}

/** 通用弹窗，点击遮罩即可关闭。 */
export function Modal({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
      onClick={close}
    >
      <div className="panel w-full max-w-lg p-6" onClick={(event) => event.stopPropagation()}>
        <div className="mb-5 flex items-center justify-between">
          <h2 className="text-lg font-semibold">{title}</h2>
          <button onClick={close} aria-label="关闭">
            <XCircle className="text-slate-500 hover:text-white" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function PageTitle({
  eyebrow,
  title,
  subtitle,
}: {
  eyebrow: string;
  title: string;
  subtitle: string;
}) {
  return (
    <div className="mb-7">
      <div className="mb-2 text-xs tracking-[.2em] text-cyan">{eyebrow}</div>
      <h1 className="text-3xl font-bold text-white">{title}</h1>
      <p className="mt-2 text-sm text-slate-500">{subtitle}</p>
    </div>
  );
}
