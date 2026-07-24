import type { LucideIcon } from "lucide-react";

const colors = {
  cyan: "bg-cyan/10 text-cyan",
  emerald: "bg-emerald-400/10 text-emerald-300",
  amber: "bg-amber-400/10 text-amber-300",
  rose: "bg-rose-400/10 text-rose-300",
};

export function Stat({
  icon: Icon,
  label,
  value,
  accent,
}: {
  icon: LucideIcon;
  label: string;
  value: number;
  accent: keyof typeof colors;
}) {
  return (
    <div className="panel p-4">
      <div className={`mb-4 flex h-9 w-9 items-center justify-center rounded-lg ${colors[accent]}`}>
        <Icon size={18} />
      </div>
      <div className="text-2xl font-bold text-white">{value}</div>
      <div className="mt-1 text-xs text-slate-500">{label}</div>
    </div>
  );
}
