import type { Finding } from "../api";

export function FindingRow({ finding }: { finding: Finding }) {
  const severity = finding.severity || "medium";
  const severityClass =
    severity === "high" || severity === "critical"
      ? "border-rose-400/30 text-rose-300"
      : severity === "medium"
        ? "border-amber-400/30 text-amber-300"
        : "border-sky-400/30 text-sky-300";

  return (
    <div className="rounded-xl border border-line bg-slate-950/30 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded border px-2 py-1 text-[10px] uppercase ${severityClass}`}>
          {severity}
        </span>
        <span className="text-xs text-cyan">{finding.category || finding.status || "scanner"}</span>
        <span className="text-xs text-slate-600">{finding.file_path}</span>
      </div>
      <p className="mt-2 text-sm text-slate-300">{finding.message || finding.evidence}</p>
      {(finding.code_snippet || finding.evidence) && (
        <pre className="mt-3 overflow-auto rounded bg-black/30 p-2 text-xs text-slate-500">
          {finding.code_snippet || finding.evidence}
        </pre>
      )}
      {finding.remediation && (
        <div className="mt-2 text-xs text-emerald-300">建议：{finding.remediation}</div>
      )}
    </div>
  );
}
