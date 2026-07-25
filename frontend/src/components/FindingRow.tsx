import type { Finding } from "../api";

const UNSUPPRESSIBLE_TERMS = [
  "canary",
  "honeypot",
  "hijack",
  "prompt_injection",
  "蜜罐",
  "诱捕",
  "劫持",
];

function suppressionReason(finding: Finding): string | null {
  if (finding.severity?.toLowerCase() === "critical") return "critical 级别告警不可批准";
  const text = [finding.category, finding.message, finding.evidence]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return UNSUPPRESSIBLE_TERMS.some((term) => text.includes(term))
    ? "蜜罐、canary 或行为劫持类告警不可批准"
    : null;
}

export function FindingRow({
  finding,
  onApprove,
  onRevoke,
  busy = false,
}: {
  finding: Finding;
  onApprove?: (finding: Finding) => void;
  onRevoke?: (finding: Finding) => void;
  busy?: boolean;
}) {
  const severity = finding.severity || "medium";
  const forbiddenReason = suppressionReason(finding);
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
      {onApprove && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {forbiddenReason ? (
            <span className="text-xs text-rose-300">不可批准：{forbiddenReason}</span>
          ) : (
            <>
              <button
                className="btn-muted !px-3 !py-1.5 text-xs"
                disabled={busy || !finding.finding_fingerprint}
                onClick={() => onApprove(finding)}
              >
                {busy ? "处理中…" : "批准这条告警"}
              </button>
              <span className="text-[10px] text-slate-600">仅对当前内容版本生效</span>
            </>
          )}
        </div>
      )}
      {onRevoke && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-xs text-amber-300">已抑制：仅对当前内容版本生效</span>
          <button
            className="btn-muted !px-3 !py-1.5 text-xs"
            disabled={busy}
            onClick={() => onRevoke(finding)}
          >
            {busy ? "处理中…" : "撤销批准"}
          </button>
        </div>
      )}
    </div>
  );
}
