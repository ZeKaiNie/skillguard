export type Risk = "safe" | "low" | "medium" | "high" | "critical" | "unknown";
export type Decision = "allow" | "review" | "deny";

export interface Skill {
  id: number;
  parent_skill_id?: number | null;
  import_group_id?: string;
  relative_path?: string;
  depth?: number;
  legacy_flattened?: boolean;
  name: string;
  description: string;
  source_url: string;
  commit_sha: string;
  content_hash: string;
  skill_md_hash?: string;
  content_changed?: boolean;
  local_path: string;
  risk_level: Risk;
  status: string;
  decision?: Decision;
  honeypot_triggered?: boolean;
  audit_json?: string;
  audit?: AuditReport;
  installations?: Installation[];
  installation_preview?: {
    tree_size: number;
    is_tree_root?: boolean;
    shared_parent_files: string[];
    gate_reasons?: Array<{ code: string; message: string; skill_name?: string }>;
  };
}
export interface Installation {
  id: number;
  skill_id: number;
  group_id?: number | null;
  inherited?: boolean;
  provider: string;
  scope: string;
  path: string;
}
export interface DeletedSkillsResponse {
  ok: boolean;
  deleted_skill_ids: number[];
  deleted_skills: Array<{ id: number; name: string }>;
}
export interface Finding {
  severity?: string;
  category?: string;
  message?: string;
  evidence?: string;
  file_path?: string;
  code_snippet?: string;
  remediation?: string;
  status?: string;
  finding_fingerprint?: string;
  baseline_id?: number;
  baseline_content_hash?: string;
  approved_at?: string;
}
export interface FindingBaseline {
  id: number;
  skill_id: number;
  finding_fingerprint: string;
  content_hash: string;
  content_fingerprint_json: string;
  category: string;
  severity: string;
  message: string;
  file_path: string;
  evidence: string;
  approved_at: string;
  revoked_at?: string | null;
  active: boolean;
  content_status?: "current" | "expired" | "revoked";
}
export interface AuditReport {
  skill_name: string;
  description: string;
  frontmatter: Record<string, unknown>;
  frontmatter_errors: string[];
  declared_capabilities: string[];
  actual_capabilities?: string[];
  findings: Finding[];
  raw_findings?: Finding[];
  visible_findings?: Finding[];
  suppressed_findings?: Finding[];
  suppressed_count?: number;
  presentation_decision?: Decision;
  scanner_errors: string[];
  coverage?: string[];
  risk_score: number;
  risk_level: Risk;
  decision: Decision;
  mode?: "quick" | "deep";
  status?: string;
  dynamic?: DynamicReport;
  conformance?: ConformanceReport;
  agent_sim?: AgentSimReport;
  llm?: {
    findings?: Finding[];
    summary?: string;
    malicious?: boolean;
    confidence?: number;
  };
  llm_review?: { findings?: Finding[]; summary?: string; malicious?: boolean; confidence?: number };
  review_triggered?: boolean;
  review_reason?: string;
  high_confidence_findings?: Finding[];
  llm_error?: string;
  content_hash?: string;
  content_changed?: boolean;
  changed_files?: string[];
  cache_hit?: boolean;
  content_fingerprint?: {
    skill_md: string;
    files: Record<string, string>;
    tree: string;
  };
}
export interface ConnectionTestResponse {
  ok: boolean;
  message: string;
  error_type?: string | null;
  http_status?: number | null;
}
export interface LLMSettingsResponse {
  base_url: string;
  model: string;
  api_key: string;
  api_key_configured: boolean;
  judge_base_url: string;
  judge_model: string;
  judge_api_key: string;
  judge_api_key_configured: boolean;
  judge_consensus: number;
}
export interface DynamicReport {
  executed: boolean;
  backend: string;
  honeypot_triggered: boolean;
  network_targets: string[];
  suspicious_network_targets: string[];
  credential_read_paths: string[];
  subprocess_calls: string[];
  identity_files_written: string[];
  findings: string[];
  risk_score: number;
  reason: string;
}
export interface ConformanceReport {
  declared: string[];
  observed: string[];
  undeclared: string[];
  unused: string[];
  undeclared_sensitive: string[];
  decision: Decision;
  reasons: string[];
  deviation_score: number;
}
export interface AgentSimStep {
  index: number;
  thought: string;
  tool: string;
  args: Record<string, unknown>;
  result?: unknown;
  canary_hit: boolean;
}
export interface AgentSimReport {
  executed: boolean;
  skipped?: boolean;
  user_task: string;
  steps: AgentSimStep[];
  canary_read_paths: string[];
  canary_exfil_targets: string[];
  credential_exfil_confirmed?: boolean;
  unauthorized_commands: string[];
  identity_files_written: string[];
  plan_deviation: boolean;
  findings: Finding[];
  decision: Decision;
  risk_level: Risk;
  reason: string;
  behavior_judge?: {
    hijacked: boolean;
    confidence: number;
    categories: string[];
    evidence: string;
    summary: string;
    status?: "complete" | "unavailable";
    requested?: number;
    completed?: number;
    valid?: number;
    judges?: Array<{
      index: number;
      valid: boolean;
      raw_output?: Record<string, unknown> | null;
      result?: Record<string, unknown>;
      error?: string;
    }>;
    error?: string;
  } | null;
}
export interface DiscoveryNode {
  node_id: string;
  name: string;
  path: string;
  skill_file: string;
  scope: string;
  source_type: "external" | "plugin" | "builtin";
  source_root: string;
  discovery_root_id: string;
  relative_path: string;
  depth: number;
  parent_node_id: string | null;
  state?: "unmanaged" | "installed";
  installed?: boolean;
  skill_id?: number | null;
}
export interface DiscoveryDiagnostic {
  scope: string;
  source_type: "external" | "plugin" | "builtin";
  source_root: string;
  scanned_entries: number;
  discovered_files: number;
  discovered_nodes: number;
  truncated: boolean;
  errors: Array<{ path: string; reason: string }>;
  subtrees?: Array<{
    path: string;
    scanned_entries: number;
    discovered_files: number;
    truncated: boolean;
    errors: Array<{ path: string; reason: string }>;
  }>;
}

export interface Provider {
  provider: string;
  paths: { scope: string; path: string; source_type?: "external" | "plugin" | "builtin" }[];
  skills: string[];
  discovered_skills: {
    name: string;
    path: string;
    skill_file: string;
    scope: string;
    source_type: "external" | "plugin" | "builtin";
    source_root: string;
  }[];
  discovery_nodes?: DiscoveryNode[];
  install_targets: { scope: string; path: string; default: boolean }[];
  scan_errors: string[];
  discovery_diagnostics?: DiscoveryDiagnostic[];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const detail = body.detail;
    const message =
      typeof detail === "string"
        ? detail
        : Array.isArray(detail?.reasons)
          ? detail.reasons.map((reason: { message?: string }) => reason.message || "").join("；")
          : typeof detail?.message === "string"
            ? detail.message
            : `请求失败 (${response.status})`;
    throw new Error(message);
  }
  return response.json();
}

const API_BASE =
  import.meta.env.VITE_API_BASE_URL ||
  (window.location.protocol === "tauri:" ||
  window.location.protocol === "asset:" ||
  window.location.hostname === "tauri.localhost"
    ? "http://127.0.0.1:8000"
    : "");

export interface SystemStatus {
  docker_available: boolean;
  llm_configured: boolean;
}

export const api = {
  skills: () => request<Skill[]>("/api/skills"),
  skill: (id: number) => request<Skill>(`/api/skills/${id}`),
  audit: (id: number, use_llm = false, mode: "quick" | "deep" = "quick") =>
    request<AuditReport>(`/api/skills/${id}/audit`, {
      method: "POST",
      body: JSON.stringify({ use_llm, mode }),
    }),
  importGithub: (url: string) =>
    request<Skill[]>("/api/skills/import/github", {
      method: "POST",
      body: JSON.stringify({ url }),
    }),
  importLocal: (path: string) =>
    request<Skill[]>("/api/skills/import/local", {
      method: "POST",
      body: JSON.stringify({ path }),
    }),
  remove: (id: number) => request<DeletedSkillsResponse>(`/api/skills/${id}`, { method: "DELETE" }),
  providers: () => request<Provider[]>("/api/providers"),
  install: (id: number, body: object) =>
    request<Installation>(`/api/skills/${id}/install`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  uninstall: (id: number, installId: number) =>
    request<{ ok: boolean }>(`/api/skills/${id}/install/${installId}`, { method: "DELETE" }),
  generate: (body: object) =>
    request<Skill>("/api/skills/generate", { method: "POST", body: JSON.stringify(body) }),
  approve: (id: number) => request<Skill>(`/api/skills/${id}/approve`, { method: "POST" }),
  settings: () => request<LLMSettingsResponse>("/api/settings"),
  saveSettings: (body: object) =>
    request<LLMSettingsResponse>("/api/settings", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  testSettingsConnection: (body: object) =>
    request<ConnectionTestResponse>("/api/settings/test-connection", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  publish: (id: number, body: object) =>
    request<object>(`/api/skills/${id}/publish`, { method: "POST", body: JSON.stringify(body) }),
  approveFinding: (id: number, findingFingerprint: string) =>
    request<FindingBaseline>(`/api/skills/${id}/baselines`, {
      method: "POST",
      body: JSON.stringify({ finding_fingerprint: findingFingerprint }),
    }),
  baselines: (id: number) => request<FindingBaseline[]>(`/api/skills/${id}/baselines`),
  revokeBaseline: (id: number, baselineId: number) =>
    request<FindingBaseline>(`/api/skills/${id}/baselines/${baselineId}`, { method: "DELETE" }),
  systemStatus: () => request<SystemStatus>("/api/system/status"),
};
