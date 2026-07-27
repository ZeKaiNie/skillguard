import { useEffect, useState } from "react";
import { Bot } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { api, type DiscoveryNode, type Provider, type Skill } from "../api";
import { PageTitle } from "../components/ui";

const labels: Record<string, string> = {
  "claude-code": "Claude",
  codex: "Codex",
  antigravity: "Antigravity",
  cursor: "Cursor",
  windsurf: "Windsurf",
};

export function Agents() {
  const navigate = useNavigate();
  const [providers, setProviders] = useState<Provider[]>([]);
  const [skills, setSkills] = useState<Skill[]>([]);
  const [message, setMessage] = useState("");
  const [importingPath, setImportingPath] = useState<string | null>(null);
  const [collapsedNodes, setCollapsedNodes] = useState<Set<string>>(new Set());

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

  const importDiscovered = async (path: string) => {
    setImportingPath(path);
    setMessage("");
    try {
      const imported = await api.importLocal(path);
      await load();
      if (imported[0]) {
        navigate(`/skills/${imported[0].id}`);
      }
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setImportingPath(null);
    }
  };

  const sourceLabel = (sourceType: "external" | "plugin" | "builtin") => {
    if (sourceType === "builtin") return "内置技能";
    if (sourceType === "plugin") return "插件技能";
    return "外部技能";
  };

  const toggleNode = (nodeId: string) => {
    setCollapsedNodes((current) => {
      const next = new Set(current);
      if (next.has(nodeId)) next.delete(nodeId);
      else next.add(nodeId);
      return next;
    });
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
          const discovered = (provider.discovery_nodes ||
            provider.discovered_skills.map((item) => ({
              ...item,
              node_id: item.path,
              discovery_root_id: item.source_root,
              relative_path: item.path,
              depth: 0,
              parent_node_id: null,
            }))) as DiscoveryNode[];
          const childrenByParent = new Map<string | null, DiscoveryNode[]>();
          discovered.forEach((item) => {
            const children = childrenByParent.get(item.parent_node_id) || [];
            children.push(item);
            childrenByParent.set(item.parent_node_id, children);
          });
          childrenByParent.forEach((items) =>
            items.sort((left, right) => left.relative_path.localeCompare(right.relative_path)),
          );
          const descendantCount = (nodeId: string): number =>
            (childrenByParent.get(nodeId) || []).reduce(
              (total, child) => total + 1 + descendantCount(child.node_id),
              0,
            );
          const renderDiscoveredNode = (item: DiscoveryNode): JSX.Element => {
            const children = childrenByParent.get(item.node_id) || [];
            const collapsed = collapsedNodes.has(item.node_id);
            const nestedCount = descendantCount(item.node_id);
            const state = item.state || "unmanaged";
            const stateLabel = state === "installed" ? "已装载" : "未审计";
            return (
              <div
                key={item.node_id}
                className={item.depth ? "ml-5 border-l border-line pl-3" : ""}
              >
                <div className="rounded-lg border border-amber-400/20 bg-amber-400/5 p-3">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 items-start gap-2">
                      {children.length ? (
                        <button
                          className="mt-0.5 shrink-0 text-xs text-slate-400 hover:text-white"
                          onClick={() => toggleNode(item.node_id)}
                          aria-label={collapsed ? "展开子技能" : "折叠子技能"}
                        >
                          {collapsed ? "▶" : "▼"}
                        </button>
                      ) : (
                        <span className="w-3 shrink-0" />
                      )}
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2 text-sm text-slate-300">
                          <span className="truncate">{item.name}</span>
                          {children.length ? (
                            <span className="shrink-0 rounded-full bg-cyan/10 px-2 py-1 text-xs text-cyan-200">
                              含 {nestedCount} 个子技能
                            </span>
                          ) : null}
                          <span className="shrink-0 rounded-full bg-amber-400/15 px-2 py-1 text-xs text-amber-200">
                            {sourceLabel(item.source_type)}
                          </span>
                          <span
                            className={
                              state === "installed"
                                ? "shrink-0 rounded-full bg-emerald-400/15 px-2 py-1 text-xs text-emerald-200"
                                : "shrink-0 rounded-full bg-amber-400/15 px-2 py-1 text-xs text-amber-200"
                            }
                          >
                            {stateLabel}
                          </span>
                        </div>
                        <code className="mt-1 block truncate text-xs text-slate-500">
                          {item.path}
                        </code>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      {nestedCount > 0 ? (
                        <span className="text-xs text-amber-300/70">
                          将产生 {nestedCount + 1} 个审计对象
                        </span>
                      ) : null}
                      {state !== "installed" ? (
                        <button
                          className="text-xs text-cyan hover:text-white disabled:text-slate-600"
                          onClick={() => void importDiscovered(item.path)}
                          disabled={importingPath === item.path}
                        >
                          {importingPath === item.path ? "导入中…" : "导入并审计"}
                        </button>
                      ) : (
                        <span className="text-xs text-emerald-300/80">当前已装载</span>
                      )}
                    </div>
                  </div>
                </div>
                {!collapsed && children.length ? (
                  <div className="mt-2 space-y-2">{children.map(renderDiscoveredNode)}</div>
                ) : null}
              </div>
            );
          };
          const discoveredIds = new Set(discovered.map((item) => item.node_id));
          const discoveredRoots = discovered
            .filter(
              (item) => item.parent_node_id === null || !discoveredIds.has(item.parent_node_id),
            )
            .sort((left, right) => left.relative_path.localeCompare(right.relative_path));
          const defaultTargets = (provider.install_targets || []).filter((item) => item.default);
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
                    <span className="text-xs text-slate-500">
                      {installed.length} 个技能已装载 · {discovered.length} 个目录发现
                    </span>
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
                      <span className="text-slate-400">
                        {path.scope} ·{" "}
                        {path.source_type === "builtin"
                          ? "内置"
                          : path.source_type === "plugin"
                            ? "插件"
                            : "外部"}
                      </span>
                      <code className="truncate text-cyan/80">{path.path}</code>
                    </div>
                  ))
                ) : (
                  <div className="rounded-lg border border-dashed border-line p-3 text-xs text-slate-600">
                    尚未检测到目录
                  </div>
                )}
                <div className="pt-2 text-xs uppercase tracking-wider text-slate-500">
                  默认安装目标
                </div>
                {defaultTargets.length ? (
                  defaultTargets.map((target) => (
                    <div
                      className="rounded-lg border border-cyan/20 bg-cyan/5 p-3 text-xs"
                      key={`${target.scope}-${target.path}`}
                    >
                      <span className="mr-2 text-slate-400">{target.scope}</span>
                      <code className="text-cyan/80">{target.path}</code>
                    </div>
                  ))
                ) : (
                  <div className="text-xs text-slate-600">暂无默认安装目标</div>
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
                <div className="pt-2 text-xs uppercase tracking-wider text-slate-500">
                  目录中发现的技能
                </div>
                <p className="text-xs text-amber-300/80">
                  以下技能来自 Agent 目录，未经 SkillGuard 审计；导入后才会进入技能库。
                </p>
                {discoveredRoots.length ? (
                  <div className="space-y-2">{discoveredRoots.map(renderDiscoveredNode)}</div>
                ) : (
                  <div className="text-xs text-slate-600">暂无外部发现技能</div>
                )}
                {provider.scan_errors?.length ? (
                  <details className="rounded-lg border border-amber-400/20 bg-amber-400/5 p-3 text-xs text-amber-200">
                    <summary className="cursor-pointer">
                      发现扫描存在 {provider.scan_errors.length} 个问题，结果可能不完整
                    </summary>
                    <div className="mt-2 space-y-2 text-amber-100/80">
                      {(provider.discovery_diagnostics || []).flatMap((diagnostic) =>
                        diagnostic.errors.map((error) => (
                          <div key={`${diagnostic.source_root}-${error.path}-${error.reason}`}>
                            <div>
                              <strong>
                                {diagnostic.truncated
                                  ? "该目录内容过多，结果不完整："
                                  : "扫描失败："}
                              </strong>{" "}
                              <code>{error.path}</code>
                            </div>
                            <div>{error.reason}</div>
                          </div>
                        )),
                      )}
                      {!provider.discovery_diagnostics?.some(
                        (diagnostic) => diagnostic.errors.length,
                      ) ? (
                        <div>{provider.scan_errors.join("；")}</div>
                      ) : null}
                    </div>
                  </details>
                ) : null}
              </div>
            </div>
          );
        })}
      </div>
      {message && <p className="mt-4 text-sm text-rose-300">{message}</p>}
    </section>
  );
}
