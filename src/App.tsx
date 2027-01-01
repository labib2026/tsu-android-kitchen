import React, { useEffect, useState } from "react";
import { getVersion } from "@tauri-apps/api/app";
import { FolderKanban, Layers, Cpu, GitCompare, Scissors, Terminal, ShieldCheck, FileSliders, RefreshCw, PackagePlus, FileArchive, HardDrive, ShieldPlus, Network, Activity } from "lucide-react";
import pkg from "../package.json";
import { api } from "./api";
import type { LogLine, ProjectSummary, ToolManifest } from "./types";
import { ProjectsTab } from "./components/ProjectsTab";
import { PartitionsTab } from "./components/PartitionsTab";
import { SuperTab } from "./components/SuperTab";
import { PropsTab } from "./components/PropsTab";
import { BootLabTab } from "./components/BootLabTab";
import { DiffTab } from "./components/DiffTab";
import { DebloatTab } from "./components/DebloatTab";
import { ApkLabTab } from "./components/ApkLabTab";
import { BuildZipTab } from "./components/BuildZipTab";
import { MagiskTab } from "./components/MagiskTab";
import { VisualTreeTab } from "./components/VisualTreeTab";
import { PortHealthTab } from "./components/PortHealthTab";
import { ToolsLogTab } from "./components/ToolsLogTab";
import { McpAuditDrawer, McpAuditToggleButton } from "./components/McpAuditDrawer";

type TabId = "projects" | "partitions" | "super" | "props" | "apklab" | "boot" | "diff" | "tree" | "health" | "debloat" | "magisk" | "zip" | "tools";

export default function App() {
  const [tab, setTab] = useState<TabId>("projects");
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [activeSlug, setActiveSlug] = useState<string | null>(null);
  const [manifest, setManifest] = useState<ToolManifest | null>(null);
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [appVersion, setAppVersion] = useState<string>(pkg.version);
  const [mcpDrawerOpen, setMcpDrawerOpen] = useState(false);
  const [mcpAuditCount, setMcpAuditCount] = useState(0);

  const pushLog = (stream: string, line: string) => {
    setLogs((prev) => [
      ...prev.slice(-499),
      { stream, line, timestamp: new Date().toISOString() },
    ]);
  };

  const refreshProjects = async () => {
    try {
      const list = await api.listProjects();
      setProjects(list);
      if (!activeSlug && list.length > 0) setActiveSlug(list[0].slug);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  const refreshManifest = async () => {
    try {
      const m = await api.getToolManifest();
      setManifest(m);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  useEffect(() => {
    refreshProjects();
    refreshManifest();
    getVersion().then((v) => setAppVersion(v)).catch(() => {});
    let unlisten: (() => void) | undefined;
    api.onLog((line) => {
      setLogs((prev) => [...prev.slice(-499), line]);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const navItems: Array<{ id: TabId; label: string; icon: React.ReactNode }> = [
    { id: "projects", label: "Projects & Source", icon: <FolderKanban className="w-4 h-4" /> },
    { id: "partitions", label: "Partitions & Meta", icon: <Layers className="w-4 h-4" /> },
    { id: "super", label: "Super (Dynamic)", icon: <HardDrive className="w-4 h-4" /> },
    { id: "props", label: "Props (build.prop)", icon: <FileSliders className="w-4 h-4" /> },
    { id: "apklab", label: "APK Lab", icon: <FileArchive className="w-4 h-4" /> },
    { id: "boot", label: "Boot Lab", icon: <Cpu className="w-4 h-4" /> },
    { id: "diff", label: "Compare / Diff", icon: <GitCompare className="w-4 h-4" /> },
    { id: "tree", label: "Visual Tree", icon: <Network className="w-4 h-4" /> },
    { id: "health", label: "Port Health & Logs", icon: <Activity className="w-4 h-4" /> },
    { id: "debloat", label: "Scripts / Debloat", icon: <Scissors className="w-4 h-4" /> },
    { id: "magisk", label: "Magisk Module", icon: <ShieldPlus className="w-4 h-4" /> },
    { id: "zip", label: "Build Zip", icon: <PackagePlus className="w-4 h-4" /> },
    { id: "tools", label: "Tools & Live Log", icon: <Terminal className="w-4 h-4" /> },
  ];

  const lastLog = logs[logs.length - 1];
  const activeProject = projects.find((p) => p.slug === activeSlug) ?? null;

  return (
    <div className="h-screen w-screen bg-[#0b0f14] text-slate-200 flex flex-col overflow-hidden">
      {/* Header bar */}
      <header className="h-12 shrink-0 bg-[#11161d] border-b border-[#263241] px-3 grid grid-cols-[1fr_auto_1fr] items-center gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-6 h-6 shrink-0 rounded bg-emerald-600/20 border border-emerald-500/60 flex items-center justify-center font-mono font-bold text-xs text-emerald-400">
            T
          </div>
          <span className="text-sm font-semibold tracking-tight text-slate-100 whitespace-nowrap">TSU Android Kitchen</span>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/70 text-emerald-300 whitespace-nowrap">
            v{appVersion}
          </span>
          <span className="hidden lg:inline-block text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241] text-slate-400 whitespace-nowrap">
            Native Rust · No WSL · No Python
          </span>
        </div>

        {/* Center Hero Active Project Indicator */}
        <div className="flex items-center justify-center min-w-0">
          <div className="px-3.5 py-1 rounded-md bg-[#18202a] border border-[#263241] shadow-sm flex items-center gap-2.5 max-w-[460px]">
            <span
              className={`w-2 h-2 rounded-full shrink-0 ${
                activeProject ? "bg-emerald-400" : "bg-slate-600"
              }`}
            />
            {activeProject ? (
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 shrink-0 hidden xl:inline">
                  Active Project
                </span>
                <span className="text-[15px] font-semibold tracking-tight text-slate-50 truncate leading-none">
                  {activeProject.name || activeProject.slug}
                </span>
                <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-[#0b0f14] border border-[#263241] text-emerald-300 shrink-0 leading-none">
                  {activeProject.slug}
                </span>
              </div>
            ) : (
              <span className="text-sm font-medium text-slate-400 leading-none">
                No Project Selected
              </span>
            )}
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 text-[11px]">
          <button
            onClick={() => {
              refreshProjects();
              refreshManifest();
            }}
            title="Refresh projects & tool manifest"
            className="p-1.5 rounded border border-[#263241] bg-[#18202a] hover:bg-[#222d3b] text-slate-300 hover:text-slate-100 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={() => setTab("tools")}
            className={`px-2 py-0.5 rounded border font-mono inline-flex items-center gap-1 whitespace-nowrap ${
              manifest && manifest.summary.required_failed === 0
                ? "bg-emerald-950/60 border-emerald-800 text-emerald-300"
                : "bg-amber-950/60 border-amber-800 text-amber-300"
            }`}
          >
            <ShieldCheck className="w-3 h-3" />
            {manifest ? `${manifest.summary.ok_count}/${manifest.summary.total_entries} bins` : "loading…"}
          </button>
          <McpAuditToggleButton
            open={mcpDrawerOpen}
            count={mcpAuditCount}
            onToggle={() => setMcpDrawerOpen((v) => !v)}
          />
        </div>
      </header>

      <div className="flex-1 flex min-h-0">
        {/* Sidebar */}
        <aside className="w-48 shrink-0 bg-[#11161d] border-r border-[#263241] p-2 flex flex-col gap-1">
          {navItems.map((n) => (
            <button
              key={n.id}
              onClick={() => setTab(n.id)}
              className={`w-full flex items-center gap-2 px-2.5 py-2 rounded text-xs font-medium transition-colors ${
                tab === n.id
                  ? "bg-emerald-600/20 text-emerald-300 border border-emerald-600/50"
                  : "text-slate-400 hover:text-slate-100 hover:bg-[#18202a] border border-transparent"
              }`}
            >
              {n.icon}
              {n.label}
            </button>
          ))}
          <div className="mt-auto p-2 rounded bg-[#0b0f14] border border-[#263241] text-[10px] font-mono text-slate-400 space-y-1">
            <div className="text-slate-300 font-sans font-semibold">Safety Locks</div>
            <div>stock/: read-only</div>
            <div>Backup root: read-only</div>
            <div>adb/fastboot: disabled</div>
          </div>
        </aside>

        {/* Main Panel */}
        <main className="flex-1 p-3 min-w-0 min-h-0 overflow-hidden">
          {tab === "projects" && (
            <ProjectsTab
              projects={projects}
              activeSlug={activeSlug}
              onSelect={setActiveSlug}
              onRefreshProjects={refreshProjects}
              pushLog={pushLog}
            />
          )}
          {tab === "partitions" && <PartitionsTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "super" && <SuperTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "props" && <PropsTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "apklab" && <ApkLabTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "boot" && <BootLabTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "diff" && <DiffTab activeSlug={activeSlug} projects={projects} pushLog={pushLog} />}
          {tab === "tree" && <VisualTreeTab pushLog={pushLog} />}
          {tab === "health" && <PortHealthTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "debloat" && <DebloatTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "magisk" && <MagiskTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "zip" && <BuildZipTab activeSlug={activeSlug} pushLog={pushLog} />}
          {tab === "tools" && (
            <ToolsLogTab
              manifest={manifest}
              logs={logs}
              onRefreshManifest={refreshManifest}
              onClearLogs={() => setLogs([])}
              onCancelJob={() => api.cancelActiveJob().catch(() => {})}
            />
          )}
        </main>
      </div>

      {/* Collapsible MCP Activity & Audit Log Drawer */}
      <McpAuditDrawer
        open={mcpDrawerOpen}
        onToggle={() => setMcpDrawerOpen((v) => !v)}
        onCountChange={setMcpAuditCount}
      />

      {/* Compact status/log footer */}
      <footer className="h-7 shrink-0 bg-[#11161d] border-t border-[#263241] px-3 flex items-center justify-between text-[11px] font-mono">
        <div className="truncate text-slate-400">
          {lastLog ? `[${lastLog.stream}] ${lastLog.line}` : `Ready — TSU Android Kitchen v${appVersion}`}
        </div>
        <div className="flex items-center gap-3 shrink-0 ml-2">
          <span className="text-slate-500">v{appVersion}</span>
          <button
            onClick={() => setMcpDrawerOpen((v) => !v)}
            className="text-emerald-400/90 hover:text-emerald-300"
          >
            MCP Audit ({mcpAuditCount})
          </button>
          <button
            onClick={() => setTab("tools")}
            className="text-slate-500 hover:text-slate-200"
          >
            {logs.length} lines
          </button>
        </div>
      </footer>
    </div>
  );
}
