import React, { useState } from "react";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Box,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  FileCode2,
  FileText,
  FolderOpen,
  Info,
  PackageOpen,
  Play,
  Search,
  ShieldAlert,
  SkipForward,
  Upload,
} from "lucide-react";
import { api, fmtBytes } from "../api";
import type {
  ApexExtractResult,
  ApexScanReport,
  BootLogAnalysisReport,
  ElfAuditReport,
  HealthSeverity,
  PortHealthReport,
} from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

type SubView = "health" | "apex" | "elf" | "logs";
type LogFilter = "all" | "avc" | "linker" | "runtime" | "boot";
type ElfFilter = "all" | "missing_so" | "abi_mismatch" | "vndk_boundary";

export function PortHealthTab({ activeSlug, pushLog }: Props) {
  const [view, setView] = useState<SubView>("health");

  // Port Health state
  const [healthBusy, setHealthBusy] = useState(false);
  const [healthReport, setHealthReport] = useState<PortHealthReport | null>(null);
  const [healthErr, setHealthErr] = useState<string | null>(null);
  const [sevFilter, setSevFilter] = useState<"ALL" | HealthSeverity>("ALL");
  const [expandedCheckId, setExpandedCheckId] = useState<string | null>(null);

  // APEX / .capex Inspector state
  const [apexBusy, setApexBusy] = useState(false);
  const [apexReport, setApexReport] = useState<ApexScanReport | null>(null);
  const [apexErr, setApexErr] = useState<string | null>(null);
  const [apexQuery, setApexQuery] = useState("");
  const [apexExtracting, setApexExtracting] = useState<string | null>(null);
  const [apexExtractRes, setApexExtractRes] = useState<ApexExtractResult | null>(null);

  // ELF / VNDK Auditor state
  const [elfBusy, setElfBusy] = useState(false);
  const [elfReport, setElfReport] = useState<ElfAuditReport | null>(null);
  const [elfErr, setElfErr] = useState<string | null>(null);
  const [elfFilter, setElfFilter] = useState<ElfFilter>("all");
  const [elfQuery, setElfQuery] = useState("");

  // Offline Log Analyzer state
  const [logPath, setLogPath] = useState("");
  const [rawText, setRawText] = useState("");
  const [mapWorkspace, setMapWorkspace] = useState(true);
  const [logBusy, setLogBusy] = useState(false);
  const [logReport, setLogReport] = useState<BootLogAnalysisReport | null>(null);
  const [logErr, setLogErr] = useState<string | null>(null);
  const [logFilter, setLogFilter] = useState<LogFilter>("all");
  const [dragOver, setDragOver] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = (key: string, text: string) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1500);
    }).catch(() => {});
  };

  const runHealthAudit = async () => {
    if (!activeSlug) {
      setHealthErr("Select or create an active project first.");
      return;
    }
    setHealthBusy(true);
    setHealthErr(null);
    try {
      const rep = await api.runPortHealthAudit(activeSlug);
      setHealthReport(rep);
      setSevFilter("ALL");
      setExpandedCheckId(rep.findings[0]?.check_id ?? null);
    } catch (e) {
      const msg = String(e);
      setHealthErr(msg);
      pushLog("err", msg);
    } finally {
      setHealthBusy(false);
    }
  };

  const browseLogFile = async () => {
    const picked = await api.pickFile("Select offline crash/boot log", ["log", "txt", "kmsg"]);
    if (picked) {
      setLogPath(picked);
      setRawText("");
    }
  };

  const runLogAnalysis = async (overridePath?: string, overrideText?: string) => {
    const effectivePath = (overridePath ?? logPath).trim();
    const effectiveText = overrideText ?? rawText;
    if (!effectivePath && !effectiveText.trim()) {
      setLogErr("Browse a local .log/.txt file, drop a file, or paste log text first.");
      return;
    }
    setLogBusy(true);
    setLogErr(null);
    try {
      const rep = await api.analyzeBootLog(
        effectivePath || null,
        effectivePath ? null : effectiveText,
        mapWorkspace && activeSlug ? activeSlug : null
      );
      setLogReport(rep);
      setLogFilter("all");
    } catch (e) {
      const msg = String(e);
      setLogErr(msg);
      pushLog("err", msg);
    } finally {
      setLogBusy(false);
    }
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(false);
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    try {
      const content = await file.text();
      setLogPath("");
      setRawText(content);
      await runLogAnalysis("", content);
    } catch (err) {
      setLogErr(`Failed to read dropped file: ${String(err)}`);
    }
  };

  const sevBadge = (sev: HealthSeverity) => {
    switch (sev) {
      case "CRITICAL":
        return "bg-red-950/70 border-red-700/80 text-red-300";
      case "WARNING":
        return "bg-amber-950/70 border-amber-700/80 text-amber-300";
      case "PASS":
        return "bg-emerald-950/70 border-emerald-700/80 text-emerald-300";
      case "SKIP":
        return "bg-slate-800/80 border-slate-700 text-slate-400";
    }
  };

  const verdictStyle = (verdict: PortHealthReport["verdict"]) => {
    switch (verdict) {
      case "CRITICAL_BOOTLOOP_RISK":
        return {
          box: "bg-red-950/40 border-red-700/70 text-red-200",
          label: "CRITICAL BOOTLOOP RISK",
          icon: <AlertOctagon className="w-5 h-5 text-red-400 shrink-0" />,
        };
      case "WARNING":
        return {
          box: "bg-amber-950/40 border-amber-700/70 text-amber-200",
          label: "WARNING — REVIEW BEFORE FLASHING",
          icon: <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0" />,
        };
      case "PASS":
        return {
          box: "bg-emerald-950/40 border-emerald-700/70 text-emerald-200",
          label: "PASS — NO BLOCKING ISSUES DETECTED",
          icon: <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />,
        };
    }
  };

  const filteredFindings = healthReport
    ? healthReport.findings.filter((f) => sevFilter === "ALL" || f.severity === sevFilter)
    : [];

  const scanProjectApex = async (explicitPath?: string) => {
    if (!explicitPath && !activeSlug) {
      setApexErr("Select an active project or browse a .apex/.capex file first.");
      return;
    }
    setApexBusy(true);
    setApexErr(null);
    try {
      const rep = await api.inspectApex(explicitPath ?? null, explicitPath ? null : activeSlug);
      setApexReport(rep);
    } catch (e) {
      const msg = String(e);
      setApexErr(msg);
      pushLog("err", msg);
    } finally {
      setApexBusy(false);
    }
  };

  const browseApexFile = async () => {
    const picked = await api.pickFile("Select .apex or .capex module", ["apex", "capex"]);
    if (picked) {
      await scanProjectApex(picked);
    }
  };

  const handleExtractApex = async (apexPath: string) => {
    if (!activeSlug) {
      setApexErr("Select or create an active project first so APEX files extract into work/apex_extracted/.");
      return;
    }
    setApexExtracting(apexPath);
    setApexErr(null);
    try {
      const res = await api.extractApex(activeSlug, apexPath);
      setApexExtractRes(res);
    } catch (e) {
      const msg = String(e);
      setApexErr(msg);
      pushLog("err", msg);
    } finally {
      setApexExtracting(null);
    }
  };

  const runElfAudit = async () => {
    if (!activeSlug) {
      setElfErr("Select or create an active project first.");
      return;
    }
    setElfBusy(true);
    setElfErr(null);
    try {
      const rep = await api.auditElfDeps(activeSlug);
      setElfReport(rep);
      setElfFilter("all");
    } catch (e) {
      const msg = String(e);
      setElfErr(msg);
      pushLog("err", msg);
    } finally {
      setElfBusy(false);
    }
  };

  const filteredApexModules = apexReport
    ? apexReport.modules.filter((m) => {
        const q = apexQuery.trim().toLowerCase();
        if (!q) return true;
        return (
          m.name.toLowerCase().includes(q) ||
          m.filename.toLowerCase().includes(q) ||
          m.payload_fs.toLowerCase().includes(q) ||
          (m.partition ?? "").toLowerCase().includes(q)
        );
      })
    : [];

  const filteredElfFindings = elfReport
    ? elfReport.findings.filter((f) => {
        if (elfFilter !== "all" && f.kind !== elfFilter) return false;
        const q = elfQuery.trim().toLowerCase();
        if (!q) return true;
        return (
          f.binary_path.toLowerCase().includes(q) ||
          f.dependency.toLowerCase().includes(q) ||
          f.binary_partition.toLowerCase().includes(q) ||
          f.detail.toLowerCase().includes(q)
        );
      })
    : [];

  return (
    <div className="h-full flex flex-col gap-3 min-h-0">
      {/* Top Sub-View Bar */}
      <div className="bg-[#11161d] border border-[#263241] rounded-md px-3 py-2 flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => setView("health")}
            className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 border transition-colors ${
              view === "health"
                ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-300"
                : "bg-[#18202a] border-[#263241] text-slate-400 hover:text-slate-100"
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            Pre-Flash Port Health
          </button>
          <button
            onClick={() => setView("apex")}
            className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 border transition-colors ${
              view === "apex"
                ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-300"
                : "bg-[#18202a] border-[#263241] text-slate-400 hover:text-slate-100"
            }`}
          >
            <Box className="w-3.5 h-3.5" />
            APEX / .capex
          </button>
          <button
            onClick={() => setView("elf")}
            className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 border transition-colors ${
              view === "elf"
                ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-300"
                : "bg-[#18202a] border-[#263241] text-slate-400 hover:text-slate-100"
            }`}
          >
            <FileCode2 className="w-3.5 h-3.5" />
            ELF / VNDK Audit
          </button>
          <button
            onClick={() => setView("logs")}
            className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 border transition-colors ${
              view === "logs"
                ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-300"
                : "bg-[#18202a] border-[#263241] text-slate-400 hover:text-slate-100"
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            Offline Log Analyzer
          </button>
        </div>
        <div className="text-[11px] font-mono text-slate-400 flex items-center gap-2">
          <span className="px-2 py-0.5 rounded bg-[#0b0f14] border border-[#263241] text-emerald-300">
            READ-ONLY · OFFLINE
          </span>
          <span>Zero adb · Preview-only rules</span>
        </div>
      </div>

      {/* ================================================================= */}
      {/* VIEW 1: PRE-FLASH PORT HEALTH AUDIT PIPELINE                      */}
      {/* ================================================================= */}
      {view === "health" && (
        <div className="flex-1 flex flex-col gap-3 min-h-0 overflow-hidden">
          <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 flex flex-wrap items-center justify-between gap-3 shrink-0">
            <div>
              <div className="text-sm font-semibold text-slate-100">
                Unified Pre-Flash Port Health Pipeline
              </div>
              <div className="text-xs text-slate-400 mt-0.5">
                Chains VINTF, SELinux (checkfc), build.prop critical keys, boot/fstab AVB &amp; encryption, F2FS superblock, super.img group limits, APEX/.capex modules, and ELF/VNDK dependencies.
              </div>
            </div>
            <button
              onClick={runHealthAudit}
              disabled={healthBusy || !activeSlug}
              className="px-3.5 py-1.5 rounded text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-slate-950 inline-flex items-center gap-1.5 transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              {healthBusy ? "Auditing Workspace..." : "Run Port Health Audit"}
            </button>
          </div>

          {!activeSlug && (
            <div className="bg-[#11161d] border border-amber-800/60 rounded-md p-3 text-xs text-amber-300 flex items-center gap-2 shrink-0">
              <Info className="w-4 h-4 shrink-0" />
              Select or create a project in <strong>Projects &amp; Source</strong> to run the Pre-Flash Port Health Audit.
            </div>
          )}

          {healthErr && (
            <div className="bg-red-950/40 border border-red-800 rounded-md p-3 text-xs text-red-200 font-mono shrink-0">
              {healthErr}
            </div>
          )}

          {healthReport && (
            <>
              {/* Verdict Banner + Severity Filter Cards */}
              <div className="grid grid-cols-1 lg:grid-cols-[1.4fr_1fr] gap-3 shrink-0">
                {(() => {
                  const vs = verdictStyle(healthReport.verdict);
                  return (
                    <div className={`border rounded-md p-3 flex items-center gap-3 ${vs.box}`}>
                      {vs.icon}
                      <div className="min-w-0">
                        <div className="text-xs font-mono font-bold tracking-wide">{vs.label}</div>
                        <div className="text-[11px] opacity-85 mt-0.5 truncate">
                          Project: <span className="font-mono">{healthReport.project_slug}</span> ·{" "}
                          {healthReport.findings.length} checks evaluated
                        </div>
                      </div>
                    </div>
                  );
                })()}

                <div className="grid grid-cols-4 gap-2">
                  {(
                    [
                      { key: "CRITICAL", label: "Critical", val: healthReport.counts.critical, cls: "border-red-800/70 text-red-300" },
                      { key: "WARNING", label: "Warning", val: healthReport.counts.warning, cls: "border-amber-800/70 text-amber-300" },
                      { key: "PASS", label: "Pass", val: healthReport.counts.pass, cls: "border-emerald-800/70 text-emerald-300" },
                      { key: "SKIP", label: "Skipped", val: healthReport.counts.skipped, cls: "border-slate-700 text-slate-400" },
                    ] as const
                  ).map((card) => {
                    const active = sevFilter === card.key;
                    return (
                      <button
                        key={card.key}
                        onClick={() => setSevFilter(active ? "ALL" : card.key)}
                        className={`rounded-md border px-2.5 py-2 text-left bg-[#11161d] hover:bg-[#18202a] transition-colors ${
                          active ? "ring-1 ring-emerald-400 " + card.cls : card.cls
                        }`}
                      >
                        <div className="text-[10px] font-mono uppercase opacity-80">{card.label}</div>
                        <div className="text-lg font-mono font-bold leading-tight mt-0.5">{card.val}</div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Expandable Findings Table */}
              <div className="flex-1 bg-[#11161d] border border-[#263241] rounded-md overflow-auto min-h-0">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="sticky top-0 bg-[#18202a] border-b border-[#263241] text-[10px] font-mono uppercase text-slate-400">
                    <tr>
                      <th className="py-2 px-2.5 w-6" />
                      <th className="py-2 px-2.5 w-24">Severity</th>
                      <th className="py-2 px-2.5 w-28">Category</th>
                      <th className="py-2 px-2.5 w-44">Check ID</th>
                      <th className="py-2 px-2.5">Summary</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1d2733]">
                    {filteredFindings.map((f) => {
                      const isOpen = expandedCheckId === f.check_id;
                      return (
                        <React.Fragment key={f.check_id}>
                          <tr
                            onClick={() => setExpandedCheckId(isOpen ? null : f.check_id)}
                            className="hover:bg-[#18202a]/80 cursor-pointer"
                          >
                            <td className="py-2 px-2.5 text-slate-400">
                              {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            </td>
                            <td className="py-2 px-2.5">
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono inline-flex items-center gap-1 ${sevBadge(f.severity)}`}>
                                {f.severity === "SKIP" && <SkipForward className="w-2.5 h-2.5" />}
                                {f.severity}
                              </span>
                            </td>
                            <td className="py-2 px-2.5 font-mono text-slate-300">{f.category}</td>
                            <td className="py-2 px-2.5 font-mono text-[11px] text-slate-400">{f.check_id}</td>
                            <td className="py-2 px-2.5 text-slate-200">{f.summary}</td>
                          </tr>
                          {isOpen && (
                            <tr className="bg-[#0b0f14]">
                              <td colSpan={5} className="p-3 space-y-2">
                                {f.target_path && (
                                  <div className="text-[11px] font-mono text-slate-400">
                                    <span className="text-slate-500">Target:</span> {f.target_path}
                                  </div>
                                )}
                                <div className="flex items-start justify-between gap-3 bg-[#11161d] border border-[#263241] rounded p-2.5">
                                  <div className="text-xs text-slate-200">
                                    <span className="text-[10px] font-mono uppercase text-emerald-400 block mb-0.5">
                                      Actionable Remediation
                                    </span>
                                    {f.remediation}
                                  </div>
                                  <button
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      copyText(f.check_id, f.remediation);
                                    }}
                                    className="px-2 py-1 rounded border border-[#263241] bg-[#18202a] hover:bg-[#222d3b] text-[11px] font-mono text-slate-200 inline-flex items-center gap-1 shrink-0"
                                  >
                                    <Copy className="w-3 h-3" />
                                    {copiedKey === f.check_id ? "Copied" : "Copy"}
                                  </button>
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                    {filteredFindings.length === 0 && (
                      <tr>
                        <td colSpan={5} className="py-8 text-center text-slate-500 font-mono">
                          No findings match the current severity filter.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {!healthReport && !healthErr && (
            <div className="flex-1 bg-[#11161d] border border-[#263241] rounded-md flex flex-col items-center justify-center text-center p-6 text-slate-400">
              <ShieldAlert className="w-8 h-8 text-emerald-500/70 mb-2" />
              <div className="text-sm font-medium text-slate-200">Ready to audit active port workspace</div>
              <div className="text-xs text-slate-400 max-w-md mt-1">
                Click <strong>Run Port Health Audit</strong> to evaluate VINTF, SELinux contexts, critical build.prop keys, boot/fstab security flags, F2FS superblocks, and super.img group capacity in one pass. Absent inputs are transparently marked <span className="font-mono text-slate-300">SKIP</span>.
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* VIEW 2: OFFLINE CRASH / BOOTLOOP LOG ANALYZER                     */}
      {/* ================================================================= */}
      {view === "logs" && (
        <div className="flex-1 flex flex-col gap-3 min-h-0 overflow-hidden">
          {/* Input / Dropzone Panel */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDrop}
            className={`bg-[#11161d] border rounded-md p-3 space-y-2.5 shrink-0 transition-colors ${
              dragOver ? "border-emerald-400 bg-emerald-950/20" : "border-[#263241]"
            }`}
          >
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={logPath}
                onChange={(e) => setLogPath(e.target.value)}
                placeholder="Path to local logcat.txt, dmesg.log, last_kmsg, or console-ramoops-0 (or drag & drop file here)..."
                className="flex-1 min-w-[260px] bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
              />
              <button
                onClick={browseLogFile}
                className="px-2.5 py-1.5 rounded border border-[#263241] bg-[#18202a] hover:bg-[#222d3b] text-xs text-slate-200 inline-flex items-center gap-1.5"
              >
                <FolderOpen className="w-3.5 h-3.5" />
                Browse
              </button>
              <button
                onClick={() => runLogAnalysis()}
                disabled={logBusy}
                className="px-3.5 py-1.5 rounded text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-slate-950 inline-flex items-center gap-1.5"
              >
                <Upload className="w-3.5 h-3.5" />
                {logBusy ? "Scanning..." : "Analyze Log"}
              </button>
              {(logPath || rawText || logReport) && (
                <button
                  onClick={() => {
                    setLogPath("");
                    setRawText("");
                    setLogReport(null);
                    setLogErr(null);
                  }}
                  className="px-2.5 py-1.5 rounded border border-[#263241] bg-[#18202a] hover:bg-[#222d3b] text-xs text-slate-400 hover:text-slate-100"
                >
                  Clear
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <textarea
                value={rawText}
                onChange={(e) => {
                  setRawText(e.target.value);
                  if (e.target.value.trim()) setLogPath("");
                }}
                rows={3}
                placeholder="Or paste raw logcat / dmesg / last_kmsg / pstore lines directly..."
                className="w-full bg-[#0b0f14] border border-[#263241] rounded p-2 text-[11px] font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500 resize-y"
              />
              <label className="inline-flex items-center gap-2 text-xs text-slate-300 select-none">
                <input
                  type="checkbox"
                  checked={mapWorkspace}
                  onChange={(e) => setMapWorkspace(e.target.checked)}
                  disabled={!activeSlug}
                  className="accent-emerald-500"
                />
                Map AVC denials against active workspace <code className="text-emerald-300">{activeSlug ?? "(none)"}</code> file_contexts
              </label>
              <span className="text-[10px] font-mono text-slate-500">
                Bounded scan: max 200,000 lines · 16 KiB/line · UTF-8 lossy safe
              </span>
            </div>
          </div>

          {logErr && (
            <div className="bg-red-950/40 border border-red-800 rounded-md p-2.5 text-xs text-red-200 font-mono shrink-0">
              {logErr}
            </div>
          )}

          {logReport && (
            <div className="flex-1 flex flex-col gap-2.5 min-h-0 overflow-hidden">
              {/* Metadata & Filter Chips */}
              <div className="bg-[#11161d] border border-[#263241] rounded-md px-3 py-2 flex flex-wrap items-center justify-between gap-2 shrink-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      { id: "all", label: "All Issues", count: logReport.counts.avc_unique + logReport.counts.linker_unique + logReport.counts.runtime_unique + logReport.counts.boot_panic_unique },
                      { id: "avc", label: "SELinux AVC", count: logReport.counts.avc_unique },
                      { id: "linker", label: "Linker/.so", count: logReport.counts.linker_unique },
                      { id: "runtime", label: "Fatal/ANR", count: logReport.counts.runtime_unique },
                      { id: "boot", label: "Mount/Panic", count: logReport.counts.boot_panic_unique },
                    ] as const
                  ).map((chip) => (
                    <button
                      key={chip.id}
                      onClick={() => setLogFilter(chip.id)}
                      className={`px-2.5 py-1 rounded text-[11px] font-mono border transition-colors ${
                        logFilter === chip.id
                          ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-300"
                          : "bg-[#18202a] border-[#263241] text-slate-400 hover:text-slate-100"
                      }`}
                    >
                      {chip.label} ({chip.count})
                    </button>
                  ))}
                </div>
                <div className="flex items-center gap-2 text-[11px] font-mono text-slate-400">
                  <span className="px-1.5 py-0.5 rounded bg-sky-950/60 border border-sky-800/70 text-sky-300 uppercase">
                    {logReport.detected_kind}
                  </span>
                  <span>{logReport.total_lines_scanned.toLocaleString()} lines</span>
                  {logReport.truncated && (
                    <span className="text-amber-300">truncated at 200k</span>
                  )}
                </div>
              </div>

              {/* Results Scroll Area */}
              <div className="flex-1 overflow-auto space-y-3 pr-1 min-h-0">
                {/* Preview-only CIL Candidates */}
                {(logFilter === "all" || logFilter === "avc") && logReport.cil_preview_candidates.length > 0 && (
                  <div className="bg-[#11161d] border border-emerald-800/50 rounded-md p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <div className="text-xs font-semibold text-emerald-300">
                          Candidate `.cil` Rules (Preview Only — Not Auto-Applied)
                        </div>
                        <div className="text-[11px] text-slate-400">{logReport.preview_notice}</div>
                      </div>
                      <button
                        onClick={() =>
                          copyText(
                            "all_cil",
                            logReport.cil_preview_candidates.map((c) => c.rule).join("\n")
                          )
                        }
                        className="px-2.5 py-1 rounded border border-emerald-700/70 bg-emerald-950/50 hover:bg-emerald-900/50 text-[11px] font-mono text-emerald-200 inline-flex items-center gap-1 shrink-0"
                      >
                        <Copy className="w-3 h-3" />
                        {copiedKey === "all_cil" ? "Copied All" : "Copy All .cil"}
                      </button>
                    </div>
                    <div className="space-y-1.5">
                      {logReport.cil_preview_candidates.map((c, idx) => (
                        <div
                          key={idx}
                          className="bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5 flex items-center justify-between gap-2"
                        >
                          <div className="min-w-0">
                            <div className="text-[10px] font-mono text-slate-400">{c.title}</div>
                            <code className="text-[11px] font-mono text-emerald-300 break-all">{c.rule}</code>
                          </div>
                          <button
                            onClick={() => copyText(`cil_${idx}`, c.rule)}
                            className="px-2 py-0.5 rounded border border-[#263241] bg-[#18202a] text-[10px] font-mono text-slate-300 hover:text-slate-100 shrink-0"
                          >
                            {copiedKey === `cil_${idx}` ? "Copied" : "Copy"}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* SELinux AVC Denials */}
                {(logFilter === "all" || logFilter === "avc") && logReport.avc_denials.length > 0 && (
                  <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 space-y-2">
                    <div className="text-xs font-semibold text-amber-300">
                      SELinux AVC Denials ({logReport.counts.avc_unique} unique / {logReport.counts.avc_raw_hits} hits)
                    </div>
                    <div className="space-y-2">
                      {logReport.avc_denials.map((d, idx) => (
                        <div key={idx} className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-1.5 text-xs">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="font-mono text-[11px] text-slate-200">
                              <span className="px-1.5 py-0.5 rounded bg-amber-950/70 border border-amber-700/70 text-amber-300 mr-2">
                                ×{d.count}
                              </span>
                              <span className="text-slate-400">L{d.first_line}{d.last_line !== d.first_line ? `–L${d.last_line}` : ""}</span>{" "}
                              · <strong>{d.tclass}</strong> {"{ "}{d.perms.join(" ")}{" }"}
                              {d.permissive !== null && (
                                <span className={`ml-2 px-1 py-0.5 rounded text-[10px] ${d.permissive ? "bg-sky-950 text-sky-300" : "bg-red-950 text-red-300"}`}>
                                  permissive={d.permissive ? "1" : "0"}
                                </span>
                              )}
                            </div>
                            <button
                              onClick={() => copyText(`avc_${idx}`, d.candidate_cil_rule)}
                              className="px-2 py-0.5 rounded border border-[#263241] bg-[#18202a] text-[10px] font-mono text-emerald-300 hover:bg-[#222d3b]"
                            >
                              {copiedKey === `avc_${idx}` ? "Copied .cil" : "Copy .cil"}
                            </button>
                          </div>
                          <div className="text-[11px] font-mono text-slate-400 break-all">
                            src={d.scontext} → tgt={d.tcontext}
                            {d.comm ? ` · comm=${d.comm}` : ""}
                            {d.path ? ` · path=${d.path}` : d.name ? ` · name=${d.name}` : ""}
                            {d.dev ? ` · dev=${d.dev}` : ""}
                          </div>
                          <code className="block text-[11px] font-mono text-emerald-300 bg-[#11161d] px-2 py-1 rounded border border-[#1d2733]">
                            {d.candidate_cil_rule}
                          </code>
                          {d.matched_file_contexts.length > 0 && (
                            <div className="text-[10px] font-mono text-slate-400 pt-1 border-t border-[#1d2733] space-y-0.5">
                              <div className="text-slate-300">Workspace file_contexts matches:</div>
                              {d.matched_file_contexts.map((fc, j) => (
                                <div key={j} className="truncate">
                                  {fc.file}:{fc.line} — <span className="text-slate-200">{fc.content}</span>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Linker / .so Errors */}
                {(logFilter === "all" || logFilter === "linker") && logReport.linker_errors.length > 0 && (
                  <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 space-y-2">
                    <div className="text-xs font-semibold text-red-300">
                      Linker &amp; Native Library Errors ({logReport.counts.linker_unique} unique / {logReport.counts.linker_raw_hits} hits)
                    </div>
                    <div className="space-y-1.5">
                      {logReport.linker_errors.map((e, idx) => (
                        <div key={idx} className="bg-[#0b0f14] border border-[#263241] rounded p-2 text-[11px] font-mono space-y-0.5">
                          <div className="flex items-center gap-2 text-slate-200">
                            <span className="px-1.5 py-0.5 rounded bg-red-950/70 border border-red-800 text-red-300">×{e.count}</span>
                            <span className="text-slate-400">L{e.first_line}</span>
                            <span className="text-amber-300">{e.kind}</span>
                            {e.missing_ref && <span>missing: <strong className="text-red-300">{e.missing_ref}</strong></span>}
                            {e.binary && <span className="text-slate-400 truncate">bin: {e.binary}</span>}
                          </div>
                          <div className="text-slate-400 break-all">{e.detail}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Runtime Fatal / SIGSEGV / ANR */}
                {(logFilter === "all" || logFilter === "runtime") && logReport.runtime_crashes.length > 0 && (
                  <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 space-y-2">
                    <div className="text-xs font-semibold text-orange-300">
                      Runtime Fatal / Native Crashes / ANRs ({logReport.counts.runtime_unique} unique / {logReport.counts.runtime_raw_hits} hits)
                    </div>
                    <div className="space-y-1.5">
                      {logReport.runtime_crashes.map((r, idx) => (
                        <div key={idx} className="bg-[#0b0f14] border border-[#263241] rounded p-2 text-[11px] font-mono space-y-0.5">
                          <div className="flex items-center gap-2 text-slate-200">
                            <span className="px-1.5 py-0.5 rounded bg-orange-950/70 border border-orange-800 text-orange-300">×{r.count}</span>
                            <span className="text-slate-400">L{r.first_line}</span>
                            <span className="text-orange-300">{r.signal_or_exception}</span>
                            {r.process && <span className="text-slate-300">({r.process})</span>}
                          </div>
                          <div className="text-slate-400 break-all">{r.detail}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Boot / Mount / Kernel Panics */}
                {(logFilter === "all" || logFilter === "boot") && logReport.boot_mount_panics.length > 0 && (
                  <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 space-y-2">
                    <div className="text-xs font-semibold text-red-400">
                      Boot / Mount / Kernel Panics ({logReport.counts.boot_panic_unique} unique / {logReport.counts.boot_panic_raw_hits} hits)
                    </div>
                    <div className="space-y-1.5">
                      {logReport.boot_mount_panics.map((b, idx) => (
                        <div key={idx} className="bg-[#0b0f14] border border-[#263241] rounded p-2 text-[11px] font-mono space-y-0.5">
                          <div className="flex items-center gap-2 text-slate-200">
                            <span className="px-1.5 py-0.5 rounded bg-red-950/80 border border-red-700 text-red-300">×{b.count}</span>
                            <span className="text-slate-400">L{b.first_line}</span>
                            <span className="text-red-300">{b.kind}</span>
                          </div>
                          <div className="text-slate-300 break-all">{b.detail}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {logReport.counts.avc_unique === 0 &&
                  logReport.counts.linker_unique === 0 &&
                  logReport.counts.runtime_unique === 0 &&
                  logReport.counts.boot_panic_unique === 0 && (
                    <div className="bg-[#11161d] border border-[#263241] rounded-md p-6 text-center text-xs font-mono text-emerald-300">
                      No AVC denials, linker errors, fatal crashes, or boot/mount panics detected in {logReport.total_lines_scanned} lines.
                    </div>
                  )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* VIEW 2B: APEX / .capex INSPECTOR & FLATTENER                      */}
      {/* ================================================================= */}
      {view === "apex" && (
        <div className="flex-1 flex flex-col gap-3 min-h-0 overflow-hidden">
          <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 flex flex-wrap items-center justify-between gap-2 shrink-0">
            <div>
              <div className="text-sm font-semibold text-slate-100">
                APEX &amp; Compressed `.capex` Inspector / Flattener
              </div>
              <div className="text-xs text-slate-400 mt-0.5">
                Pure-Rust `apex_manifest.pb` / `apex_manifest.json` metadata parser, payload FS detection (`ext4`/`erofs`/`f2fs`), and Zip-Slip-safe extraction into `work/apex_extracted/`.
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={browseApexFile}
                disabled={apexBusy}
                className="px-2.5 py-1.5 rounded border border-[#263241] bg-[#18202a] hover:bg-[#222d3b] text-xs text-slate-200 inline-flex items-center gap-1.5"
              >
                <FolderOpen className="w-3.5 h-3.5" />
                Browse .apex / .capex
              </button>
              <button
                onClick={() => scanProjectApex()}
                disabled={apexBusy || !activeSlug}
                className="px-3.5 py-1.5 rounded text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-slate-950 inline-flex items-center gap-1.5"
              >
                <Play className="w-3.5 h-3.5" />
                {apexBusy ? "Scanning..." : "Scan Project APEX"}
              </button>
            </div>
          </div>

          {apexErr && (
            <div className="bg-red-950/40 border border-red-800 rounded-md p-2.5 text-xs text-red-200 font-mono shrink-0">
              {apexErr}
            </div>
          )}

          {apexExtractRes && (
            <div className="bg-emerald-950/30 border border-emerald-800/70 rounded-md p-2.5 text-xs space-y-1 shrink-0">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-emerald-300">
                  Extracted {apexExtractRes.format.toUpperCase()} · {apexExtractRes.module_name} (v{apexExtractRes.version})
                </span>
                <span className="text-[11px] font-mono text-slate-400">
                  {apexExtractRes.extracted_files.length} files · {fmtBytes(apexExtractRes.total_extracted_bytes)}
                </span>
              </div>
              <div className="text-[11px] font-mono text-slate-300 break-all">
                Output: {apexExtractRes.output_dir} · Index: {apexExtractRes.index_json_path}
              </div>
              <div className="text-[11px] text-slate-300">{apexExtractRes.payload_unpack_note}</div>
            </div>
          )}

          {apexReport ? (
            <>
              <div className="bg-[#11161d] border border-[#263241] rounded-md px-3 py-2 flex flex-wrap items-center justify-between gap-2 shrink-0">
                <div className="flex items-center gap-2 text-[11px] font-mono">
                  <span className="px-2 py-0.5 rounded bg-[#0b0f14] border border-[#263241] text-slate-200">
                    Total: {apexReport.total_modules}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/70 text-emerald-300">
                    APEX: {apexReport.apex_count}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-sky-950/60 border border-sky-800/70 text-sky-300">
                    CAPEX: {apexReport.capex_count}
                  </span>
                  {apexReport.error_count > 0 && (
                    <span className="px-2 py-0.5 rounded bg-red-950/60 border border-red-800/70 text-red-300">
                      Errors: {apexReport.error_count}
                    </span>
                  )}
                </div>
                <div className="relative min-w-[220px]">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={apexQuery}
                    onChange={(e) => setApexQuery(e.target.value)}
                    placeholder="Filter module, partition, FS..."
                    className="w-full bg-[#0b0f14] border border-[#263241] rounded pl-7 pr-2 py-1 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                  />
                </div>
              </div>

              <div className="flex-1 bg-[#11161d] border border-[#263241] rounded-md overflow-auto min-h-0">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="sticky top-0 bg-[#18202a] border-b border-[#263241] text-[10px] font-mono uppercase text-slate-400">
                    <tr>
                      <th className="py-2 px-2.5">Module Name</th>
                      <th className="py-2 px-2.5 w-28">Version</th>
                      <th className="py-2 px-2.5 w-20">Format</th>
                      <th className="py-2 px-2.5 w-24">Payload FS</th>
                      <th className="py-2 px-2.5 w-24">Partition</th>
                      <th className="py-2 px-2.5 w-24">Size</th>
                      <th className="py-2 px-2.5 w-28 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1d2733] font-mono text-[11px]">
                    {filteredApexModules.map((m) => (
                      <tr key={m.path} className="hover:bg-[#18202a]/70">
                        <td className="py-2 px-2.5 text-slate-200">
                          <div>{m.name}</div>
                          <div className="text-[10px] text-slate-500 truncate max-w-[360px]">{m.filename}</div>
                          {m.parse_error && <div className="text-[10px] text-red-400">{m.parse_error}</div>}
                        </td>
                        <td className="py-2 px-2.5 text-slate-300">{m.version}</td>
                        <td className="py-2 px-2.5">
                          <span
                            className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${
                              m.format === "capex"
                                ? "bg-sky-950/60 border-sky-800/70 text-sky-300"
                                : "bg-emerald-950/60 border-emerald-800/70 text-emerald-300"
                            }`}
                          >
                            {m.format}
                          </span>
                        </td>
                        <td className="py-2 px-2.5">
                          <span className="px-1.5 py-0.5 rounded bg-[#0b0f14] border border-[#263241] text-amber-300 text-[10px] uppercase">
                            {m.payload_fs}
                          </span>
                        </td>
                        <td className="py-2 px-2.5 text-slate-400">{m.partition ?? "—"}</td>
                        <td className="py-2 px-2.5 text-slate-300">{fmtBytes(m.container_size_bytes)}</td>
                        <td className="py-2 px-2.5 text-right">
                          <button
                            onClick={() => handleExtractApex(m.path)}
                            disabled={!activeSlug || apexExtracting === m.path || Boolean(m.parse_error)}
                            className="px-2 py-1 rounded border border-emerald-700/70 bg-emerald-950/40 hover:bg-emerald-900/50 disabled:opacity-40 text-emerald-200 text-[10px] inline-flex items-center gap-1"
                          >
                            <PackageOpen className="w-3 h-3" />
                            {apexExtracting === m.path ? "Extracting..." : "Extract"}
                          </button>
                        </td>
                      </tr>
                    ))}
                    {filteredApexModules.length === 0 && (
                      <tr>
                        <td colSpan={7} className="py-8 text-center text-slate-500">
                          No `.apex` or `.capex` modules matched.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <div className="flex-1 bg-[#11161d] border border-[#263241] rounded-md flex flex-col items-center justify-center text-center p-6 text-slate-400">
              <Box className="w-8 h-8 text-emerald-500/70 mb-2" />
              <div className="text-sm font-medium text-slate-200">Inspect Android 12–16 APEX &amp; `.capex` modules</div>
              <div className="text-xs text-slate-400 max-w-md mt-1">
                Click <strong>Scan Project APEX</strong> to discover modules across unpacked partitions (`system/apex`, `system_ext/apex`, `product/apex`, `vendor/apex`) or browse a standalone `.apex`/`.capex` file.
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* VIEW 2C: ELF / VNDK DEPENDENCY AUDITOR                            */}
      {/* ================================================================= */}
      {view === "elf" && (
        <div className="flex-1 flex flex-col gap-3 min-h-0 overflow-hidden">
          <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 flex flex-wrap items-center justify-between gap-2 shrink-0">
            <div>
              <div className="text-sm font-semibold text-slate-100">
                ELF32 / ELF64 Shared Library &amp; VNDK Dependency Auditor
              </div>
              <div className="text-xs text-slate-400 mt-0.5">
                Pure-Rust `PT_LOAD`/`PT_DYNAMIC` scanner (supports stripped binaries), `linker.config.txt` / `llndk.libraries.txt` rules, 32/64-bit ABI parity, and Treble VNDK boundary checks.
              </div>
            </div>
            <button
              onClick={runElfAudit}
              disabled={elfBusy || !activeSlug}
              className="px-3.5 py-1.5 rounded text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-slate-950 inline-flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" />
              {elfBusy ? "Auditing ELF Tree..." : "Run ELF / VNDK Audit"}
            </button>
          </div>

          {elfErr && (
            <div className="bg-red-950/40 border border-red-800 rounded-md p-2.5 text-xs text-red-200 font-mono shrink-0">
              {elfErr}
            </div>
          )}

          {elfReport ? (
            <>
              {/* Severity Summary Cards */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-2 shrink-0">
                <div className="bg-[#11161d] border border-[#263241] rounded-md px-3 py-2">
                  <div className="text-[10px] font-mono uppercase text-slate-400">Scanned ELF Binaries</div>
                  <div className="text-lg font-mono font-bold text-slate-100">{elfReport.counts.scanned_binaries}</div>
                  <div className="text-[10px] font-mono text-slate-500">
                    {elfReport.counts.indexed_libraries_64} lib64 · {elfReport.counts.indexed_libraries_32} lib32 · {elfReport.allowlisted_llndk_count} LLNDK
                  </div>
                </div>
                <button
                  onClick={() => setElfFilter(elfFilter === "missing_so" ? "all" : "missing_so")}
                  className={`text-left bg-[#11161d] hover:bg-[#18202a] border rounded-md px-3 py-2 transition-colors ${
                    elfFilter === "missing_so" ? "border-red-400 ring-1 ring-red-400" : "border-red-800/70"
                  }`}
                >
                  <div className="text-[10px] font-mono uppercase text-red-300">Critical Missing .so</div>
                  <div className="text-lg font-mono font-bold text-red-300">{elfReport.counts.critical_missing_so}</div>
                  <div className="text-[10px] font-mono text-slate-500">Unresolved DT_NEEDED</div>
                </button>
                <button
                  onClick={() => setElfFilter(elfFilter === "abi_mismatch" ? "all" : "abi_mismatch")}
                  className={`text-left bg-[#11161d] hover:bg-[#18202a] border rounded-md px-3 py-2 transition-colors ${
                    elfFilter === "abi_mismatch" ? "border-red-400 ring-1 ring-red-400" : "border-red-800/70"
                  }`}
                >
                  <div className="text-[10px] font-mono uppercase text-red-300">Critical ABI Mismatch</div>
                  <div className="text-lg font-mono font-bold text-red-300">{elfReport.counts.critical_abi_mismatch}</div>
                  <div className="text-[10px] font-mono text-slate-500">32-bit vs 64-bit mismatch</div>
                </button>
                <button
                  onClick={() => setElfFilter(elfFilter === "vndk_boundary" ? "all" : "vndk_boundary")}
                  className={`text-left bg-[#11161d] hover:bg-[#18202a] border rounded-md px-3 py-2 transition-colors ${
                    elfFilter === "vndk_boundary" ? "border-amber-400 ring-1 ring-amber-400" : "border-amber-800/70"
                  }`}
                >
                  <div className="text-[10px] font-mono uppercase text-amber-300">VNDK Boundary Warnings</div>
                  <div className="text-lg font-mono font-bold text-amber-300">{elfReport.counts.warning_vndk_boundary}</div>
                  <div className="text-[10px] font-mono text-slate-500">
                    {elfReport.linker_config_files.length} linker config(s) parsed
                  </div>
                </button>
              </div>

              {/* Filter Chips & Search */}
              <div className="bg-[#11161d] border border-[#263241] rounded-md px-3 py-2 flex flex-wrap items-center justify-between gap-2 shrink-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      { id: "all", label: `All (${elfReport.findings.length})` },
                      { id: "missing_so", label: `Missing .so (${elfReport.counts.critical_missing_so})` },
                      { id: "abi_mismatch", label: `ABI Mismatch (${elfReport.counts.critical_abi_mismatch})` },
                      { id: "vndk_boundary", label: `VNDK Warning (${elfReport.counts.warning_vndk_boundary})` },
                    ] as const
                  ).map((chip) => (
                    <button
                      key={chip.id}
                      onClick={() => setElfFilter(chip.id)}
                      className={`px-2.5 py-1 rounded text-[11px] font-mono border transition-colors ${
                        elfFilter === chip.id
                          ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-300"
                          : "bg-[#18202a] border-[#263241] text-slate-400 hover:text-slate-100"
                      }`}
                    >
                      {chip.label}
                    </button>
                  ))}
                </div>
                <div className="relative min-w-[240px]">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={elfQuery}
                    onChange={(e) => setElfQuery(e.target.value)}
                    placeholder="Search binary, missing .so, partition..."
                    className="w-full bg-[#0b0f14] border border-[#263241] rounded pl-7 pr-2 py-1 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                  />
                </div>
              </div>

              {/* Findings Table */}
              <div className="flex-1 bg-[#11161d] border border-[#263241] rounded-md overflow-auto min-h-0">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="sticky top-0 bg-[#18202a] border-b border-[#263241] text-[10px] font-mono uppercase text-slate-400">
                    <tr>
                      <th className="py-2 px-2.5 w-24">Severity</th>
                      <th className="py-2 px-2.5 w-28">Kind</th>
                      <th className="py-2 px-2.5">Binary Path</th>
                      <th className="py-2 px-2.5 w-44">Dependency</th>
                      <th className="py-2 px-2.5">Remediation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1d2733] text-[11px]">
                    {filteredElfFindings.map((f, idx) => (
                      <tr key={idx} className="hover:bg-[#18202a]/70 align-top">
                        <td className="py-2 px-2.5 font-mono">
                          <span
                            className={`px-1.5 py-0.5 rounded border text-[10px] ${
                              f.severity === "CRITICAL"
                                ? "bg-red-950/70 border-red-700/80 text-red-300"
                                : "bg-amber-950/70 border-amber-700/80 text-amber-300"
                            }`}
                          >
                            {f.severity}
                          </span>
                        </td>
                        <td className="py-2 px-2.5 font-mono text-slate-300">
                          <div>{f.kind}</div>
                          <div className="text-[10px] text-slate-500">{f.binary_partition} · {f.binary_abi}</div>
                        </td>
                        <td className="py-2 px-2.5 font-mono text-slate-200 break-all">{f.binary_path}</td>
                        <td className="py-2 px-2.5 font-mono text-red-300 break-all">{f.dependency || "—"}</td>
                        <td className="py-2 px-2.5 text-slate-300">
                          <div className="text-slate-400 text-[10px] mb-0.5">{f.detail}</div>
                          <div className="flex items-start justify-between gap-2">
                            <span>{f.remediation}</span>
                            <button
                              onClick={() => copyText(`elf_${idx}`, f.remediation)}
                              className="px-1.5 py-0.5 rounded border border-[#263241] bg-[#18202a] text-[10px] font-mono text-slate-300 hover:text-slate-100 shrink-0"
                            >
                              {copiedKey === `elf_${idx}` ? "Copied" : "Copy"}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                    {filteredElfFindings.length === 0 && (
                      <tr>
                        <td colSpan={5} className="py-8 text-center text-emerald-300 font-mono">
                          {elfReport.findings.length === 0
                            ? `All ${elfReport.counts.scanned_binaries} ELF binaries resolved cleanly with 0 missing .so or ABI mismatches.`
                            : "No ELF findings match the current filter/search."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <div className="flex-1 bg-[#11161d] border border-[#263241] rounded-md flex flex-col items-center justify-center text-center p-6 text-slate-400">
              <FileCode2 className="w-8 h-8 text-emerald-500/70 mb-2" />
              <div className="text-sm font-medium text-slate-200">Audit shared libraries &amp; VNDK namespaces offline</div>
              <div className="text-xs text-slate-400 max-w-md mt-1">
                Click <strong>Run ELF / VNDK Audit</strong> to scan `work/partitions/` and `work/apex_extracted/` for missing `DT_NEEDED` libraries, 32-bit vs. 64-bit ABI mismatches, and vendor-to-system private library violations.
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
