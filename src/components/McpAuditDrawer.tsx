import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  XCircle,
  Lock,
  Pencil,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { api } from "../api";
import type { McpAuditEntry } from "../types";

interface Props {
  open: boolean;
  onToggle: () => void;
  onCountChange?: (count: number) => void;
}

type AuditFilter = "all" | "read_only" | "write" | "fail";

export const McpAuditDrawer: React.FC<Props> = ({ open, onToggle, onCountChange }) => {
  const [entries, setEntries] = useState<McpAuditEntry[]>([]);
  const [filter, setFilter] = useState<AuditFilter>("all");
  const [loading, setLoading] = useState(false);

  const loadEntries = async () => {
    setLoading(true);
    try {
      const list = await api.getMcpAuditLog(200);
      setEntries(list);
      onCountChange?.(list.length);
    } catch {
      // Non-blocking: audit file may not exist yet
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadEntries();
  }, []);

  useEffect(() => {
    if (!open) return;
    loadEntries();
    const timer = window.setInterval(loadEntries, 2500);
    return () => window.clearInterval(timer);
  }, [open]);

  const handleClear = async () => {
    try {
      await api.clearMcpAuditLog();
      setEntries([]);
      onCountChange?.(0);
    } catch {
      // ignore
    }
  };

  const filtered = useMemo(() => {
    const rev = [...entries].reverse();
    return rev.filter((e) => {
      if (filter === "read_only") return e.read_only;
      if (filter === "write") return !e.read_only;
      if (filter === "fail") return e.status !== "pass";
      return true;
    });
  }, [entries, filter]);

  if (!open) return null;

  return (
    <section
      aria-label="MCP Activity & Audit Log Drawer"
      className="h-56 shrink-0 bg-[#0e131a] border-t border-[#263241] flex flex-col"
    >
      <div className="h-8 px-3 bg-[#11161d] border-b border-[#263241] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 text-xs">
          <Activity className="w-3.5 h-3.5 text-emerald-400" />
          <span className="font-semibold text-slate-200">MCP Activity &amp; Audit Log</span>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241] text-slate-400">
            tsu-mcp.exe · last {entries.length}/200
          </span>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/70 text-emerald-300">
            Offline Sandboxed
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          {(
            [
              ["all", "All"],
              ["read_only", "Read-Only"],
              ["write", "Patched/Write"],
              ["fail", "Failures"],
            ] as Array<[AuditFilter, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setFilter(id)}
              className={`px-2 py-0.5 rounded text-[10px] border transition-colors ${
                filter === id
                  ? "bg-[#18202a] border-emerald-500/70 text-emerald-300"
                  : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
              }`}
            >
              {label}
            </button>
          ))}
          <button
            onClick={loadEntries}
            title="Refresh MCP audit log"
            className="p-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-300"
          >
            <RefreshCw className={`w-3 h-3 ${loading ? "animate-spin" : ""}`} />
          </button>
          <button
            onClick={handleClear}
            title="Clear MCP audit log"
            className="p-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-400 hover:text-rose-300"
          >
            <Trash2 className="w-3 h-3" />
          </button>
          <button
            onClick={onToggle}
            title="Collapse drawer"
            className="p-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-300"
          >
            <ChevronDown className="w-3 h-3" />
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto font-mono text-[11px]">
        {filtered.length === 0 ? (
          <div className="h-full flex items-center justify-center text-xs font-sans text-slate-500">
            No MCP tool calls recorded yet. Calls to <code>tsu-mcp.exe</code> stream here automatically.
          </div>
        ) : (
          <table className="w-full border-collapse">
            <thead className="sticky top-0 bg-[#11161d] text-[10px] text-slate-400 font-sans border-b border-[#263241]">
              <tr className="text-left">
                <th className="py-1 px-2.5 w-20">Time</th>
                <th className="py-1 px-2">Tool</th>
                <th className="py-1 px-2 w-24">Action</th>
                <th className="py-1 px-2 w-24">Safety</th>
                <th className="py-1 px-2">Target Path</th>
                <th className="py-1 px-2.5 w-20 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a222d]">
              {filtered.map((e, i) => (
                <tr key={`${e.timestamp}-${e.tool_name}-${i}`} className="hover:bg-[#18202a]/50">
                  <td className="py-1 px-2.5 text-slate-500 whitespace-nowrap">
                    {e.timestamp.slice(11, 19)}
                  </td>
                  <td className="py-1 px-2 text-sky-300 whitespace-nowrap">{e.tool_name}</td>
                  <td className="py-1 px-2 whitespace-nowrap">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] border ${
                        e.action === "patched"
                          ? "bg-amber-950/50 border-amber-800/70 text-amber-300"
                          : e.action === "verified"
                          ? "bg-teal-950/50 border-teal-800/70 text-teal-300"
                          : "bg-[#18202a] border-[#263241] text-slate-300"
                      }`}
                    >
                      {e.action}
                    </span>
                  </td>
                  <td className="py-1 px-2 whitespace-nowrap">
                    {e.read_only ? (
                      <span className="inline-flex items-center gap-1 text-[10px] text-emerald-300">
                        <Lock className="w-2.5 h-2.5" /> READ-ONLY
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-[10px] text-amber-300">
                        <Pencil className="w-2.5 h-2.5" /> WORKSPACE
                      </span>
                    )}
                  </td>
                  <td className="py-1 px-2 text-slate-300 truncate max-w-[360px]" title={e.detail ? `${e.target_path} — ${e.detail}` : e.target_path}>
                    {e.target_path}
                    {e.detail && <span className="text-rose-400 ml-2">({e.detail})</span>}
                  </td>
                  <td className="py-1 px-2.5 text-right whitespace-nowrap">
                    {e.status === "pass" ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 text-[10px]">
                        <CheckCircle2 className="w-3 h-3" /> PASS
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-rose-400 text-[10px]">
                        <XCircle className="w-3 h-3" /> FAIL
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
};

export const McpAuditToggleButton: React.FC<{
  open: boolean;
  count: number;
  onToggle: () => void;
}> = ({ open, count, onToggle }) => (
  <button
    onClick={onToggle}
    className={`px-2 py-0.5 rounded border font-mono text-[11px] inline-flex items-center gap-1.5 transition-colors ${
      open
        ? "bg-emerald-950/60 border-emerald-700 text-emerald-300"
        : "bg-[#18202a] border-[#263241] text-slate-300 hover:text-slate-100 hover:bg-[#222d3b]"
    }`}
  >
    <Activity className="w-3 h-3" />
    MCP Audit ({count})
    {open ? <ChevronDown className="w-3 h-3" /> : <ChevronUp className="w-3 h-3" />}
  </button>
);
