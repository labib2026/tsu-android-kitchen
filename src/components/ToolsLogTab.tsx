import React from "react";
import { Wrench, Trash2, Copy, Square, CheckCircle2, AlertTriangle, RefreshCw } from "lucide-react";
import type { LogLine, ToolManifest } from "../types";

interface Props {
  manifest: ToolManifest | null;
  logs: LogLine[];
  onRefreshManifest: () => void;
  onClearLogs: () => void;
  onCancelJob: () => void;
}

export const ToolsLogTab: React.FC<Props> = ({
  manifest,
  logs,
  onRefreshManifest,
  onClearLogs,
  onCancelJob,
}) => {
  const copyLogs = () => {
    const text = logs.map((l) => `[${l.timestamp}] [${l.stream}] ${l.line}`).join("\n");
    navigator.clipboard.writeText(text).catch(() => {});
  };

  return (
    <div className="grid grid-cols-12 gap-3 h-full">
      <div className="col-span-6 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="flex items-center justify-between mb-2 pb-2 border-b border-[#263241]">
          <div className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Wrench className="w-3.5 h-3.5 text-emerald-400" />
            bin/manifest.json ({manifest ? `${manifest.summary.ok_count}/${manifest.summary.total_entries} OK` : "…"})
          </div>
          <button
            onClick={onRefreshManifest}
            className="text-xs text-slate-400 hover:text-slate-100 flex items-center gap-1"
          >
            <RefreshCw className="w-3 h-3" /> Reload
          </button>
        </div>
        <div className="flex-1 overflow-y-auto">
          <table className="w-full text-[11px] border-collapse font-mono">
            <thead>
              <tr className="text-left text-slate-400 border-b border-[#263241] font-sans">
                <th className="py-1.5">Binary</th>
                <th className="py-1.5">Status</th>
                <th className="py-1.5">SHA-256</th>
              </tr>
            </thead>
            <tbody>
              {manifest?.binaries.map((b) => (
                <tr key={b.name} className="border-b border-[#1c2530]">
                  <td className="py-1.5 pr-2 text-slate-100">
                    {b.name}
                    {b.note && <div className="text-[10px] font-sans text-slate-500">{b.note}</div>}
                  </td>
                  <td className="py-1.5 pr-2 whitespace-nowrap">
                    {b.status === "OK" ? (
                      <span className="text-emerald-400 inline-flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" /> OK
                      </span>
                    ) : (
                      <span className="text-amber-400 inline-flex items-center gap-1">
                        <AlertTriangle className="w-3 h-3" /> {b.status}
                      </span>
                    )}
                  </td>
                  <td className="py-1.5 text-slate-400">
                    {b.sha256 ? `${b.sha256.slice(0, 12)}…` : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="mt-3 pt-2.5 border-t border-[#263241]">
            <div className="text-[11px] uppercase tracking-wider text-slate-400 mb-1.5">
              Built-in Native Rust Verifiers
            </div>
            <table className="w-full text-[11px] border-collapse font-mono">
              <tbody>
                <tr className="border-b border-[#1c2530]">
                  <td className="py-1.5 pr-2 text-slate-200">
                    vintf_check
                    <div className="text-[10px] font-sans text-slate-500">
                      Native Rust VINTF manifest vs. compatibility matrix verifier (AIDL/HIDL versions, FCM target-level, bidirectional)
                    </div>
                  </td>
                  <td className="py-1.5 whitespace-nowrap text-right">
                    <span className="text-emerald-400 text-[10px] px-1.5 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/70">
                      BUILT-IN
                    </span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          {manifest?.optional_external_verifiers && manifest.optional_external_verifiers.length > 0 && (
            <div className="mt-3 pt-2.5 border-t border-[#263241]">
              <div className="text-[11px] uppercase tracking-wider text-slate-400 mb-1.5">
                Optional External Tools (Not Bundled)
              </div>
              <table className="w-full text-[11px] border-collapse font-mono">
                <tbody>
                  {manifest.optional_external_verifiers.map((v) => (
                    <tr key={v.name} className="border-b border-[#1c2530]">
                      <td className="py-1.5 pr-2 text-slate-200">
                        {v.name}
                        <div className="text-[10px] font-sans text-slate-500">
                          {v.scope} — {v.note}
                        </div>
                      </td>
                      <td className="py-1.5 whitespace-nowrap text-right">
                        <span className="text-slate-400 text-[10px] px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241]">
                          {v.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="col-span-6 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="flex items-center justify-between mb-2 pb-2 border-b border-[#263241]">
          <span className="text-xs uppercase tracking-wider text-slate-300">Live Console Log</span>
          <div className="flex items-center gap-1.5">
            <button
              onClick={copyLogs}
              className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded inline-flex items-center gap-1"
            >
              <Copy className="w-3 h-3" /> Copy Log
            </button>
            <button
              onClick={onClearLogs}
              className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded inline-flex items-center gap-1"
            >
              <Trash2 className="w-3 h-3" /> Clear
            </button>
            <button
              onClick={onCancelJob}
              className="text-[11px] bg-rose-900/70 hover:bg-rose-800 border border-rose-700 text-rose-100 px-2 py-1 rounded inline-flex items-center gap-1"
            >
              <Square className="w-3 h-3" /> Cancel Job
            </button>
          </div>
        </div>
        <div className="flex-1 bg-[#0b0f14] border border-[#263241] rounded p-2 overflow-y-auto font-mono text-[11px] space-y-0.5 select-text">
          {logs.length === 0 && <div className="text-slate-600">Console ready.</div>}
          {logs.map((l, idx) => (
            <div
              key={idx}
              className={
                l.stream === "err" || l.stream === "stderr"
                  ? "text-rose-300"
                  : l.stream === "cmd"
                  ? "text-sky-300"
                  : l.stream === "sys"
                  ? "text-emerald-300"
                  : "text-slate-300"
              }
            >
              <span className="text-slate-600 mr-1.5">[{l.timestamp.slice(11, 19)}]</span>
              {l.line}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
