import React, { useEffect, useState } from "react";
import { Scissors, Eye, Undo2 } from "lucide-react";
import { api, fmtBytes } from "../api";
import type { DebloatResult } from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

export const DebloatTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [partition, setPartition] = useState("product");
  const [listText, setListText] = useState("app/ExampleBloat\npriv-app/DemoPromo");
  const [result, setResult] = useState<DebloatResult | null>(null);
  const [rollbacks, setRollbacks] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);

  const loadRollbacks = async () => {
    if (!activeSlug) return;
    try {
      setRollbacks(await api.listRollbacks(activeSlug));
    } catch {}
  };

  useEffect(() => {
    loadRollbacks();
  }, [activeSlug]);

  const execute = async (dryRun: boolean) => {
    if (!activeSlug) return;
    const targets = listText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    setBusy(true);
    try {
      const res = await api.runDebloat(activeSlug, partition.trim(), targets, dryRun);
      setResult(res);
      if (!dryRun) await loadRollbacks();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (manifestPath: string) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      await api.rollbackDebloat(activeSlug, manifestPath);
      await loadRollbacks();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  if (!activeSlug) {
    return (
      <div className="bg-[#11161d] border border-[#263241] rounded h-full flex items-center justify-center text-xs text-slate-500">
        Select an active project in Projects &amp; Source first.
      </div>
    );
  }

  return (
    <div className="grid grid-cols-12 gap-3 h-full">
      <div className="col-span-6 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="flex items-center justify-between mb-2">
          <span className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Scissors className="w-3.5 h-3.5 text-emerald-400" />
            Allowlisted Debloat (work/partitions/ only)
          </span>
          <input
            value={partition}
            onChange={(e) => setPartition(e.target.value)}
            className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-xs font-mono w-32"
          />
        </div>
        <textarea
          value={listText}
          onChange={(e) => setListText(e.target.value)}
          className="flex-1 bg-[#0b0f14] border border-[#263241] rounded p-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
          placeholder="One relative path per line, e.g. app/CarrierApp"
        />
        <div className="flex gap-2 mt-2">
          <button
            onClick={() => execute(true)}
            disabled={busy}
            className="flex-1 bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-xs py-1.5 rounded flex items-center justify-center gap-1.5"
          >
            <Eye className="w-3.5 h-3.5" /> Dry-Run Preview
          </button>
          <button
            onClick={() => execute(false)}
            disabled={busy || !result || !result.dry_run || result.matched.length === 0}
            className="flex-1 bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white text-xs py-1.5 rounded"
          >
            Apply with Rollback JSON
          </button>
        </div>
      </div>

      <div className="col-span-6 flex flex-col gap-3 min-h-0">
        <div className="bg-[#11161d] border border-[#263241] rounded p-3 flex-1 min-h-0 overflow-y-auto">
          <div className="text-xs uppercase tracking-wider text-slate-300 mb-2">
            Preview / Execution Result
          </div>
          {!result ? (
            <div className="text-xs text-slate-500">Run a Dry-Run Preview before applying debloat.</div>
          ) : (
            <div className="space-y-2 text-xs">
              <div className="font-mono text-[11px] text-slate-300">
                Mode: <b>{result.dry_run ? "DRY-RUN" : "APPLIED"}</b> · Matched: {result.matched.length} · Unmatched: {result.unmatched.length} · Reclaimed: {fmtBytes(result.total_bytes)}
              </div>
              {result.matched.map((m) => (
                <div key={m.resolved_rel_path} className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono text-[11px] flex justify-between">
                  <span className="text-amber-300">{m.resolved_rel_path}</span>
                  <span className="text-slate-400">{fmtBytes(m.size_bytes)}</span>
                </div>
              ))}
              {result.rollback_manifest_path && (
                <div className="text-[10px] font-mono text-emerald-400 break-all">
                  Rollback saved: {result.rollback_manifest_path}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="bg-[#11161d] border border-[#263241] rounded p-3 max-h-44 overflow-y-auto">
          <div className="text-xs uppercase tracking-wider text-slate-300 mb-2">
            Rollback Manifests ({rollbacks.length})
          </div>
          {rollbacks.length === 0 ? (
            <div className="text-xs text-slate-500">None yet.</div>
          ) : (
            <div className="space-y-1">
              {rollbacks.map((r) => (
                <div key={r} className="flex items-center justify-between gap-2 bg-[#0b0f14] border border-[#263241] rounded px-2 py-1">
                  <span className="font-mono text-[10px] text-slate-300 truncate">{r.split(/[\\/]/).pop()}</span>
                  <button
                    onClick={() => handleRollback(r)}
                    disabled={busy}
                    className="text-[10px] bg-[#18202a] hover:bg-emerald-900/50 border border-[#263241] px-2 py-0.5 rounded inline-flex items-center gap-1 shrink-0"
                  >
                    <Undo2 className="w-3 h-3" /> Restore
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
