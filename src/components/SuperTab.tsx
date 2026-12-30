import React, { useEffect, useState } from "react";
import { HardDrive, FolderOpen, Search, Play, Terminal, CheckCircle2, AlertTriangle } from "lucide-react";
import { api, fmtBytes } from "../api";
import type { SuperInspectionReport, SuperRepackResult, SuperToolStatus } from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

export const SuperTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [tools, setTools] = useState<SuperToolStatus | null>(null);
  const [superPath, setSuperPath] = useState("");
  const [slot, setSlot] = useState(0);
  const [report, setReport] = useState<SuperInspectionReport | null>(null);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [repackPreview, setRepackPreview] = useState<SuperRepackResult | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.checkSuperTools().then(setTools).catch((e) => pushLog("err", String(e)));
  }, []);

  const handleBrowse = async () => {
    const picked = await api.pickFile("Select super.img", ["img"]);
    if (picked) {
      setSuperPath(picked);
      setReport(null);
      setSelected({});
    }
  };

  const handleInspect = async () => {
    if (!superPath.trim()) return;
    setBusy(true);
    try {
      const rep = await api.inspectSuper(superPath.trim(), slot);
      setReport(rep);
      const next: Record<string, boolean> = {};
      for (const p of rep.partitions) {
        if (p.size_bytes > 0) next[p.name] = false;
      }
      setSelected(next);
      pushLog("sys", `Inspected super.img: ${rep.partitions.length} logical partitions (${rep.slot_layout})`);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleExtractSelected = async () => {
    if (!activeSlug || !superPath.trim() || !report) return;
    const chosen = report.partitions.filter((p) => selected[p.name]).map((p) => p.name);
    if (chosen.length === 0) {
      pushLog("err", "Check at least one logical partition to extract.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.unpackSuperSelected(activeSlug, superPath.trim(), chosen, slot);
      pushLog("sys", `Extracted ${res.extracted_files.length} partition(s) -> ${res.output_dir}`);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewLpmake = async () => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      const res = await api.repackSuper(activeSlug, true, true);
      setRepackPreview(res);
      pushLog("sys", "Generated offline lpmake dry-run command.");
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleAll = (checked: boolean) => {
    if (!report) return;
    const next: Record<string, boolean> = {};
    for (const p of report.partitions) next[p.name] = checked;
    setSelected(next);
  };

  const selectedCount = report ? report.partitions.filter((p) => selected[p.name]).length : 0;

  return (
    <div className="h-full flex flex-col gap-3 min-h-0 overflow-y-auto pr-1">
      {/* Header & Tool Status */}
      <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 flex flex-col gap-2.5">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100">Dynamic Partitions (super.img)</h2>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241] text-slate-400">
              Offline · Android 14+ / HyperOS
            </span>
          </div>
          {tools && (
            <div className="flex items-center gap-1.5 text-[10px] font-mono flex-wrap">
              {[
                ["lpunpack", tools.lpunpack],
                ["lpmake", tools.lpmake],
                ["lpdumps", tools.lpdumps],
                ["simg2img", tools.simg2img],
                ["img2simg", tools.img2simg],
              ].map(([name, ok]) => (
                <span
                  key={name as string}
                  className={`px-1.5 py-0.5 rounded border inline-flex items-center gap-1 ${
                    ok
                      ? "bg-emerald-950/50 border-emerald-800/70 text-emerald-300"
                      : "bg-amber-950/50 border-amber-800/70 text-amber-300"
                  }`}
                >
                  {ok ? <CheckCircle2 className="w-2.5 h-2.5" /> : <AlertTriangle className="w-2.5 h-2.5" />}
                  {name as string}
                </span>
              ))}
            </div>
          )}
        </div>

        {/* File Picker Row */}
        <div className="flex items-center gap-2">
          <input
            value={superPath}
            onChange={(e) => setSuperPath(e.target.value)}
            placeholder="Path to HyperOS / Android 14+ super.img (read-only)"
            className="flex-1 bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-emerald-600"
          />
          <select
            value={slot}
            onChange={(e) => setSlot(Number(e.target.value))}
            title="Slot index"
            className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1.5 text-xs font-mono text-slate-200"
          >
            <option value={0}>Slot 0 (a)</option>
            <option value={1}>Slot 1 (b)</option>
          </select>
          <button
            onClick={handleBrowse}
            className="px-2.5 py-1.5 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-xs text-slate-200 inline-flex items-center gap-1.5"
          >
            <FolderOpen className="w-3.5 h-3.5" /> Browse
          </button>
          <button
            onClick={handleInspect}
            disabled={busy || !superPath.trim()}
            className="px-3 py-1.5 rounded bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-600/60 text-xs font-medium text-emerald-300 disabled:opacity-40 inline-flex items-center gap-1.5"
          >
            <Search className="w-3.5 h-3.5" /> Inspect
          </button>
        </div>
      </div>

      {/* Inspection Results */}
      {report && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-2">
            {[
              ["Super Device Size", fmtBytes(report.super_device_size)],
              ["File Type", report.is_sparse ? "Android Sparse (0xED26FF3A)" : `Raw (${report.image_kind})`],
              ["Slot Layout", report.slot_layout === "ab" ? `A/B (${report.metadata_slots} slots)` : "Non-A/B"],
              ["Logical Partitions", String(report.partitions.length)],
            ].map(([label, val]) => (
              <div key={label} className="bg-[#11161d] border border-[#263241] rounded-md p-2.5">
                <div className="text-[10px] font-mono uppercase text-slate-500">{label}</div>
                <div className="text-sm font-semibold text-slate-100 mt-0.5 truncate">{val}</div>
              </div>
            ))}
          </div>

          {/* Group Capacities */}
          <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 space-y-2">
            <div className="text-xs font-semibold text-slate-200">Partition Groups</div>
            {report.groups.map((g) => {
              const cap = g.maximum_size > 0 ? g.maximum_size : report.super_device_size;
              const pct = cap > 0 ? Math.min(100, Math.round((g.used_bytes / cap) * 100)) : 0;
              return (
                <div key={g.name} className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-slate-200">{g.name}</span>
                    <span className="text-slate-400">
                      {fmtBytes(g.used_bytes)} / {g.maximum_size > 0 ? fmtBytes(g.maximum_size) : "dynamic"} ·{" "}
                      <span className="text-emerald-300">{fmtBytes(g.free_bytes)} free</span>
                    </span>
                  </div>
                  <div className="h-1.5 rounded bg-[#0b0f14] overflow-hidden border border-[#263241]">
                    <div
                      className={`h-full ${pct > 95 ? "bg-amber-500" : "bg-emerald-500"}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          {/* Logical Partitions Table */}
          <div className="bg-[#11161d] border border-[#263241] rounded-md flex flex-col min-h-0">
            <div className="px-3 py-2 border-b border-[#263241] flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2 text-xs">
                <span className="font-semibold text-slate-200">Logical Partitions</span>
                <button
                  onClick={() => toggleAll(true)}
                  className="text-[11px] text-emerald-400 hover:underline"
                >
                  Select All
                </button>
                <button
                  onClick={() => toggleAll(false)}
                  className="text-[11px] text-slate-400 hover:underline"
                >
                  Clear
                </button>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={handlePreviewLpmake}
                  disabled={busy || !activeSlug}
                  className="px-2.5 py-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-[11px] text-slate-200 disabled:opacity-40 inline-flex items-center gap-1"
                >
                  <Terminal className="w-3 h-3" /> Dry-Run lpmake
                </button>
                <button
                  onClick={handleExtractSelected}
                  disabled={busy || !activeSlug || selectedCount === 0}
                  className="px-2.5 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-600/60 text-[11px] font-medium text-emerald-300 disabled:opacity-40 inline-flex items-center gap-1"
                >
                  <Play className="w-3 h-3" /> Extract {selectedCount > 0 ? `(${selectedCount})` : "Selected"}
                </button>
              </div>
            </div>
            <div className="overflow-auto max-h-72">
              <table className="w-full text-xs text-left">
                <thead className="sticky top-0 bg-[#18202a] text-slate-400 font-mono text-[10px] uppercase">
                  <tr>
                    <th className="w-8 px-3 py-1.5" />
                    <th className="px-3 py-1.5">Partition</th>
                    <th className="px-3 py-1.5">Group</th>
                    <th className="px-3 py-1.5">Attrs</th>
                    <th className="px-3 py-1.5 text-right">Size</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1e2733] font-mono">
                  {report.partitions.map((p) => (
                    <tr key={p.name} className="hover:bg-[#18202a]/60">
                      <td className="px-3 py-1.5">
                        <input
                          type="checkbox"
                          checked={!!selected[p.name]}
                          onChange={(e) =>
                            setSelected((prev) => ({ ...prev, [p.name]: e.target.checked }))
                          }
                          className="accent-emerald-500"
                        />
                      </td>
                      <td className="px-3 py-1.5 text-slate-100">{p.name}</td>
                      <td className="px-3 py-1.5 text-slate-400">{p.group_name}</td>
                      <td className="px-3 py-1.5 text-slate-500">{p.attributes}</td>
                      <td className="px-3 py-1.5 text-right text-slate-200">{fmtBytes(p.size_bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!activeSlug && (
              <div className="px-3 py-2 text-[11px] text-amber-300 border-t border-[#263241]">
                Select or create an active project to extract into <code>work/super_unpacked/</code>.
              </div>
            )}
          </div>
        </>
      )}

      {/* Offline lpmake Dry-Run Preview */}
      {repackPreview && (
        <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200">Offline lpmake Command Preview</span>
            <span className="font-mono text-[10px] text-emerald-300">
              {fmtBytes(repackPreview.total_allocated_bytes)} / {fmtBytes(repackPreview.device_size_bytes)}
            </span>
          </div>
          <pre className="bg-[#0b0f14] border border-[#263241] rounded p-2 text-[11px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">
            {repackPreview.lpmake_command}
          </pre>
        </div>
      )}
    </div>
  );
};
