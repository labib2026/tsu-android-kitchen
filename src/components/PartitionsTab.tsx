import React, { useEffect, useState } from "react";
import { Layers, PackageOpen, PackageCheck, ShieldAlert, Wand2, RefreshCw } from "lucide-react";
import { api, fmtBytes } from "../api";
import type { AutoLabelPlan, MetadataValidationReport, WorkspacePartitionRow } from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

export const PartitionsTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [rows, setRows] = useState<WorkspacePartitionRow[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [validation, setValidation] = useState<MetadataValidationReport | null>(null);
  const [plan, setPlan] = useState<AutoLabelPlan | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    if (!activeSlug) return;
    try {
      const list = await api.listWorkspacePartitions(activeSlug);
      setRows(list);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  useEffect(() => {
    refresh();
    setValidation(null);
    setPlan(null);
  }, [activeSlug]);

  const handleUnpackPayload = async () => {
    if (!activeSlug) return;
    const file = await api.pickFile("payload.bin or OTA .zip", ["bin", "zip"]);
    if (!file) return;
    setBusy(true);
    try {
      await api.unpackPayload(activeSlug, file);
      await refresh();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleUnpackSuper = async () => {
    if (!activeSlug) return;
    const file = await api.pickFile("super.img", ["img"]);
    if (!file) return;
    setBusy(true);
    try {
      await api.unpackSuper(activeSlug, file);
      await refresh();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleUnpack = async (name: string) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      await api.unpackPartition(activeSlug, name);
      await refresh();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRepack = async (name: string, dryRun: boolean) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      await api.repackPartition(activeSlug, name, dryRun);
      pushLog("sys", `Repack ${dryRun ? "(dry-run gate)" : ""} completed for ${name}`);
      await refresh();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleValidate = async (name: string) => {
    if (!activeSlug) return;
    const clean = name.replace(/\.img$/i, "");
    setSelected(clean);
    setPlan(null);
    try {
      const rep = await api.validateMetadata(activeSlug, clean);
      setValidation(rep);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  const handleAutoLabel = async (dryRun: boolean) => {
    if (!activeSlug || !selected) return;
    setBusy(true);
    try {
      const res = await api.autoLabelMetadata(activeSlug, selected, dryRun);
      setPlan(res);
      if (!dryRun) {
        const rep = await api.validateMetadata(activeSlug, selected);
        setValidation(rep);
        await refresh();
      }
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
      <div className="col-span-7 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="flex items-center justify-between mb-2 pb-2 border-b border-[#263241]">
          <div className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Layers className="w-3.5 h-3.5 text-emerald-400" />
            Partitions &amp; Images ({rows.length})
          </div>
          <div className="flex items-center gap-1.5">
            <button
              onClick={handleUnpackPayload}
              disabled={busy}
              className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded"
            >
              Unpack payload.bin
            </button>
            <button
              onClick={handleUnpackSuper}
              disabled={busy}
              className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded"
            >
              Unpack super.img
            </button>
            <button onClick={refresh} className="text-slate-400 hover:text-slate-100 p-1">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto">
          <table className="w-full text-xs border-collapse">
            <thead>
              <tr className="text-left text-[11px] text-slate-400 border-b border-[#263241]">
                <th className="py-1.5">Image</th>
                <th className="py-1.5">Size</th>
                <th className="py-1.5">Magic / FS</th>
                <th className="py-1.5">Meta</th>
                <th className="py-1.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="font-mono text-[11px]">
              {rows.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500 font-sans">
                    No images in work/images/ or stock/. Unpack a payload.bin, super.img, or import images.
                  </td>
                </tr>
              )}
              {rows.map((r) => (
                <tr key={r.name} className="border-b border-[#1c2530] hover:bg-[#18202a]/50">
                  <td className="py-2 text-slate-100">
                    {r.name}
                    <div className="text-[10px] text-slate-500">{r.source}</div>
                  </td>
                  <td className="py-2 text-slate-300">{fmtBytes(r.size_bytes)}</td>
                  <td className="py-2">
                    <span className="px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241] text-sky-300">
                      {r.kind}
                    </span>
                  </td>
                  <td className="py-2 text-[10px]">
                    {r.unpacked ? (
                      <span className={r.has_fs_config && r.has_file_contexts ? "text-emerald-400" : "text-amber-400"}>
                        {r.has_fs_config ? "CFG" : "no-cfg"} / {r.has_file_contexts ? "FC" : "no-fc"}
                      </span>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="py-2 text-right space-x-1 font-sans">
                    <button
                      onClick={() => handleUnpack(r.name)}
                      disabled={busy}
                      className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded inline-flex items-center gap-1"
                    >
                      <PackageOpen className="w-3 h-3" /> Unpack
                    </button>
                    {r.unpacked && (
                      <>
                        <button
                          onClick={() => handleValidate(r.name)}
                          className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded"
                        >
                          Check Meta
                        </button>
                        <button
                          onClick={() => handleRepack(r.name, false)}
                          disabled={busy}
                          className="text-[11px] bg-emerald-700 hover:bg-emerald-600 text-white px-2 py-1 rounded inline-flex items-center gap-1"
                        >
                          <PackageCheck className="w-3 h-3" /> Repack
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Right: Metadata & SELinux coverage */}
      <div className="col-span-5 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="flex items-center justify-between mb-2 pb-2 border-b border-[#263241]">
          <span className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
            SELinux &amp; fs_config Gate
          </span>
          {selected && (
            <div className="flex gap-1.5">
              <button
                onClick={() => handleAutoLabel(true)}
                disabled={busy}
                className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded"
              >
                Preview Auto-Label
              </button>
              <button
                onClick={() => handleAutoLabel(false)}
                disabled={busy}
                className="text-[11px] bg-emerald-600 hover:bg-emerald-500 text-white px-2 py-1 rounded flex items-center gap-1"
              >
                <Wand2 className="w-3 h-3" /> Apply Auto-Label
              </button>
            </div>
          )}
        </div>

        {!validation ? (
          <div className="flex-1 flex items-center justify-center text-xs text-slate-500 text-center px-4">
            Click &quot;Check Meta&quot; on an unpacked partition to inspect fs_config and file_contexts coverage.
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto space-y-3 text-xs">
            <div className="grid grid-cols-3 gap-2">
              <div className="bg-[#0b0f14] border border-[#263241] rounded p-2">
                <div className="text-[10px] text-slate-400">Total Paths</div>
                <div className="text-sm font-mono font-semibold">{validation.total_paths}</div>
              </div>
              <div className="bg-[#0b0f14] border border-[#263241] rounded p-2">
                <div className="text-[10px] text-slate-400">Missing fs_config</div>
                <div className={`text-sm font-mono font-semibold ${validation.missing_fs_config.length ? "text-rose-400" : "text-emerald-400"}`}>
                  {validation.missing_fs_config.length}
                </div>
              </div>
              <div className="bg-[#0b0f14] border border-[#263241] rounded p-2">
                <div className="text-[10px] text-slate-400">Missing contexts</div>
                <div className={`text-sm font-mono font-semibold ${validation.missing_file_contexts.length ? "text-rose-400" : "text-emerald-400"}`}>
                  {validation.missing_file_contexts.length}
                </div>
              </div>
            </div>

            {validation.missing_fs_config.length > 0 && (
              <div>
                <div className="text-[11px] font-semibold text-rose-300 mb-1">Missing fs_config entries</div>
                <pre className="bg-[#0b0f14] border border-[#263241] rounded p-2 text-[10px] font-mono max-h-32 overflow-y-auto text-slate-300">
                  {validation.missing_fs_config.join("\n")}
                </pre>
              </div>
            )}

            {validation.missing_file_contexts.length > 0 && (
              <div>
                <div className="text-[11px] font-semibold text-amber-300 mb-1">Missing file_contexts rules</div>
                <pre className="bg-[#0b0f14] border border-[#263241] rounded p-2 text-[10px] font-mono max-h-32 overflow-y-auto text-slate-300">
                  {validation.missing_file_contexts.join("\n")}
                </pre>
              </div>
            )}

            {plan && (
              <div className="bg-[#0b0f14] border border-emerald-800/70 rounded p-2">
                <div className="text-[11px] font-semibold text-emerald-300 mb-1">
                  Auto-Label {plan.dry_run ? "Preview" : "Applied"}: +{plan.added_fs_config.length} fs_config, +{plan.added_file_contexts.length} contexts
                </div>
                <pre className="text-[10px] font-mono text-slate-300 max-h-28 overflow-y-auto">
                  {plan.added_file_contexts.map((c) => `${c.pattern} -> ${c.context}`).join("\n") || "No changes needed."}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
