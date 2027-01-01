import React, { useEffect, useState } from "react";
import {
  Layers,
  PackageOpen,
  PackageCheck,
  ShieldAlert,
  Wand2,
  RefreshCw,
  AlertTriangle,
  Copy,
  Check,
  ShieldCheck,
  FolderOpen,
  Database,
  X,
} from "lucide-react";
import { api, fmtBytes } from "../api";
import type {
  AutoLabelPlan,
  CheckpolicyWithFixes,
  F2fsToolStatus,
  MetadataValidationReport,
  SelinuxFixSuggestion,
  SelinuxValidateWithFixes,
  SelinuxWorkspaceFiles,
  WorkspacePartitionRow,
} from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

type RightTab = "gate" | "f2fs" | "selinux";

const F2FS_CHIPS: Array<{
  key: keyof NonNullable<WorkspacePartitionRow["f2fs_info"]>["features"];
  label: string;
  cls: string;
}> = [
  { key: "ro", label: "RO", cls: "bg-amber-950/60 border-amber-700/70 text-amber-300" },
  { key: "compression", label: "Compress", cls: "bg-teal-950/60 border-teal-700/70 text-teal-300" },
  { key: "verity", label: "Verity", cls: "bg-sky-950/60 border-sky-700/70 text-sky-300" },
  { key: "encrypt", label: "Encrypt", cls: "bg-rose-950/60 border-rose-700/70 text-rose-300" },
  { key: "casefold", label: "Casefold", cls: "bg-emerald-950/60 border-emerald-700/70 text-emerald-300" },
];

export const PartitionsTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [rows, setRows] = useState<WorkspacePartitionRow[]>([]);
  const [f2fsTools, setF2fsTools] = useState<F2fsToolStatus | null>(null);
  const [f2fsBannerDismissed, setF2fsBannerDismissed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem("tsu.f2fsBannerDismissed") === "1";
    } catch {
      return false;
    }
  });
  const [selected, setSelected] = useState<string | null>(null);
  const [selectedRow, setSelectedRow] = useState<WorkspacePartitionRow | null>(null);
  const [rightTab, setRightTab] = useState<RightTab>("gate");

  // Metadata gate state
  const [validation, setValidation] = useState<MetadataValidationReport | null>(null);
  const [plan, setPlan] = useState<AutoLabelPlan | null>(null);

  // F2FS repack options
  const [f2fsSparse, setF2fsSparse] = useState(false);
  const [f2fsReadonly, setF2fsReadonly] = useState(true);

  // Interactive SELinux Rule Builder state
  const [seFiles, setSeFiles] = useState<SelinuxWorkspaceFiles | null>(null);
  const [sePolicyPath, setSePolicyPath] = useState("");
  const [seContextPath, setSeContextPath] = useState("");
  const [seMode, setSeMode] = useState<"file_contexts" | "service_contexts" | "property_contexts">("file_contexts");
  const [seConfPath, setSeConfPath] = useState("");
  const [checkfcRes, setCheckfcRes] = useState<SelinuxValidateWithFixes | null>(null);
  const [checkpolRes, setCheckpolRes] = useState<CheckpolicyWithFixes | null>(null);
  const [copiedIdx, setCopiedIdx] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    api.checkF2fsTools().then(setF2fsTools).catch(() => {});
    if (!activeSlug) return;
    try {
      const list = await api.listWorkspacePartitions(activeSlug);
      setRows(list);
      const discovered = await api.discoverSelinuxFiles(activeSlug).catch(() => null);
      if (discovered) {
        setSeFiles(discovered);
        if (!sePolicyPath && discovered.sepolicy_files[0]) setSePolicyPath(discovered.sepolicy_files[0]);
        if (!seContextPath && discovered.context_files[0]) setSeContextPath(discovered.context_files[0]);
        if (!seConfPath && discovered.conf_files[0]) setSeConfPath(discovered.conf_files[0]);
      }
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  useEffect(() => {
    refresh();
    setValidation(null);
    setPlan(null);
    setSelectedRow(null);
    setCheckfcRes(null);
    setCheckpolRes(null);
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

  const handleRepack = async (row: WorkspacePartitionRow, dryRun: boolean) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      const isF2fs = row.kind === "F2fs" || row.inner_kind === "F2fs";
      if (isF2fs) {
        await api.repackF2fs(activeSlug, row.name, dryRun, {
          target_size_bytes: row.f2fs_info?.total_bytes ?? null,
          label: row.f2fs_info?.volume_name || null,
          sparse: f2fsSparse,
          readonly: row.f2fs_info ? row.f2fs_info.features.ro : f2fsReadonly,
          compression: row.f2fs_info?.features.compression ?? false,
          casefold: row.f2fs_info?.features.casefold ?? false,
        });
      } else {
        await api.repackPartition(activeSlug, row.name, dryRun);
      }
      pushLog("sys", `Repack ${dryRun ? "(dry-run gate)" : ""} completed for ${row.name}`);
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
    setRightTab("gate");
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

  const handleRunCheckfc = async () => {
    if (!sePolicyPath.trim() || !seContextPath.trim()) {
      pushLog("err", "Select both a compiled binary sepolicy and a contexts file for checkfc.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.validateSelinuxContexts(sePolicyPath.trim(), [seContextPath.trim()], seMode, false);
      setCheckfcRes(res);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRunCheckpolicy = async () => {
    if (!activeSlug || !seConfPath.trim()) {
      pushLog("err", "Select a policy.conf file to validate via checkpolicy.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.runCheckpolicy(activeSlug, "compile_bin", seConfPath.trim(), "sepolicy.checkpolicy", 30);
      setCheckpolRes(res);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const copySnippet = (id: string, text: string) => {
    navigator.clipboard.writeText(text).catch(() => {});
    setCopiedIdx(id);
    window.setTimeout(() => setCopiedIdx((cur) => (cur === id ? null : cur)), 1600);
  };

  const allFixes: SelinuxFixSuggestion[] = [
    ...(checkfcRes?.fixes ?? []),
    ...(checkpolRes?.fixes ?? []),
  ];

  if (!activeSlug) {
    return (
      <div className="bg-[#11161d] border border-[#263241] rounded h-full flex items-center justify-center text-xs text-slate-500">
        Select an active project in Projects &amp; Source first.
      </div>
    );
  }

  const dismissF2fsBanner = () => {
    setF2fsBannerDismissed(true);
    try {
      window.localStorage.setItem("tsu.f2fsBannerDismissed", "1");
    } catch {
      // ignore storage quota/privacy mode
    }
  };

  const rescanF2fsBin = () => {
    setF2fsBannerDismissed(false);
    try {
      window.localStorage.removeItem("tsu.f2fsBannerDismissed");
    } catch {
      // ignore
    }
    refresh();
  };

  const missingF2fsCore = f2fsTools && (!f2fsTools.mkfs_f2fs || !f2fsTools.sload_f2fs);

  return (
    <div className="flex flex-col gap-2.5 h-full min-h-0">
      {/* Inline non-blocking, dismissible F2FS tools warning banner */}
      {missingF2fsCore && !f2fsBannerDismissed && (
        <div className="shrink-0 bg-amber-950/30 border border-amber-800/70 rounded px-3 py-2 flex items-start justify-between gap-3 text-[11px]">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="text-amber-200 font-medium">
                F2FS read/write binaries missing from <code className="font-mono text-amber-100">{f2fsTools.bin_dir}</code>
              </div>
              <div className="text-slate-300">
                Pure-Rust F2FS detection &amp; superblock inspection are active. To unpack/repack F2FS images, drop Windows{" "}
                <code className="font-mono text-amber-200">mkfs.f2fs.exe</code> (or{" "}
                <code className="font-mono text-amber-200">make_f2fs.exe</code>) and{" "}
                <code className="font-mono text-amber-200">sload.f2fs.exe</code> (plus optional{" "}
                <code className="font-mono text-slate-300">dump.f2fs.exe</code> /{" "}
                <code className="font-mono text-slate-300">fsck.f2fs.exe</code> &amp; runtime DLLs) into{" "}
                <code className="font-mono text-amber-100">bin/</code>.
              </div>
            </div>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              onClick={rescanF2fsBin}
              className="text-[10px] font-mono px-2 py-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-amber-800/70 text-amber-200"
            >
              Re-scan bin/
            </button>
            <button
              onClick={dismissF2fsBanner}
              title="Hide F2FS banner until Re-scan bin/"
              aria-label="Hide F2FS banner"
              className="p-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-amber-800/50 text-amber-300/80 hover:text-amber-100"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      <div className="grid grid-cols-12 gap-3 flex-1 min-h-0">
        {/* Left: Partition Table */}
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
                  <th className="py-1.5">FS / Features</th>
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
                {rows.map((r) => {
                  const isF2fs = r.kind === "F2fs" || r.inner_kind === "F2fs";
                  const activeChips = r.f2fs_info
                    ? F2FS_CHIPS.filter((c) => Boolean(r.f2fs_info?.features[c.key]))
                    : [];
                  return (
                    <tr
                      key={r.name}
                      onClick={() => {
                        setSelectedRow(r);
                        if (isF2fs && r.f2fs_info) {
                          setF2fsReadonly(r.f2fs_info.features.ro);
                          setRightTab("f2fs");
                        }
                      }}
                      className={`border-b border-[#1c2530] cursor-pointer transition-colors ${
                        selectedRow?.name === r.name ? "bg-[#18202a]" : "hover:bg-[#18202a]/50"
                      }`}
                    >
                      <td className="py-2 text-slate-100">
                        {r.name}
                        <div className="text-[10px] text-slate-500">{r.source}</div>
                      </td>
                      <td className="py-2 text-slate-300 whitespace-nowrap">{fmtBytes(r.size_bytes)}</td>
                      <td className="py-2">
                        <div className="flex flex-wrap items-center gap-1">
                          <span
                            className={`px-1.5 py-0.5 rounded border text-[10px] ${
                              isF2fs
                                ? "bg-teal-950/60 border-teal-700 text-teal-300 font-semibold"
                                : "bg-[#18202a] border-[#263241] text-sky-300"
                            }`}
                          >
                            {isF2fs
                              ? r.kind === "AndroidSparse"
                                ? "SPARSE · F2FS"
                                : "F2FS"
                              : r.inner_kind
                              ? `${r.kind} · ${r.inner_kind}`
                              : r.kind}
                          </span>
                          {activeChips.map((chip) => (
                            <span
                              key={chip.label}
                              className={`px-1 py-0.5 rounded border text-[9px] leading-none ${chip.cls}`}
                            >
                              {chip.label}
                            </span>
                          ))}
                        </div>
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
                      <td className="py-2 text-right space-x-1 font-sans whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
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
                              onClick={() => handleRepack(r, false)}
                              disabled={busy}
                              className="text-[11px] bg-emerald-700 hover:bg-emerald-600 text-white px-2 py-1 rounded inline-flex items-center gap-1"
                            >
                              <PackageCheck className="w-3 h-3" /> Repack
                            </button>
                          </>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Metadata Gate / F2FS Inspector / Interactive SELinux Rule Builder */}
        <div className="col-span-5 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
          <div className="flex items-center justify-between mb-2 pb-2 border-b border-[#263241] gap-1.5">
            <div className="inline-flex rounded border border-[#263241] bg-[#0b0f14] p-0.5 text-[11px]">
              <button
                onClick={() => setRightTab("gate")}
                className={`px-2 py-1 rounded inline-flex items-center gap-1 ${
                  rightTab === "gate" ? "bg-[#18202a] text-emerald-300 font-medium" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <ShieldAlert className="w-3 h-3" /> Gate
              </button>
              <button
                onClick={() => setRightTab("f2fs")}
                className={`px-2 py-1 rounded inline-flex items-center gap-1 ${
                  rightTab === "f2fs" ? "bg-[#18202a] text-teal-300 font-medium" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Database className="w-3 h-3" /> F2FS
              </button>
              <button
                onClick={() => setRightTab("selinux")}
                className={`px-2 py-1 rounded inline-flex items-center gap-1 ${
                  rightTab === "selinux" ? "bg-[#18202a] text-sky-300 font-medium" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <ShieldCheck className="w-3 h-3" /> SELinux Builder
              </button>
            </div>
            {rightTab === "gate" && selected && (
              <div className="flex gap-1">
                <button
                  onClick={() => handleAutoLabel(true)}
                  disabled={busy}
                  className="text-[10px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded"
                >
                  Preview
                </button>
                <button
                  onClick={() => handleAutoLabel(false)}
                  disabled={busy}
                  className="text-[10px] bg-emerald-600 hover:bg-emerald-500 text-white px-2 py-1 rounded flex items-center gap-1"
                >
                  <Wand2 className="w-3 h-3" /> Auto-Label
                </button>
              </div>
            )}
          </div>

          {/* Tab 1: fs_config / file_contexts Gate */}
          {rightTab === "gate" && (
            !validation ? (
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
            )
          )}

          {/* Tab 2: F2FS Superblock Inspector & Repack Flags */}
          {rightTab === "f2fs" && (
            <div className="flex-1 overflow-y-auto space-y-3 text-xs">
              {selectedRow?.f2fs_info ? (
                <>
                  <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-teal-300">{selectedRow.name}</span>
                      <span className="text-[10px] font-mono text-slate-400">
                        v{selectedRow.f2fs_info.major_ver}.{selectedRow.f2fs_info.minor_ver} · 0xF2F52010
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                      <div>
                        <div className="text-[10px] text-slate-500">Volume Name</div>
                        <div className="text-slate-100">{selectedRow.f2fs_info.volume_name || "(unnamed)"}</div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Block Size / Count</div>
                        <div className="text-slate-100">
                          {selectedRow.f2fs_info.block_size} B × {selectedRow.f2fs_info.block_count.toLocaleString()}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Total Size</div>
                        <div className="text-slate-100">{fmtBytes(selectedRow.f2fs_info.total_bytes)}</div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">CP Payload</div>
                        <div className="text-slate-100">{selectedRow.f2fs_info.cp_payload}</div>
                      </div>
                      <div className="col-span-2">
                        <div className="text-[10px] text-slate-500">UUID</div>
                        <div className="text-slate-300 break-all">{selectedRow.f2fs_info.uuid}</div>
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-500 mb-1">Superblock Feature Flags (0x{selectedRow.f2fs_info.features.raw.toString(16).toUpperCase()})</div>
                      <div className="flex flex-wrap gap-1">
                        {selectedRow.f2fs_info.features.names.length > 0 ? (
                          selectedRow.f2fs_info.features.names.map((name) => (
                            <span
                              key={name}
                              className="px-1.5 py-0.5 rounded bg-teal-950/50 border border-teal-800/70 text-teal-200 font-mono text-[10px]"
                            >
                              {name}
                            </span>
                          ))
                        ) : (
                          <span className="text-slate-500 font-mono text-[10px]">none</span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-2">
                    <div className="text-[11px] font-semibold text-slate-200">F2FS Repack Options</div>
                    <label className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={f2fsReadonly}
                        onChange={(e) => setF2fsReadonly(e.target.checked)}
                        className="accent-emerald-500"
                      />
                      Preserve <code className="font-mono text-amber-300">F2FS_FEATURE_RO</code> (read-only dynamic partition)
                    </label>
                    <label className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={f2fsSparse}
                        onChange={(e) => setF2fsSparse(e.target.checked)}
                        className="accent-emerald-500"
                      />
                      Emit Android sparse output (<code className="font-mono text-sky-300">-s</code> / verified sparse)
                    </label>
                  </div>
                </>
              ) : (
                <div className="text-slate-500 text-center py-8 px-3">
                  Select an F2FS partition image on the left to inspect its pure-Rust superblock fields (`volume_name`, `uuid`, `cp_payload`, and feature flags).
                </div>
              )}

              {f2fsTools && (
                <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <div className="text-[11px] font-semibold text-slate-200">F2FS Tooling Status (bin/)</div>
                    <button
                      onClick={rescanF2fsBin}
                      className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-300"
                    >
                      Re-scan bin/
                    </button>
                  </div>
                  <div className="grid grid-cols-2 gap-1.5 font-mono text-[10px]">
                    {[
                      [f2fsTools.mkfs_f2fs_binary ?? "mkfs.f2fs / make_f2fs", f2fsTools.mkfs_f2fs],
                      ["sload.f2fs.exe", f2fsTools.sload_f2fs],
                      ["fsck.f2fs.exe", f2fsTools.fsck_f2fs],
                      ["dump.f2fs.exe", f2fsTools.dump_f2fs],
                    ].map(([tool, ok]) => (
                      <div
                        key={tool as string}
                        className={`px-2 py-1 rounded border flex items-center justify-between ${
                          ok
                            ? "bg-emerald-950/40 border-emerald-800/70 text-emerald-300"
                            : "bg-[#11161d] border-[#263241] text-slate-400"
                        }`}
                      >
                        <span>{tool as string}</span>
                        <span>{ok ? "OK" : "MISSING"}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Tab 3: Interactive SELinux Rule Builder */}
          {rightTab === "selinux" && (
            <div className="flex-1 overflow-y-auto space-y-2.5 text-xs pr-0.5">
              {/* checkfc section */}
              <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-semibold text-sky-300">Context Validator (checkfc.exe)</span>
                  <select
                    value={seMode}
                    onChange={(e) => setSeMode(e.target.value as typeof seMode)}
                    className="bg-[#11161d] border border-[#263241] rounded px-1.5 py-0.5 text-[10px] font-mono text-slate-200"
                  >
                    <option value="file_contexts">file_contexts</option>
                    <option value="service_contexts">service_contexts (-s)</option>
                    <option value="property_contexts">property_contexts (-p)</option>
                  </select>
                </div>

                <div className="space-y-1.5">
                  <div className="flex gap-1">
                    <input
                      value={sePolicyPath}
                      onChange={(e) => setSePolicyPath(e.target.value)}
                      list="sepolicy-list"
                      placeholder="Compiled binary sepolicy path..."
                      className="flex-1 bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[10px] font-mono text-slate-200"
                    />
                    <datalist id="sepolicy-list">
                      {seFiles?.sepolicy_files.map((p) => (
                        <option key={p} value={p} />
                      ))}
                    </datalist>
                    <button
                      onClick={async () => {
                        const f = await api.pickFile("Select compiled sepolicy");
                        if (f) setSePolicyPath(f);
                      }}
                      className="px-1.5 py-1 rounded bg-[#18202a] border border-[#263241] text-slate-300"
                      title="Browse sepolicy"
                    >
                      <FolderOpen className="w-3 h-3" />
                    </button>
                  </div>

                  <div className="flex gap-1">
                    <input
                      value={seContextPath}
                      onChange={(e) => setSeContextPath(e.target.value)}
                      list="contexts-list"
                      placeholder="file_contexts / service_contexts path..."
                      className="flex-1 bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[10px] font-mono text-slate-200"
                    />
                    <datalist id="contexts-list">
                      {seFiles?.context_files.map((p) => (
                        <option key={p} value={p} />
                      ))}
                    </datalist>
                    <button
                      onClick={async () => {
                        const f = await api.pickFile("Select contexts file");
                        if (f) setSeContextPath(f);
                      }}
                      className="px-1.5 py-1 rounded bg-[#18202a] border border-[#263241] text-slate-300"
                      title="Browse contexts file"
                    >
                      <FolderOpen className="w-3 h-3" />
                    </button>
                  </div>
                </div>

                <button
                  onClick={handleRunCheckfc}
                  disabled={busy}
                  className="w-full py-1 rounded bg-sky-700/80 hover:bg-sky-600 text-white text-[11px] font-medium disabled:opacity-40"
                >
                  Run checkfc &amp; Generate Fix Previews
                </button>

                {checkfcRes && (
                  <div
                    className={`rounded border p-2 text-[10px] font-mono ${
                      checkfcRes.validation.ok
                        ? "bg-emerald-950/30 border-emerald-800 text-emerald-300"
                        : "bg-rose-950/30 border-rose-800 text-rose-300"
                    }`}
                  >
                    <div>
                      checkfc exit {checkfcRes.validation.exit_code} ·{" "}
                      {checkfcRes.validation.ok ? "ALL CONTEXTS VALID" : `${checkfcRes.validation.diagnostics.length} issue(s)`}
                    </div>
                    {checkfcRes.validation.diagnostics.slice(0, 5).map((d, idx) => (
                      <div key={idx} className="text-slate-300 mt-0.5 break-all">
                        {d.line ? `L${d.line}: ` : ""}
                        {d.message}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* checkpolicy section */}
              <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-1.5">
                <div className="text-[11px] font-semibold text-amber-300">Policy Compiler Check (checkpolicy.exe)</div>
                <div className="flex gap-1">
                  <input
                    value={seConfPath}
                    onChange={(e) => setSeConfPath(e.target.value)}
                    list="conf-list"
                    placeholder="policy.conf path inside projects/..."
                    className="flex-1 bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[10px] font-mono text-slate-200"
                  />
                  <datalist id="conf-list">
                    {seFiles?.conf_files.map((p) => (
                      <option key={p} value={p} />
                    ))}
                  </datalist>
                  <button
                    onClick={handleRunCheckpolicy}
                    disabled={busy || !seConfPath.trim()}
                    className="px-2.5 py-1 rounded bg-amber-700/80 hover:bg-amber-600 text-white text-[10px] font-medium disabled:opacity-40"
                  >
                    Check Policy
                  </button>
                </div>
                {checkpolRes && (
                  <div
                    className={`rounded border p-1.5 text-[10px] font-mono ${
                      checkpolRes.result.ok
                        ? "bg-emerald-950/30 border-emerald-800 text-emerald-300"
                        : "bg-rose-950/30 border-rose-800 text-rose-300"
                    }`}
                  >
                    {checkpolRes.result.ok
                      ? `Compiled OK (${checkpolRes.result.output_bytes} B)`
                      : checkpolRes.result.stderr.slice(0, 320) || `Exit ${checkpolRes.result.exit_code}`}
                  </div>
                )}
              </div>

              {/* One-click Copyable Fix Previews */}
              {allFixes.length > 0 && (
                <div className="space-y-2">
                  <div className="text-[11px] font-semibold text-emerald-300">
                    Reviewable Fix Snippets ({allFixes.length})
                  </div>
                  {allFixes.map((fix, idx) => {
                    const id = `fix-${idx}`;
                    return (
                      <div key={id} className="bg-[#0b0f14] border border-emerald-800/60 rounded p-2 space-y-1.5">
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <div className="text-[11px] font-medium text-slate-100">{fix.title}</div>
                            <div className="text-[10px] text-slate-400">{fix.explanation}</div>
                          </div>
                          <span className="shrink-0 text-[9px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241] text-sky-300">
                            {fix.target_kind}
                          </span>
                        </div>
                        <pre className="bg-[#11161d] border border-[#263241] rounded p-2 text-[10px] font-mono text-emerald-200 overflow-x-auto whitespace-pre-wrap">
                          {fix.snippet}
                        </pre>
                        <div className="flex items-center justify-between text-[10px]">
                          <span className="font-mono text-slate-500">
                            {fix.target_file ? `${fix.target_file}${fix.line ? `:${fix.line}` : ""}` : "Review before applying"}
                          </span>
                          <button
                            onClick={() => copySnippet(id, fix.snippet)}
                            className="px-2 py-0.5 rounded bg-emerald-700/80 hover:bg-emerald-600 text-white inline-flex items-center gap-1"
                          >
                            {copiedIdx === id ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                            {copiedIdx === id ? "Copied" : "Copy Snippet"}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
