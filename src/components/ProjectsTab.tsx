import React, { useEffect, useState } from "react";
import {
  FolderPlus,
  ShieldCheck,
  ShieldAlert,
  Upload,
  RotateCcw,
  RefreshCw,
  Lock,
  Archive,
  PackageOpen,
  X,
} from "lucide-react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { api, fmtBytes } from "../api";
import type {
  ProjectMeta,
  ProjectSummary,
  SamsungTarInspection,
  StockVerificationReport,
} from "../types";

interface Props {
  projects: ProjectSummary[];
  activeSlug: string | null;
  onSelect: (slug: string) => void;
  onRefreshProjects: () => Promise<void>;
  pushLog: (stream: string, line: string) => void;
}

const SOURCE_EXTENSIONS = ["zip", "bin", "img", "tar", "md5", "lz4"];

function isSamsungTarName(p: string): boolean {
  const low = p.toLowerCase();
  return low.endsWith(".tar.md5") || low.endsWith(".tar");
}

function isStandaloneLz4Name(p: string): boolean {
  return p.toLowerCase().endsWith(".lz4");
}

export const ProjectsTab: React.FC<Props> = ({
  projects,
  activeSlug,
  onSelect,
  onRefreshProjects,
  pushLog,
}) => {
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [detail, setDetail] = useState<ProjectMeta | null>(null);
  const [verify, setVerify] = useState<StockVerificationReport | null>(null);
  const [busy, setBusy] = useState(false);

  // Samsung Odin .tar.md5 / .tar / .img.lz4 state
  const [odinInfo, setOdinInfo] = useState<SamsungTarInspection | null>(null);
  const [selectedEntries, setSelectedEntries] = useState<Record<string, boolean>>({});
  const [verifyMd5OnExtract, setVerifyMd5OnExtract] = useState(true);
  const [lz4SourcePath, setLz4SourcePath] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const loadDetail = async (target: string) => {
    try {
      const [m, v] = await Promise.all([
        api.getProjectDetail(target),
        api.verifyProjectStock(target),
      ]);
      setDetail(m);
      setVerify(v);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  useEffect(() => {
    if (activeSlug) {
      loadDetail(activeSlug);
    } else {
      setDetail(null);
      setVerify(null);
    }
    setOdinInfo(null);
    setLz4SourcePath(null);
  }, [activeSlug]);

  const openOdinOrLz4Path = async (filePath: string) => {
    if (isSamsungTarName(filePath)) {
      setLz4SourcePath(null);
      setBusy(true);
      try {
        pushLog("sys", `Inspecting Samsung Odin archive: ${filePath}`);
        const info = await api.inspectSamsungTar(filePath);
        setOdinInfo(info);
        const sel: Record<string, boolean> = {};
        for (const e of info.entries) {
          sel[e.entry_name] = true;
        }
        setSelectedEntries(sel);
      } catch (e) {
        pushLog("err", String(e));
      } finally {
        setBusy(false);
      }
    } else if (isStandaloneLz4Name(filePath)) {
      setOdinInfo(null);
      setLz4SourcePath(filePath);
    }
  };

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    try {
      getCurrentWebview()
        .onDragDropEvent(async (event) => {
          if (event.payload.type === "over" || event.payload.type === "enter") {
            setDragActive(true);
          } else if (event.payload.type === "leave") {
            setDragActive(false);
          } else if (event.payload.type === "drop") {
            setDragActive(false);
            const dropped = event.payload.paths?.[0];
            if (!dropped || !activeSlug) return;
            if (isSamsungTarName(dropped) || isStandaloneLz4Name(dropped)) {
              await openOdinOrLz4Path(dropped);
            } else {
              setBusy(true);
              try {
                await api.importStockFile(activeSlug, dropped);
                await loadDetail(activeSlug);
                await onRefreshProjects();
              } catch (e) {
                pushLog("err", String(e));
              } finally {
                setBusy(false);
              }
            }
          }
        })
        .then((fn) => {
          unlisten = fn;
        })
        .catch(() => {});
    } catch {
      // Non-Tauri browser preview no-op
    }
    return () => {
      if (unlisten) unlisten();
    };
  }, [activeSlug]);

  const handleCreate = async () => {
    const clean = slug.trim();
    if (!clean) return;
    setBusy(true);
    try {
      await api.createProject(clean, name.trim() || clean);
      setSlug("");
      setName("");
      await onRefreshProjects();
      onSelect(clean);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleImport = async () => {
    if (!activeSlug) return;
    const file = await api.pickFile(
      "Firmware Source (.zip, payload.bin, super.img, *.img, *.tar.md5, *.tar, *.img.lz4)",
      SOURCE_EXTENSIONS
    );
    if (!file) return;
    setBusy(true);
    try {
      await api.importStockFile(activeSlug, file);
      await loadDetail(activeSlug);
      await onRefreshProjects();
      if (isSamsungTarName(file) || isStandaloneLz4Name(file)) {
        const stockPath = await api.getProjectStockPath(
          activeSlug,
          file.split(/[\\/]/).pop() ?? file
        );
        await openOdinOrLz4Path(stockPath);
      }
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handlePickSamsungArchive = async () => {
    if (!activeSlug) return;
    const file = await api.pickFile(
      "Samsung Odin Archive (.tar.md5, .tar, .img.lz4)",
      ["md5", "tar", "lz4"]
    );
    if (!file) return;
    await openOdinOrLz4Path(file);
  };

  const handleExtractSamsungTar = async () => {
    if (!activeSlug || !odinInfo) return;
    const chosen = odinInfo.entries
      .filter((e) => selectedEntries[e.entry_name])
      .map((e) => e.entry_name);
    if (chosen.length === 0) return;
    setBusy(true);
    try {
      await api.unpackSamsungTar(activeSlug, odinInfo.path, chosen, verifyMd5OnExtract);
      await onRefreshProjects();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleDecompressSingleLz4 = async () => {
    if (!activeSlug || !lz4SourcePath) return;
    setBusy(true);
    try {
      const rec = await api.decompressLz4(activeSlug, lz4SourcePath);
      pushLog(
        "sys",
        `Decompressed ${rec.entry_name} -> work/images/${rec.output_filename} (${fmtBytes(
          rec.decompressed_size
        )})`
      );
      await onRefreshProjects();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleInspectFromStock = async (filename: string) => {
    if (!activeSlug) return;
    try {
      const p = await api.getProjectStockPath(activeSlug, filename);
      await openOdinOrLz4Path(p);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  const handleRestore = async (filename: string) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      await api.restorePartitionFromStock(activeSlug, filename);
      await onRefreshProjects();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleAllOdinEntries = (checked: boolean) => {
    if (!odinInfo) return;
    const next: Record<string, boolean> = {};
    for (const e of odinInfo.entries) {
      next[e.entry_name] = checked;
    }
    setSelectedEntries(next);
  };

  const selectedCount = odinInfo
    ? odinInfo.entries.filter((e) => selectedEntries[e.entry_name]).length
    : 0;

  return (
    <div className="grid grid-cols-12 gap-3 h-full">
      {/* Left: Create & List */}
      <div className="col-span-5 flex flex-col gap-3 min-h-0">
        <div className="bg-[#11161d] border border-[#263241] rounded p-3">
          <div className="text-xs uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
            <FolderPlus className="w-3.5 h-3.5 text-emerald-400" />
            New Project
          </div>
          <div className="grid grid-cols-2 gap-2">
            <input
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
              placeholder="slug (e.g. galaxy_j4_prime)"
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1.5 text-xs focus:outline-none focus:border-emerald-500"
            />
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Display Name"
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1.5 text-xs focus:outline-none focus:border-emerald-500"
            />
          </div>
          <button
            onClick={handleCreate}
            disabled={busy || !slug.trim()}
            className="mt-2 w-full bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-medium py-1.5 rounded transition-colors"
          >
            Create Project
          </button>
        </div>

        <div className="bg-[#11161d] border border-[#263241] rounded p-3 flex-1 min-h-0 flex flex-col">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs uppercase tracking-wider text-slate-400">
              Projects ({projects.length})
            </span>
            <button
              onClick={onRefreshProjects}
              className="text-xs text-slate-400 hover:text-slate-200 flex items-center gap-1"
            >
              <RefreshCw className="w-3 h-3" /> Refresh
            </button>
          </div>
          <div className="overflow-y-auto space-y-1.5 flex-1">
            {projects.length === 0 && (
              <div className="text-xs text-slate-500 py-6 text-center">
                No projects yet. Create one above.
              </div>
            )}
            {projects.map((p) => {
              const selected = p.slug === activeSlug;
              return (
                <button
                  key={p.slug}
                  onClick={() => onSelect(p.slug)}
                  className={`w-full text-left p-2 rounded border transition-colors ${
                    selected
                      ? "bg-[#18202a] border-emerald-500/70"
                      : "bg-[#0b0f14] border-[#263241] hover:border-slate-500"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-100">{p.name}</span>
                    {p.stock_verified ? (
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 flex items-center gap-1">
                        <ShieldCheck className="w-3 h-3" /> Verified
                      </span>
                    ) : (
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800 flex items-center gap-1">
                        <ShieldAlert className="w-3 h-3" /> Check
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5 flex items-center justify-between">
                    <span>{p.slug}</span>
                    <span>
                      {p.stock_file_count} stock · {p.work_image_count} img · {p.unpacked_partition_count} dir
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Right: Stock detail & Samsung Odin inline card */}
      <div
        className={`col-span-7 bg-[#11161d] border rounded p-3 flex flex-col min-h-0 transition-colors ${
          dragActive ? "border-emerald-500 bg-emerald-950/10" : "border-[#263241]"
        }`}
      >
        {!detail ? (
          <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
            Select or create a project to manage read-only stock/ originals and Samsung Odin archives.
          </div>
        ) : (
          <>
            <div className="flex items-center justify-between border-b border-[#263241] pb-2 mb-2.5 gap-2">
              <div className="min-w-0">
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  {detail.name}
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] text-slate-300 border border-[#263241]">
                    {detail.slug}
                  </span>
                </h2>
                <div className="text-[11px] text-slate-400 flex items-center gap-1 mt-0.5 truncate">
                  <Lock className="w-3 h-3 text-emerald-400 shrink-0" />
                  stock/: read-only · Drop or pick .zip, payload.bin, super.img, .tar.md5, .img.lz4
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  onClick={() => activeSlug && loadDetail(activeSlug)}
                  disabled={busy}
                  className="bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-xs px-2 py-1.5 rounded flex items-center gap-1"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" /> Verify
                </button>
                <button
                  onClick={handlePickSamsungArchive}
                  disabled={busy}
                  className="bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-xs px-2 py-1.5 rounded flex items-center gap-1 text-sky-300"
                >
                  <Archive className="w-3.5 h-3.5" /> Odin .tar.md5 / .lz4
                </button>
                <button
                  onClick={handleImport}
                  disabled={busy}
                  className="bg-emerald-600 hover:bg-emerald-500 text-white text-xs px-2.5 py-1.5 rounded flex items-center gap-1"
                >
                  <Upload className="w-3.5 h-3.5" /> Import Stock
                </button>
              </div>
            </div>

            {/* Inline Samsung Odin .tar.md5 / .tar Card */}
            {odinInfo && (
              <div className="mb-2.5 bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Archive className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                    <span className="text-xs font-mono font-semibold text-slate-100 truncate">
                      {odinInfo.path.split(/[\\/]/).pop()}
                    </span>
                    <span className="text-[11px] font-mono text-slate-400 shrink-0">
                      ({fmtBytes(odinInfo.size_bytes)})
                    </span>
                    {odinInfo.md5.verified === true && (
                      <span
                        className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 shrink-0"
                        title={`MD5: ${odinInfo.md5.actual_md5 ?? ""}`}
                      >
                        MD5 Verified ({odinInfo.md5.actual_md5?.slice(0, 8)}…)
                      </span>
                    )}
                    {odinInfo.md5.verified === false && (
                      <span
                        className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-rose-950 text-rose-300 border border-rose-800 shrink-0"
                        title={`Expected ${odinInfo.md5.expected_md5}, got ${odinInfo.md5.actual_md5}`}
                      >
                        MD5 MISMATCH
                      </span>
                    )}
                    {odinInfo.md5.verified === null && (
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] text-slate-300 border border-[#263241] shrink-0">
                        Plain .tar (No MD5 Trailer)
                      </span>
                    )}
                  </div>
                  <button
                    onClick={() => setOdinInfo(null)}
                    className="text-slate-500 hover:text-slate-200 p-0.5"
                    title="Close Odin inspector"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="max-h-36 overflow-y-auto border border-[#1c2530] rounded divide-y divide-[#1c2530]">
                  {odinInfo.entries.map((entry) => (
                    <label
                      key={entry.entry_name}
                      className="flex items-center justify-between px-2 py-1 text-[11px] font-mono hover:bg-[#18202a]/60 cursor-pointer"
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <input
                          type="checkbox"
                          checked={!!selectedEntries[entry.entry_name]}
                          onChange={(e) =>
                            setSelectedEntries((prev) => ({
                              ...prev,
                              [entry.entry_name]: e.target.checked,
                            }))
                          }
                        />
                        <span className="text-slate-200 truncate">{entry.entry_name}</span>
                        {entry.is_lz4 && (
                          <span className="text-[10px] px-1 rounded bg-sky-950 text-sky-300 border border-sky-800">
                            LZ4 → {entry.output_name}
                          </span>
                        )}
                      </span>
                      <span className="text-slate-400 shrink-0 ml-2">
                        {fmtBytes(entry.compressed_size)}
                      </span>
                    </label>
                  ))}
                </div>

                <div className="flex items-center justify-between gap-2 pt-0.5 text-[11px]">
                  <div className="flex items-center gap-3">
                    <button
                      onClick={() => toggleAllOdinEntries(true)}
                      className="text-slate-400 hover:text-slate-100 underline"
                    >
                      All
                    </button>
                    <button
                      onClick={() => toggleAllOdinEntries(false)}
                      className="text-slate-400 hover:text-slate-100 underline"
                    >
                      None
                    </button>
                    <label className="flex items-center gap-1.5 text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={verifyMd5OnExtract}
                        onChange={(e) => setVerifyMd5OnExtract(e.target.checked)}
                      />
                      Verify MD5 on extract
                    </label>
                  </div>
                  <button
                    onClick={handleExtractSamsungTar}
                    disabled={busy || selectedCount === 0}
                    className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-medium px-3 py-1 rounded inline-flex items-center gap-1.5"
                  >
                    <PackageOpen className="w-3.5 h-3.5" />
                    Extract {selectedCount}/{odinInfo.entries.length} to work/images/
                  </button>
                </div>
              </div>
            )}

            {/* Inline Standalone .img.lz4 Card */}
            {lz4SourcePath && (
              <div className="mb-2.5 bg-[#0b0f14] border border-[#263241] rounded p-2.5 flex items-center justify-between gap-2">
                <div className="text-xs font-mono text-slate-200 truncate">
                  <span className="text-sky-400 mr-1.5">[LZ4 Frame]</span>
                  {lz4SourcePath.split(/[\\/]/).pop()}
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    onClick={handleDecompressSingleLz4}
                    disabled={busy}
                    className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs px-2.5 py-1 rounded inline-flex items-center gap-1"
                  >
                    <PackageOpen className="w-3.5 h-3.5" /> Extract to work/images/
                  </button>
                  <button
                    onClick={() => setLz4SourcePath(null)}
                    className="text-slate-500 hover:text-slate-200 p-0.5"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}

            <div className="flex-1 overflow-y-auto">
              <table className="w-full text-xs border-collapse">
                <thead>
                  <tr className="text-left text-[11px] text-slate-400 border-b border-[#263241]">
                    <th className="py-1.5 pr-2">Filename</th>
                    <th className="py-1.5 pr-2">Size</th>
                    <th className="py-1.5 pr-2">SHA-256</th>
                    <th className="py-1.5 pr-2">Status</th>
                    <th className="py-1.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="font-mono text-[11px]">
                  {detail.stock_files.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-slate-500 font-sans">
                        No files imported into stock/. Click &quot;Import Stock&quot; or &quot;Odin .tar.md5 / .lz4&quot; above, or drop firmware files here.
                      </td>
                    </tr>
                  )}
                  {detail.stock_files.map((f) => {
                    const st = verify?.files.find((x) => x.filename === f.filename);
                    const isOdinOrLz4 =
                      isSamsungTarName(f.filename) || isStandaloneLz4Name(f.filename);
                    return (
                      <tr key={f.filename} className="border-b border-[#1c2530] hover:bg-[#18202a]/50">
                        <td className="py-2 pr-2 text-slate-100">{f.filename}</td>
                        <td className="py-2 pr-2 text-slate-300">{fmtBytes(f.size_bytes)}</td>
                        <td className="py-2 pr-2 text-slate-400" title={f.sha256}>
                          {f.sha256.slice(0, 16)}…
                        </td>
                        <td className="py-2 pr-2">
                          {st?.ok ? (
                            <span className="text-emerald-400">OK</span>
                          ) : (
                            <span className="text-rose-400">{st?.reason ?? "Unchecked"}</span>
                          )}
                        </td>
                        <td className="py-2 text-right space-x-1">
                          {isOdinOrLz4 && (
                            <button
                              onClick={() => handleInspectFromStock(f.filename)}
                              disabled={busy}
                              className="font-sans text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-sky-300 px-2 py-1 rounded inline-flex items-center gap-1"
                            >
                              <PackageOpen className="w-3 h-3" /> Extract
                            </button>
                          )}
                          <button
                            onClick={() => handleRestore(f.filename)}
                            disabled={busy}
                            className="font-sans text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded inline-flex items-center gap-1"
                          >
                            <RotateCcw className="w-3 h-3" /> Restore
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
