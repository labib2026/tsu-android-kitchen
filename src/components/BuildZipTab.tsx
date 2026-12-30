import React, { useEffect, useState } from "react";
import { PackagePlus, Eye, RefreshCw, AlertTriangle, CheckCircle2, FileCode2 } from "lucide-react";
import pkg from "../../package.json";
import { api, fmtBytes } from "../api";
import type { FlashableZipResult, ZipCandidateImage } from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

export const BuildZipTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [candidates, setCandidates] = useState<ZipCandidateImage[]>([]);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [zipName, setZipName] = useState("tsu_custom_rom.zip");
  const [romName, setRomName] = useState("TSU Custom ROM");
  const [versionStr, setVersionStr] = useState(pkg.version);
  const [deviceAssert, setDeviceAssert] = useState("");
  const [blockBase, setBlockBase] = useState("/dev/block/bootdevice/by-name");
  const [wipeNote, setWipeNote] = useState(true);
  const [preview, setPreview] = useState<FlashableZipResult | null>(null);
  const [busy, setBusy] = useState(false);

  const loadCandidates = async (slug: string) => {
    try {
      const list = await api.listZipCandidates(slug);
      setCandidates(list);
      const next: Record<string, boolean> = {};
      for (const c of list) {
        if (c.valid && (c.partition_name === "boot" || c.partition_name === "vendor" || c.partition_name === "system")) {
          next[c.filename] = true;
        }
      }
      setSelected(next);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  useEffect(() => {
    setPreview(null);
    if (activeSlug) {
      setZipName(`tsu_${activeSlug}_v${pkg.version}.zip`);
      loadCandidates(activeSlug);
    } else {
      setCandidates([]);
      setSelected({});
    }
  }, [activeSlug]);

  const buildConfig = (dryRun: boolean) => ({
    zip_name: zipName.trim() || "tsu_custom_rom.zip",
    partitions: candidates.filter((c) => selected[c.filename]).map((c) => c.filename),
    rom_name: romName.trim() || "TSU Custom ROM",
    version_str: versionStr.trim() || pkg.version,
    device_assert: deviceAssert.trim() || null,
    block_base: blockBase.trim() || "/dev/block/bootdevice/by-name",
    wipe_note: wipeNote,
    dry_run: dryRun,
  });

  const handlePreview = async () => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      const res = await api.previewFlashableZip(activeSlug, buildConfig(true));
      setPreview(res);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleBuild = async () => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      const res = await api.buildFlashableZip(activeSlug, buildConfig(false));
      setPreview(res);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const selectedCount = candidates.filter((c) => selected[c.filename]).length;

  if (!activeSlug) {
    return (
      <div className="bg-[#11161d] border border-[#263241] rounded h-full flex items-center justify-center text-xs text-slate-500">
        Select an active project in Projects &amp; Source first.
      </div>
    );
  }

  return (
    <div className="grid grid-cols-12 gap-3 h-full">
      {/* Left: Config & Image selector */}
      <div className="col-span-6 flex flex-col gap-3 min-h-0">
        <div className="bg-[#11161d] border border-[#263241] rounded p-3 space-y-2">
          <div className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <PackagePlus className="w-3.5 h-3.5 text-emerald-400" />
            ROM Metadata (TWRP / OrangeFox Zip)
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <label className="space-y-1">
              <span className="text-[10px] text-slate-400">Output Zip Filename</span>
              <input
                value={zipName}
                onChange={(e) => setZipName(e.target.value)}
                className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono focus:outline-none focus:border-emerald-500"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[10px] text-slate-400">ROM Name</span>
              <input
                value={romName}
                onChange={(e) => setRomName(e.target.value)}
                className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 focus:outline-none focus:border-emerald-500"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[10px] text-slate-400">Version String</span>
              <input
                value={versionStr}
                onChange={(e) => setVersionStr(e.target.value)}
                className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono focus:outline-none focus:border-emerald-500"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[10px] text-slate-400">Device Assert (Optional)</span>
              <input
                value={deviceAssert}
                onChange={(e) => setDeviceAssert(e.target.value)}
                placeholder="e.g. j4primelte (blank = skip)"
                className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono focus:outline-none focus:border-emerald-500"
              />
            </label>
          </div>
          <label className="block space-y-1 text-xs">
            <span className="text-[10px] text-slate-400">Block Device Base Path</span>
            <input
              value={blockBase}
              onChange={(e) => setBlockBase(e.target.value)}
              className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono focus:outline-none focus:border-emerald-500"
            />
          </label>
          <label className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer pt-0.5">
            <input
              type="checkbox"
              checked={wipeNote}
              onChange={(e) => setWipeNote(e.target.checked)}
            />
            Include Cache / Dalvik wipe reminder in updater-script
          </label>
        </div>

        <div className="bg-[#11161d] border border-[#263241] rounded p-3 flex-1 min-h-0 flex flex-col">
          <div className="flex items-center justify-between border-b border-[#263241] pb-2 mb-2">
            <span className="text-xs uppercase tracking-wider text-slate-300">
              Select Images ({selectedCount}/{candidates.length})
            </span>
            <button
              onClick={() => activeSlug && loadCandidates(activeSlug)}
              className="text-xs text-slate-400 hover:text-slate-100 flex items-center gap-1"
            >
              <RefreshCw className="w-3 h-3" /> Refresh
            </button>
          </div>
          <div className="flex-1 overflow-y-auto space-y-1">
            {candidates.length === 0 && (
              <div className="text-xs text-slate-500 py-8 text-center">
                No flashable images found in out/ or work/images/.
              </div>
            )}
            {candidates.map((c) => (
              <label
                key={c.filename}
                className={`flex items-center justify-between p-2 rounded border text-xs font-mono cursor-pointer ${
                  c.valid
                    ? "bg-[#0b0f14] border-[#263241] hover:border-slate-500"
                    : "bg-rose-950/20 border-rose-900/60"
                }`}
              >
                <span className="flex items-center gap-2 min-w-0">
                  <input
                    type="checkbox"
                    disabled={!c.valid}
                    checked={!!selected[c.filename]}
                    onChange={(e) =>
                      setSelected((prev) => ({ ...prev, [c.filename]: e.target.checked }))
                    }
                  />
                  <span className="truncate text-slate-100">{c.filename}</span>
                  <span
                    className={`text-[10px] px-1.5 py-0.5 rounded border shrink-0 ${
                      c.source_folder === "out"
                        ? "bg-emerald-950 text-emerald-300 border-emerald-800"
                        : "bg-[#18202a] text-slate-400 border-[#263241]"
                    }`}
                  >
                    {c.source_folder}
                  </span>
                </span>
                <span className="text-[10px] text-slate-400 shrink-0 ml-2 flex items-center gap-1.5">
                  <span>{c.kind}</span>
                  <span>{fmtBytes(c.size_bytes)}</span>
                </span>
              </label>
            ))}
          </div>

          <div className="flex gap-2 mt-2 pt-2 border-t border-[#263241]">
            <button
              onClick={handlePreview}
              disabled={busy || selectedCount === 0}
              className="flex-1 bg-[#18202a] hover:bg-[#222d3b] disabled:opacity-40 border border-[#263241] text-xs py-1.5 rounded inline-flex items-center justify-center gap-1.5"
            >
              <Eye className="w-3.5 h-3.5" /> Dry-Run Preview
            </button>
            <button
              onClick={handleBuild}
              disabled={busy || selectedCount === 0}
              className="flex-1 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-medium py-1.5 rounded inline-flex items-center justify-center gap-1.5"
            >
              <PackagePlus className="w-3.5 h-3.5" /> Build Flashable Zip
            </button>
          </div>
        </div>
      </div>

      {/* Right: Script preview & warnings */}
      <div className="col-span-6 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="flex items-center justify-between border-b border-[#263241] pb-2 mb-2">
          <span className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <FileCode2 className="w-3.5 h-3.5 text-sky-400" />
            updater-script Preview &amp; Package Plan
          </span>
          {preview && (
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241] text-slate-300">
              {preview.dry_run ? "DRY-RUN" : "BUILT"} · {fmtBytes(preview.estimated_size_bytes)}
            </span>
          )}
        </div>

        {!preview ? (
          <div className="flex-1 flex items-center justify-center text-xs text-slate-500 text-center px-6">
            Click &quot;Dry-Run Preview&quot; to inspect the generated Edify updater-script (LF), ZIP64 entries, and pre-package warnings before writing to out/.
          </div>
        ) : (
          <div className="flex-1 flex flex-col gap-2 min-h-0 overflow-y-auto">
            {preview.output_zip && (
              <div className="bg-emerald-950/30 border border-emerald-800/70 rounded p-2 text-[11px] font-mono text-emerald-300 space-y-0.5">
                <div className="flex items-center gap-1.5 font-sans font-semibold">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Output Written
                </div>
                <div className="break-all">{preview.output_zip}</div>
                {preview.sha256 && <div className="text-[10px] text-slate-300">SHA-256: {preview.sha256}</div>}
              </div>
            )}

            {preview.warnings.length > 0 && (
              <div className="bg-amber-950/30 border border-amber-800/70 rounded p-2 text-[11px] text-amber-300 space-y-1">
                <div className="flex items-center gap-1.5 font-semibold">
                  <AlertTriangle className="w-3.5 h-3.5" /> Pre-Package Warnings ({preview.warnings.length})
                </div>
                {preview.warnings.map((w, idx) => (
                  <div key={idx} className="font-mono text-[10px] text-amber-200">
                    • {w}
                  </div>
                ))}
              </div>
            )}

            <pre className="flex-1 bg-[#0b0f14] border border-[#263241] rounded p-2.5 text-[11px] font-mono text-slate-200 overflow-y-auto whitespace-pre-wrap">
              {preview.updater_script}
            </pre>

            <div className="bg-[#0b0f14] border border-[#263241] rounded p-2 max-h-36 overflow-y-auto">
              <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                ZIP Entries ({preview.planned_entries.length})
              </div>
              <div className="space-y-0.5 font-mono text-[10px]">
                {preview.planned_entries.map((e) => (
                  <div key={e.archive_path} className="flex justify-between text-slate-300">
                    <span className="truncate">{e.archive_path}</span>
                    <span className="text-slate-500 shrink-0 ml-2">
                      {e.compression} · {e.permissions} · {fmtBytes(e.size_bytes)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
