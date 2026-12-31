import React, { useEffect, useMemo, useState } from "react";
import {
  Cpu,
  Shield,
  FileCode2,
  RefreshCw,
  FolderOpen,
  PackageOpen,
  PackageCheck,
  Layers,
  FilePlus2,
  AlertTriangle,
  Search,
  SlidersHorizontal,
} from "lucide-react";
import { api, fmtBytes } from "../api";
import type {
  AvbRepackMode,
  BootFileRow,
  BootImageType,
  BootRepackV2Result,
  BootUnpackV2Result,
  DtbExtractResult,
  FstabPatchOptions,
  FstabPatchResult,
  RamdiskCodec,
  RamdiskManifest,
  VbmetaInfo,
} from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

type LabView = "header" | "ramdisk" | "fstab" | "rc";

const CODEC_LABELS: Record<RamdiskCodec, string> = {
  gzip: "GZIP",
  lz4_legacy: "LZ4-Legacy",
  lz4_frame: "LZ4-Frame",
  xz: "XZ",
  zstd: "ZSTD",
  bzip2: "BZIP2",
  raw_cpio: "RAW CPIO",
  none: "NONE",
  unknown: "UNKNOWN",
};

const TYPE_BADGES: Record<BootImageType, { label: string; cls: string }> = {
  boot: { label: "BOOT", cls: "bg-emerald-950/60 border-emerald-700 text-emerald-300" },
  init_boot: { label: "INIT_BOOT", cls: "bg-teal-950/60 border-teal-700 text-teal-300" },
  vendor_boot: { label: "VENDOR_BOOT", cls: "bg-sky-950/60 border-sky-700 text-sky-300" },
  dtbo: { label: "DTBO", cls: "bg-amber-950/60 border-amber-700 text-amber-300" },
};

const DEFAULT_RC = `# Custom init service / property hook (LF-normalized)
on boot
    # Example: setprop persist.tsu.custom 1
`;

export const BootLabTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [images, setImages] = useState<BootFileRow[]>([]);
  const [workspaces, setWorkspaces] = useState<BootUnpackV2Result[]>([]);
  const [activeWork, setActiveWork] = useState<BootUnpackV2Result | null>(null);
  const [activeWorkName, setActiveWorkName] = useState<string>("");
  const [view, setView] = useState<LabView>("header");

  // External browse path (read-only)
  const [externalPath, setExternalPath] = useState("");

  // Repack controls
  const [cmdlineEdit, setCmdlineEdit] = useState("");
  const [outputName, setOutputName] = useState("");
  const [codecOverride, setCodecOverride] = useState<string>("preserve");
  const [avbMode, setAvbMode] = useState<AvbRepackMode>("strip");
  const [repackRes, setRepackRes] = useState<BootRepackV2Result | null>(null);
  const [dtbRes, setDtbRes] = useState<DtbExtractResult | null>(null);

  // Ramdisk tree & v4 fragment selector
  const [selectedFragment, setSelectedFragment] = useState<string>("");
  const [ramdiskManifest, setRamdiskManifest] = useState<RamdiskManifest | null>(null);
  const [treeQuery, setTreeQuery] = useState("");

  // fstab.* patcher state
  const [selectedFstab, setSelectedFstab] = useState("");
  const [fstabOpts, setFstabOpts] = useState<FstabPatchOptions>({
    strip_fileencryption: true,
    strip_metadata_encryption: true,
    strip_avb: true,
    strip_dm_verity: false,
  });
  const [fstabResult, setFstabResult] = useState<FstabPatchResult | null>(null);

  // Custom .rc injector state
  const [rcSubdir, setRcSubdir] = useState("system/etc/init");
  const [rcFilename, setRcFilename] = useState("init.tsu_custom.rc");
  const [rcMode, setRcMode] = useState("0644");
  const [rcContent, setRcContent] = useState(DEFAULT_RC);

  // Existing vbmeta inspector (preserved)
  const [vbmeta, setVbmeta] = useState<VbmetaInfo | null>(null);
  const [disableHashtree, setDisableHashtree] = useState(true);
  const [disableVerification, setDisableVerification] = useState(true);

  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    if (!activeSlug) return;
    try {
      const [imgs, wss] = await Promise.all([
        api.listBootImages(activeSlug),
        api.listUnpackedBootWorkspaces(activeSlug),
      ]);
      setImages(imgs);
      setWorkspaces(wss);
      if (activeWorkName) {
        const match = wss.find((w) => w.source_image === activeWorkName);
        if (match) setActiveWork(match);
      } else if (wss.length > 0 && !activeWork) {
        selectWorkspace(wss[0], wss[0].source_image);
      }
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  const selectWorkspace = (ws: BootUnpackV2Result, name: string) => {
    setActiveWork(ws);
    setActiveWorkName(name);
    setCmdlineEdit(ws.header.cmdline);
    setOutputName(`${name}_repacked.img`);
    setCodecOverride("preserve");
    setAvbMode("strip");
    setRepackRes(null);
    setFstabResult(null);
    const firstFrag = ws.header.fragments[0]?.folder_name ?? "";
    setSelectedFragment(firstFrag);
    setSelectedFstab(ws.discovered_fstabs[0] ?? "");
  };

  useEffect(() => {
    setActiveWork(null);
    setActiveWorkName("");
    setRamdiskManifest(null);
    setVbmeta(null);
    setFstabResult(null);
    setRepackRes(null);
    setDtbRes(null);
    refresh();
  }, [activeSlug]);

  useEffect(() => {
    if (!activeSlug || !activeWorkName || !activeWork) {
      setRamdiskManifest(null);
      return;
    }
    const frag = activeWork.header.fragments.length > 0 ? selectedFragment || activeWork.header.fragments[0].folder_name : null;
    api
      .readRamdiskManifest(activeSlug, activeWorkName, frag)
      .then(setRamdiskManifest)
      .catch(() => setRamdiskManifest(null));
  }, [activeSlug, activeWorkName, selectedFragment, activeWork]);

  const handleBrowseExternal = async () => {
    const picked = await api.pickFile("Select boot / init_boot / vendor_boot / dtbo image", ["img"]);
    if (picked) setExternalPath(picked);
  };

  const handleUnpackV2 = async (imgPathOrName: string) => {
    if (!activeSlug || !imgPathOrName.trim()) return;
    setBusy(true);
    try {
      const res = await api.unpackBootV2(activeSlug, imgPathOrName.trim(), null);
      const wsName = res.work_dir.split(/[\\/]/).pop() ?? "boot";
      selectWorkspace(res, wsName);
      setView("header");
      await refresh();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleExtractDtb = async (imgPathOrName: string) => {
    if (!activeSlug || !imgPathOrName.trim()) return;
    setBusy(true);
    try {
      const res = await api.extractDtb(activeSlug, imgPathOrName.trim(), "extracted_dtb");
      setDtbRes(res);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRepackV2 = async () => {
    if (!activeSlug || !activeWorkName) return;
    setBusy(true);
    try {
      const res = await api.repackBootV2(activeSlug, activeWorkName, {
        output_filename: outputName.trim() || null,
        cmdline_override: cmdlineEdit,
        codec_override: codecOverride === "preserve" ? null : (codecOverride as RamdiskCodec),
        avb_mode: avbMode,
      });
      setRepackRes(res);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewOrPatchFstab = async (apply: boolean) => {
    if (!activeSlug || !activeWorkName || !selectedFstab.trim()) {
      pushLog("err", "Select an unpacked fstab.* file first.");
      return;
    }
    setBusy(true);
    try {
      const res = apply
        ? await api.patchBootFstab(activeSlug, activeWorkName, selectedFstab.trim(), fstabOpts)
        : await api.previewBootFstab(activeSlug, activeWorkName, selectedFstab.trim(), fstabOpts);
      setFstabResult(res);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleInjectRc = async () => {
    if (!activeSlug || !activeWorkName || !rcFilename.trim()) return;
    setBusy(true);
    try {
      const frag = activeWork && activeWork.header.fragments.length > 0 ? selectedFragment || activeWork.header.fragments[0].folder_name : null;
      await api.injectBootRc(
        activeSlug,
        activeWorkName,
        rcSubdir.trim(),
        rcFilename.trim(),
        rcContent,
        rcMode,
        frag
      );
      const updated = await api.readRamdiskManifest(activeSlug, activeWorkName, frag).catch(() => null);
      if (updated) setRamdiskManifest(updated);
      await refresh();
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleInspectVbmeta = async (name: string) => {
    if (!activeSlug) return;
    try {
      setVbmeta(await api.inspectVbmeta(activeSlug, name));
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  const handlePatchVbmeta = async () => {
    if (!activeSlug || !vbmeta) return;
    const filename = vbmeta.path.split(/[\\/]/).pop() ?? "vbmeta.img";
    setBusy(true);
    try {
      await api.patchVbmeta(activeSlug, filename, disableHashtree, disableVerification);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const filteredManifestEntries = useMemo(() => {
    if (!ramdiskManifest) return [];
    const q = treeQuery.trim().toLowerCase();
    if (!q) return ramdiskManifest.entries.slice(0, 300);
    return ramdiskManifest.entries
      .filter(
        (e) =>
          e.path.toLowerCase().includes(q) ||
          e.kind.toLowerCase().includes(q) ||
          (e.symlink_target ?? "").toLowerCase().includes(q)
      )
      .slice(0, 300);
  }, [ramdiskManifest, treeQuery]);

  if (!activeSlug) {
    return (
      <div className="bg-[#11161d] border border-[#263241] rounded h-full flex items-center justify-center text-xs text-slate-500">
        Select an active project in Projects &amp; Source first.
      </div>
    );
  }

  return (
    <div className="grid grid-cols-12 gap-3 h-full min-h-0">
      {/* Left Sidebar: Sources, Unpacked Workspaces & vbmeta */}
      <div className="col-span-4 flex flex-col gap-2.5 min-h-0">
        {/* Source Images + External Read-Only Picker */}
        <div className="bg-[#11161d] border border-[#263241] rounded p-2.5 flex-1 min-h-0 flex flex-col gap-2">
          <div className="flex items-center justify-between pb-1.5 border-b border-[#263241]">
            <span className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-emerald-400" />
              Boot / Init / Vendor / DTBO
            </span>
            <button onClick={refresh} className="text-slate-400 hover:text-slate-100">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="flex gap-1">
            <input
              value={externalPath}
              onChange={(e) => setExternalPath(e.target.value)}
              placeholder="Browse boot/vendor_boot/dtbo.img (read-only)..."
              className="flex-1 min-w-0 bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-[10px] font-mono text-slate-200 placeholder:text-slate-600"
            />
            <button
              onClick={handleBrowseExternal}
              title="Browse read-only image"
              className="px-2 py-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-300"
            >
              <FolderOpen className="w-3 h-3" />
            </button>
            <button
              onClick={() => handleUnpackV2(externalPath)}
              disabled={busy || !externalPath.trim()}
              className="px-2 py-1 rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-40 text-[10px] text-white font-medium"
            >
              Unpack
            </button>
          </div>

          <div className="overflow-y-auto space-y-1.5 flex-1 pr-0.5">
            {images.length === 0 && (
              <div className="text-[11px] text-slate-500 py-4 text-center">
                No boot/dtbo/vbmeta images in stock/ or work/images/. Use Browse above for read-only unpack.
              </div>
            )}
            {images.map((img) => {
              const isVb = img.name.toLowerCase().includes("vbmeta");
              return (
                <div
                  key={`${img.location}-${img.name}`}
                  className="bg-[#0b0f14] border border-[#263241] rounded p-2 flex items-center justify-between gap-1.5"
                >
                  <div className="min-w-0">
                    <div className="text-[11px] font-mono text-slate-100 truncate">{img.name}</div>
                    <div className="text-[10px] text-slate-500">
                      {img.location} · {fmtBytes(img.size_bytes)}
                    </div>
                  </div>
                  <div className="flex gap-1 shrink-0">
                    {isVb ? (
                      <button
                        onClick={() => handleInspectVbmeta(img.name)}
                        className="text-[10px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded"
                      >
                        AVB0
                      </button>
                    ) : (
                      <>
                        <button
                          onClick={() => handleUnpackV2(img.name)}
                          disabled={busy}
                          className="text-[10px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded inline-flex items-center gap-1"
                        >
                          <PackageOpen className="w-3 h-3" /> Unpack
                        </button>
                        <button
                          onClick={() => handleExtractDtb(img.name)}
                          disabled={busy}
                          title="Extract FDT / DTBO blobs"
                          className="text-[10px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-1.5 py-1 rounded text-sky-300"
                        >
                          DTB
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Unpacked Boot Workspaces */}
          {workspaces.length > 0 && (
            <div className="pt-2 border-t border-[#263241] space-y-1">
              <div className="text-[10px] font-mono uppercase text-slate-400">
                Unpacked Workspaces ({workspaces.length})
              </div>
              <div className="max-h-28 overflow-y-auto space-y-1">
                {workspaces.map((ws) => {
                  const badge = TYPE_BADGES[ws.header.image_type];
                  const isSel = activeWorkName === ws.source_image;
                  return (
                    <button
                      key={ws.source_image}
                      onClick={() => selectWorkspace(ws, ws.source_image)}
                      className={`w-full text-left px-2 py-1.5 rounded border text-[11px] font-mono flex items-center justify-between gap-2 transition-colors ${
                        isSel
                          ? "bg-[#18202a] border-emerald-600/70 text-slate-100"
                          : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      <span className="truncate">{ws.source_image}</span>
                      <span className="flex items-center gap-1 shrink-0">
                        <span className={`text-[9px] px-1 py-0.5 rounded border ${badge.cls}`}>
                          {badge.label} v{ws.header.header_version}
                        </span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* Preserved vbmeta Copy-Only Patcher */}
        <div className="bg-[#11161d] border border-[#263241] rounded p-2.5 shrink-0">
          <div className="text-[11px] uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-amber-400" />
            vbmeta Inspector (0x7B, Copy-Only)
          </div>
          {!vbmeta ? (
            <div className="text-[11px] text-slate-500">Click &quot;AVB0&quot; on a vbmeta image above.</div>
          ) : (
            <div className="space-y-1.5 text-[11px]">
              <div className="font-mono text-[10px] grid grid-cols-2 gap-1 bg-[#0b0f14] border border-[#263241] rounded p-1.5">
                <span>Magic: <b className="text-emerald-400">{vbmeta.magic}</b></span>
                <span>AVB {vbmeta.avb_major}.{vbmeta.avb_minor}</span>
                <span>0x7B: 0x{vbmeta.flags_byte_0x7b.toString(16).padStart(2, "0")}</span>
                <span>Verify: {vbmeta.verification_disabled ? "OFF" : "ON"}</span>
              </div>
              <div className="flex items-center gap-3 text-[10px]">
                <label className="flex items-center gap-1 cursor-pointer">
                  <input type="checkbox" checked={disableHashtree} onChange={(e) => setDisableHashtree(e.target.checked)} />
                  No Hashtree
                </label>
                <label className="flex items-center gap-1 cursor-pointer">
                  <input type="checkbox" checked={disableVerification} onChange={(e) => setDisableVerification(e.target.checked)} />
                  No Verify
                </label>
              </div>
              <button
                onClick={handlePatchVbmeta}
                disabled={busy}
                className="w-full bg-amber-600 hover:bg-amber-500 text-white text-[11px] py-1 rounded"
              >
                Write Copy to out/vbmeta_patched.img
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Right Main Panel: v1.2.0 Pure-Rust Boot Lab */}
      <div className="col-span-8 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        {/* Sub-tab Navigation */}
        <div className="flex items-center justify-between border-b border-[#263241] pb-2 mb-2.5 gap-2 flex-wrap">
          <div className="inline-flex rounded border border-[#263241] bg-[#0b0f14] p-0.5 text-[11px]">
            {(
              [
                ["header", "Header & Repack", <SlidersHorizontal key="h" className="w-3 h-3" />],
                ["ramdisk", "Ramdisk Tree", <Layers key="r" className="w-3 h-3" />],
                ["fstab", "fstab.* Patcher", <FileCode2 key="f" className="w-3 h-3" />],
                ["rc", "Inject .rc", <FilePlus2 key="c" className="w-3 h-3" />],
              ] as Array<[LabView, string, React.ReactNode]>
            ).map(([id, label, icon]) => (
              <button
                key={id}
                onClick={() => setView(id)}
                className={`px-2.5 py-1 rounded inline-flex items-center gap-1.5 transition-colors ${
                  view === id
                    ? "bg-emerald-600/20 text-emerald-300 font-medium"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {icon}
                {label}
              </button>
            ))}
          </div>

          {activeWork && (
            <div className="flex items-center gap-1.5 text-[10px] font-mono">
              <span className={`px-1.5 py-0.5 rounded border font-semibold ${TYPE_BADGES[activeWork.header.image_type].cls}`}>
                {TYPE_BADGES[activeWork.header.image_type].label} v{activeWork.header.header_version}
              </span>
              <span className="px-1.5 py-0.5 rounded border bg-[#18202a] border-[#263241] text-sky-300">
                {CODEC_LABELS[activeWork.header.ramdisk_codec]}
              </span>
              <span
                className={`px-1.5 py-0.5 rounded border ${
                  activeWork.header.avb_footer
                    ? "bg-amber-950/60 border-amber-700 text-amber-300"
                    : "bg-[#18202a] border-[#263241] text-slate-400"
                }`}
              >
                {activeWork.header.avb_footer ? "AVBf FOOTER" : "NO AVBf"}
              </span>
            </div>
          )}
        </div>

        {!activeWork ? (
          <div className="flex-1 flex flex-col items-center justify-center text-xs text-slate-500 gap-2 text-center px-6">
            <div>Unpack a <code>boot.img</code>, <code>init_boot.img</code>, <code>vendor_boot.img</code>, or <code>dtbo.img</code> on the left to inspect headers, edit <code>fstab.*</code>, inject <code>.rc</code> scripts, extract DTBs, and repack cleanly to <code>out/</code>.</div>
            {dtbRes && (
              <div className="bg-[#0b0f14] border border-emerald-800/70 rounded p-2.5 text-left font-mono text-[11px] text-emerald-300 max-w-lg w-full">
                Extracted {dtbRes.dtbs.length} DTB(s), {dtbRes.dtbo_entries.length} DTBO entry(s) → {dtbRes.output_dir}
              </div>
            )}
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto min-h-0 pr-0.5 space-y-3">
            {/* TAB 1: HEADER & REPACK */}
            {view === "header" && (
              <>
                <div className="grid grid-cols-3 lg:grid-cols-6 gap-2 font-mono">
                  {[
                    ["Page Size", `${activeWork.header.page_size} B`],
                    ["Kernel", fmtBytes(activeWork.header.kernel_size)],
                    ["Ramdisk", fmtBytes(activeWork.header.ramdisk_size)],
                    ["DTB", fmtBytes(activeWork.header.dtb_size)],
                    ["Bootconfig", fmtBytes(activeWork.header.bootconfig_size)],
                    ["GKI Sig (v4)", fmtBytes(activeWork.header.signature_size)],
                  ].map(([lbl, val]) => (
                    <div key={lbl} className="bg-[#0b0f14] border border-[#263241] rounded p-2">
                      <div className="text-[9px] uppercase text-slate-500">{lbl}</div>
                      <div className="text-xs font-semibold text-slate-100 mt-0.5">{val}</div>
                    </div>
                  ))}
                </div>

                <div className="grid grid-cols-3 gap-2 font-mono text-[11px] bg-[#0b0f14] border border-[#263241] rounded p-2.5">
                  <div>
                    <span className="text-slate-500">OS / Patch: </span>
                    <span className="text-slate-200">
                      {activeWork.header.os_version ?? "—"} / {activeWork.header.os_patch_level ?? "—"}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Header Size: </span>
                    <span className="text-slate-200">{activeWork.header.header_size} B</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Ramdisk Entries: </span>
                    <span className="text-emerald-300">{activeWork.ramdisk_entry_count}</span>
                  </div>
                </div>

                {/* Vendor Boot v4 Fragment Table Selector */}
                {activeWork.header.fragments.length > 0 && (
                  <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-1.5">
                    <div className="text-[11px] font-semibold text-sky-300">
                      vendor_boot v4 Ramdisk Fragment Table ({activeWork.header.fragments.length} fragments · entry={activeWork.header.vendor_ramdisk_table_entry_size} B)
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                      {activeWork.header.fragments.map((frag) => (
                        <button
                          key={frag.folder_name}
                          onClick={() => setSelectedFragment(frag.folder_name)}
                          className={`text-left p-2 rounded border font-mono text-[10px] transition-colors ${
                            selectedFragment === frag.folder_name
                              ? "bg-[#18202a] border-sky-500 text-slate-100"
                              : "bg-[#11161d] border-[#263241] text-slate-400 hover:text-slate-200"
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-sky-300">
                              #{frag.index} {frag.ramdisk_type_name}
                            </span>
                            <span className="text-emerald-300">{CODEC_LABELS[frag.codec]}</span>
                          </div>
                          <div className="text-slate-300 truncate">{frag.ramdisk_name || "(unnamed)"} · {fmtBytes(frag.ramdisk_size)}</div>
                          <div className="text-slate-500">off=0x{frag.ramdisk_offset.toString(16)} · board_id[0]=0x{(frag.board_id[0] ?? 0).toString(16)}</div>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {/* Editable cmdline + Repack Controls */}
                <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-2.5">
                  <div>
                    <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                      Kernel Cmdline (Editable)
                    </label>
                    <textarea
                      value={cmdlineEdit}
                      onChange={(e) => setCmdlineEdit(e.target.value)}
                      rows={2}
                      className="w-full bg-[#11161d] border border-[#263241] rounded p-2 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
                    />
                  </div>

                  <div className="grid grid-cols-3 gap-2 text-xs">
                    <div>
                      <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                        Output File (under out/)
                      </label>
                      <input
                        value={outputName}
                        onChange={(e) => setOutputName(e.target.value)}
                        className="w-full bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                        Ramdisk Compression
                      </label>
                      <select
                        value={codecOverride}
                        onChange={(e) => setCodecOverride(e.target.value)}
                        className="w-full bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-200"
                      >
                        <option value="preserve">Preserve ({CODEC_LABELS[activeWork.header.ramdisk_codec]})</option>
                        <option value="lz4_legacy">LZ4-Legacy (02 21 4C 18)</option>
                        <option value="lz4_frame">LZ4-Frame (04 22 4D 18)</option>
                        <option value="gzip">GZIP (1F 8B)</option>
                        <option value="xz">XZ (bin/xz.exe)</option>
                        <option value="raw_cpio">RAW CPIO (uncompressed)</option>
                      </select>
                    </div>
                    <div>
                      <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                        AVB Footer (AVBf)
                      </label>
                      <select
                        value={avbMode}
                        onChange={(e) => setAvbMode(e.target.value as AvbRepackMode)}
                        className="w-full bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-200"
                      >
                        <option value="strip">Strip AVBf (unlocked / disabled vbmeta)</option>
                        <option value="preserve">Preserve AVBf layout (unedited only)</option>
                      </select>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-1">
                    <span className="text-[10px] text-slate-400">
                      Never overwrites <code>stock/</code> or <code>E:\ROM-Backups</code>. Writes strictly to <code>projects/{activeSlug}/out/</code>.
                    </span>
                    <button
                      onClick={handleRepackV2}
                      disabled={busy || activeWork.header.image_type === "dtbo"}
                      className="px-3 py-1.5 rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-40 text-white text-xs font-medium inline-flex items-center gap-1.5 shrink-0"
                    >
                      <PackageCheck className="w-3.5 h-3.5" /> Repack Image
                    </button>
                  </div>
                </div>

                {repackRes && (
                  <div className="bg-emerald-950/30 border border-emerald-800/70 rounded p-2.5 text-[11px] font-mono space-y-1">
                    <div className="text-emerald-300 font-semibold">
                      Repacked → {repackRes.output_image} ({fmtBytes(repackRes.output_size_bytes)})
                    </div>
                    {repackRes.warnings.map((w, i) => (
                      <div key={i} className="text-amber-300 flex items-start gap-1.5 font-sans">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                        <span>{w}</span>
                      </div>
                    ))}
                  </div>
                )}

                {activeWork.warnings.length > 0 && (
                  <div className="bg-amber-950/25 border border-amber-800/60 rounded p-2 text-[11px] text-amber-300 space-y-0.5">
                    {activeWork.warnings.map((w, i) => (
                      <div key={i}>• {w}</div>
                    ))}
                  </div>
                )}
              </>
            )}

            {/* TAB 2: RAMDISK TREE & MANIFEST */}
            {view === "ramdisk" && (
              <div className="flex flex-col gap-2 h-full">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-2">
                    {activeWork.header.fragments.length > 0 && (
                      <select
                        value={selectedFragment}
                        onChange={(e) => setSelectedFragment(e.target.value)}
                        className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-sky-300"
                      >
                        {activeWork.header.fragments.map((f) => (
                          <option key={f.folder_name} value={f.folder_name}>
                            #{f.index} {f.ramdisk_type_name} ({f.folder_name})
                          </option>
                        ))}
                      </select>
                    )}
                    {ramdiskManifest && (
                      <span className="text-[10px] font-mono text-slate-400">
                        CPIO {ramdiskManifest.format} · {CODEC_LABELS[ramdiskManifest.codec]} · {ramdiskManifest.entries.length} entries
                      </span>
                    )}
                  </div>
                  <div className="relative w-56">
                    <Search className="w-3 h-3 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                    <input
                      value={treeQuery}
                      onChange={(e) => setTreeQuery(e.target.value)}
                      placeholder="Filter ramdisk paths..."
                      className="w-full bg-[#0b0f14] border border-[#263241] rounded pl-6 pr-2 py-1 text-[11px] font-mono text-slate-200"
                    />
                  </div>
                </div>

                {!ramdiskManifest ? (
                  <div className="py-8 text-center text-xs text-slate-500">
                    No unpacked <code>ramdisk_manifest.json</code> for this image/fragment (image may have 0-byte ramdisk).
                  </div>
                ) : (
                  <div className="border border-[#263241] rounded bg-[#0b0f14] overflow-auto max-h-96">
                    <table className="w-full text-[11px] font-mono border-collapse">
                      <thead className="sticky top-0 bg-[#11161d] border-b border-[#263241] text-slate-400 font-sans text-[10px]">
                        <tr className="text-left">
                          <th className="py-1 px-2 w-20">Kind</th>
                          <th className="py-1 px-2 w-16">Mode</th>
                          <th className="py-1 px-2 w-16">UID:GID</th>
                          <th className="py-1 px-2">Path / Symlink Target</th>
                          <th className="py-1 px-2 text-right w-20">Size</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#17202b]">
                        {filteredManifestEntries.map((e) => (
                          <tr key={e.path} className="hover:bg-[#18202a]/50">
                            <td className="py-1 px-2">
                              <span
                                className={`text-[9px] px-1 py-0.5 rounded border ${
                                  e.kind === "symlink"
                                    ? "bg-teal-950/60 border-teal-800 text-teal-300"
                                    : e.kind === "dir"
                                    ? "bg-sky-950/50 border-sky-800 text-sky-300"
                                    : "bg-[#18202a] border-[#263241] text-slate-300"
                                }`}
                              >
                                {e.kind}
                              </span>
                            </td>
                            <td className="py-1 px-2 text-slate-400">{(e.mode & 0o7777).toString(8).padStart(4, "0")}</td>
                            <td className="py-1 px-2 text-slate-400">{e.uid}:{e.gid}</td>
                            <td className="py-1 px-2 text-slate-200 break-all">
                              {e.path}
                              {e.symlink_target && (
                                <span className="text-teal-300"> → {e.symlink_target}</span>
                              )}
                            </td>
                            <td className="py-1 px-2 text-right text-slate-400">{fmtBytes(e.filesize)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {/* TAB 3: FSTAB PATCHER WITH SIDE-BY-SIDE PREVIEW DIFF */}
            {view === "fstab" && (
              <div className="space-y-2.5">
                <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-2">
                  <div className="flex items-center gap-2">
                    <select
                      value={selectedFstab}
                      onChange={(e) => {
                        setSelectedFstab(e.target.value);
                        setFstabResult(null);
                      }}
                      className="flex-1 bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-200"
                    >
                      {activeWork.discovered_fstabs.length === 0 && (
                        <option value="">(No fstab.* discovered in unpacked ramdisk)</option>
                      )}
                      {activeWork.discovered_fstabs.map((f) => (
                        <option key={f} value={f}>
                          {f}
                        </option>
                      ))}
                    </select>
                    <button
                      onClick={() => handlePreviewOrPatchFstab(false)}
                      disabled={busy || !selectedFstab}
                      className="px-2.5 py-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-xs text-slate-200 disabled:opacity-40"
                    >
                      Preview Diff
                    </button>
                    <button
                      onClick={() => handlePreviewOrPatchFstab(true)}
                      disabled={busy || !selectedFstab}
                      className="px-2.5 py-1 rounded bg-emerald-700 hover:bg-emerald-600 text-xs text-white font-medium disabled:opacity-40"
                    >
                      Apply Patch
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-4 text-[11px] text-slate-300">
                    {(
                      [
                        ["strip_fileencryption", "Strip fileencryption / forceencrypt"],
                        ["strip_metadata_encryption", "Strip metadata_encryption"],
                        ["strip_avb", "Strip avb / avb_keys"],
                        ["strip_dm_verity", "Strip dm-verity / verify"],
                      ] as Array<[keyof FstabPatchOptions, string]>
                    ).map(([k, lbl]) => (
                      <label key={k} className="flex items-center gap-1.5 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={fstabOpts[k]}
                          onChange={(e) => setFstabOpts((prev) => ({ ...prev, [k]: e.target.checked }))}
                          className="accent-emerald-500"
                        />
                        {lbl}
                      </label>
                    ))}
                  </div>
                </div>

                {fstabResult && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-[11px] font-mono">
                      <span className={fstabResult.dry_run ? "text-sky-300" : "text-emerald-300"}>
                        {fstabResult.dry_run ? "PREVIEW (dry-run)" : "APPLIED"} ·{" "}
                        {fstabResult.changed ? `${fstabResult.stripped_flags.length} flag(s) stripped` : "No matching flags"}
                      </span>
                      <span className="text-slate-400">
                        ~{fstabResult.diff.modified_lines} modified · {fstabResult.diff.unchanged_lines} unchanged
                      </span>
                    </div>

                    {fstabResult.warnings.map((w, i) => (
                      <div
                        key={i}
                        className="bg-amber-950/30 border border-amber-800/70 rounded px-2.5 py-1.5 text-[11px] text-amber-200 flex items-start gap-1.5"
                      >
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                        <span>{w}</span>
                      </div>
                    ))}

                    <div className="border border-[#263241] rounded bg-[#0b0f14] overflow-auto max-h-72">
                      <table className="w-full text-[10px] font-mono border-collapse table-fixed">
                        <thead className="sticky top-0 bg-[#11161d] border-b border-[#263241] text-slate-400 font-sans">
                          <tr>
                            <th className="w-8 py-1 px-1 text-right border-r border-[#1e2733]">#</th>
                            <th className="py-1 px-2 text-left border-r border-[#263241]">Original fstab</th>
                            <th className="w-8 py-1 px-1 text-right border-r border-[#1e2733]">#</th>
                            <th className="py-1 px-2 text-left">Patched fstab</th>
                          </tr>
                        </thead>
                        <tbody>
                          {fstabResult.diff.rows.map((r, idx) => (
                            <tr key={idx} className="border-b border-[#141b24] align-top">
                              <td className="px-1 py-0.5 text-right text-slate-600 border-r border-[#1e2733]">
                                {r.left_line_no ?? ""}
                              </td>
                              <td
                                className={`px-2 py-0.5 border-r border-[#263241] whitespace-pre-wrap break-all ${
                                  r.status === "modified" ? "bg-amber-950/35 text-amber-200" : "text-slate-400"
                                }`}
                              >
                                {r.left_text ?? ""}
                              </td>
                              <td className="px-1 py-0.5 text-right text-slate-600 border-r border-[#1e2733]">
                                {r.right_line_no ?? ""}
                              </td>
                              <td
                                className={`px-2 py-0.5 whitespace-pre-wrap break-all ${
                                  r.status === "modified" ? "bg-emerald-950/35 text-emerald-200" : "text-slate-400"
                                }`}
                              >
                                {r.right_text ?? ""}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* TAB 4: CUSTOM .RC INJECTOR */}
            {view === "rc" && (
              <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-2.5">
                <div className="grid grid-cols-3 gap-2 text-xs">
                  <div>
                    <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                      Target Init Directory
                    </label>
                    <select
                      value={rcSubdir}
                      onChange={(e) => setRcSubdir(e.target.value)}
                      className="w-full bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-200"
                    >
                      <option value="system/etc/init">system/etc/init</option>
                      <option value="first_stage_ramdisk">first_stage_ramdisk</option>
                      <option value="vendor/etc/init">vendor/etc/init</option>
                      <option value="">/ (ramdisk root)</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                      Filename (.rc)
                    </label>
                    <input
                      value={rcFilename}
                      onChange={(e) => setRcFilename(e.target.value)}
                      className="w-full bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                      POSIX Mode (uid 0:0)
                    </label>
                    <select
                      value={rcMode}
                      onChange={(e) => setRcMode(e.target.value)}
                      className="w-full bg-[#11161d] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-200"
                    >
                      <option value="0644">0644 (standard .rc)</option>
                      <option value="0750">0750 (restricted)</option>
                    </select>
                  </div>
                </div>

                {activeWork.header.fragments.length > 0 && (
                  <div className="flex items-center gap-2 text-[11px]">
                    <span className="text-slate-400 font-mono">Target v4 Fragment:</span>
                    <select
                      value={selectedFragment}
                      onChange={(e) => setSelectedFragment(e.target.value)}
                      className="bg-[#11161d] border border-[#263241] rounded px-2 py-0.5 font-mono text-sky-300"
                    >
                      {activeWork.header.fragments.map((f) => (
                        <option key={f.folder_name} value={f.folder_name}>
                          #{f.index} {f.ramdisk_type_name} ({f.folder_name})
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                <div>
                  <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                    Script Body (Auto-Normalized to Unix LF)
                  </label>
                  <textarea
                    value={rcContent}
                    onChange={(e) => setRcContent(e.target.value)}
                    rows={8}
                    className="w-full bg-[#11161d] border border-[#263241] rounded p-2 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
                  />
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono text-slate-500">
                    Writes LF script + updates ramdisk_manifest.json (uid=0, gid=0, mode={rcMode})
                  </span>
                  <button
                    onClick={handleInjectRc}
                    disabled={busy || !rcFilename.trim()}
                    className="px-3 py-1.5 rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-40 text-white text-xs font-medium inline-flex items-center gap-1.5"
                  >
                    <FilePlus2 className="w-3.5 h-3.5" /> Inject .rc
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
