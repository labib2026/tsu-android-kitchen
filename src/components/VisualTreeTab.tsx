import React, { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Cpu,
  FileSearch,
  FolderOpen,
  HardDrive,
  Network,
  Search,
  ShieldAlert,
} from "lucide-react";
import { api, fmtBytes } from "../api";
import type {
  BootKernelReport,
  ElfDepsReport,
  FaultLogReport,
  SuperInspectionReport,
} from "../types";

interface Props {
  pushLog: (stream: string, line: string) => void;
}

type TreeView = "boot" | "super" | "diag";
type ElfFilter = "all" | "missing" | "mismatches" | "assumed";
type FaultCat = "all" | "avc" | "fatal" | "native" | "linker" | "anr" | "kernel";

interface TreeNodeProps {
  title: React.ReactNode;
  badge?: React.ReactNode;
  defaultOpen?: boolean;
  children: React.ReactNode;
}

const TreeNode: React.FC<TreeNodeProps> = ({
  title,
  badge,
  defaultOpen = true,
  children,
}) => {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="border border-[#263241] rounded bg-[#0b0f14] overflow-hidden">
      <button
        onClick={() => setOpen((o) => !o)}
        className="w-full flex items-center justify-between px-2.5 py-1.5 text-xs hover:bg-[#18202a] transition-colors"
      >
        <span className="flex items-center gap-1.5 font-medium text-slate-200">
          {open ? (
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
          )}
          {title}
        </span>
        {badge}
      </button>
      {open && <div className="px-3 py-2 border-t border-[#1c2530]">{children}</div>}
    </div>
  );
};

function flagBadgeClass(val: string): string {
  if (val === "y") return "bg-emerald-950/60 border-emerald-800 text-emerald-300";
  if (val === "m") return "bg-sky-950/60 border-sky-800 text-sky-300";
  return "bg-[#18202a] border-[#263241] text-slate-500";
}

function groupByFolder(entries: string[]): Array<[string, string[]]> {
  const map = new Map<string, string[]>();
  for (const e of entries) {
    const idx = e.lastIndexOf("/");
    const folder = idx === -1 ? "/" : `${e.slice(0, idx)}/`;
    const list = map.get(folder) ?? [];
    list.push(e);
    map.set(folder, list);
  }
  return Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0]));
}

function isKeyRamdiskEntry(name: string): boolean {
  const lower = name.toLowerCase();
  const leaf = lower.split("/").pop() ?? lower;
  return (
    lower === "init" ||
    lower === "sbin/sswap" ||
    leaf.startsWith("fstab") ||
    leaf.includes("sepolicy")
  );
}

const BAR_COLORS = [
  "bg-emerald-500",
  "bg-sky-500",
  "bg-amber-500",
  "bg-indigo-400",
  "bg-teal-400",
  "bg-rose-400",
  "bg-purple-400",
];

export const VisualTreeTab: React.FC<Props> = ({ pushLog }) => {
  const [view, setView] = useState<TreeView>("boot");

  // Boot / Kernel state
  const [bootPath, setBootPath] = useState("");
  const [bootReport, setBootReport] = useState<BootKernelReport | null>(null);
  const [bootBusy, setBootBusy] = useState(false);

  // Super state
  const [superPath, setSuperPath] = useState("");
  const [superSlot, setSuperSlot] = useState(0);
  const [superReport, setSuperReport] = useState<SuperInspectionReport | null>(null);
  const [superBusy, setSuperBusy] = useState(false);

  // ELF deps state
  const [elfTarget, setElfTarget] = useState("");
  const [elfSearchDirs, setElfSearchDirs] = useState("");
  const [elfReport, setElfReport] = useState<ElfDepsReport | null>(null);
  const [elfFilter, setElfFilter] = useState<ElfFilter>("all");
  const [elfBusy, setElfBusy] = useState(false);

  // Fault log state
  const [logPath, setLogPath] = useState("");
  const [faultReport, setFaultReport] = useState<FaultLogReport | null>(null);
  const [faultCat, setFaultCat] = useState<FaultCat>("all");
  const [faultQuery, setFaultQuery] = useState("");
  const [faultBusy, setFaultBusy] = useState(false);
  const [expandedSample, setExpandedSample] = useState<string | null>(null);

  const runBootInspect = async (override?: string) => {
    const target = (override ?? bootPath).trim();
    if (!target) return;
    setBootBusy(true);
    try {
      const rep = await api.inspectBootKernel(target);
      setBootReport(rep);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBootBusy(false);
    }
  };

  const browseBoot = async () => {
    const p = await api.pickFile("Select boot.img / init_boot.img / vendor_boot.img", ["img", "bin"]);
    if (p) {
      setBootPath(p);
      runBootInspect(p);
    }
  };

  const runSuperInspect = async (override?: string) => {
    const target = (override ?? superPath).trim();
    if (!target) return;
    setSuperBusy(true);
    try {
      const rep = await api.inspectSuper(target, superSlot);
      setSuperReport(rep);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setSuperBusy(false);
    }
  };

  const browseSuper = async () => {
    const p = await api.pickFile("Select super.img", ["img"]);
    if (p) {
      setSuperPath(p);
      runSuperInspect(p);
    }
  };

  const runElfCheck = async (override?: string) => {
    const target = (override ?? elfTarget).trim();
    if (!target) return;
    setElfBusy(true);
    try {
      const dirs = elfSearchDirs
        .split(/[,;\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const rep = await api.checkElfDeps(target, dirs.length > 0 ? dirs : null);
      setElfReport(rep);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setElfBusy(false);
    }
  };

  const browseElfFile = async () => {
    const p = await api.pickFile("Select ELF binary or .so library");
    if (p) {
      setElfTarget(p);
      runElfCheck(p);
    }
  };

  const runFaultParse = async (override?: string) => {
    const target = (override ?? logPath).trim();
    if (!target) return;
    setFaultBusy(true);
    try {
      const rep = await api.parseFaultLog(target, 25, true);
      setFaultReport(rep);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setFaultBusy(false);
    }
  };

  const browseLog = async () => {
    const p = await api.pickFile("Select logcat / last_kmsg / pmsg file", ["txt", "log", "bin"]);
    if (p) {
      setLogPath(p);
      runFaultParse(p);
    }
  };

  const ramdiskFolders = useMemo(
    () => (bootReport ? groupByFolder(bootReport.ramdisk.highlighted_entries) : []),
    [bootReport]
  );

  const fq = faultQuery.trim().toLowerCase();
  const matchQ = (text: string) => !fq || text.toLowerCase().includes(fq);

  return (
    <div className="bg-[#11161d] border border-[#263241] rounded p-3 h-full flex flex-col min-h-0">
      {/* Header + 3-view switcher */}
      <div className="flex flex-wrap items-center justify-between border-b border-[#263241] pb-2 mb-2.5 gap-2">
        <div className="flex items-center gap-2">
          <Network className="w-4 h-4 text-emerald-400" />
          <div className="inline-flex rounded border border-[#263241] bg-[#0b0f14] p-0.5 text-[11px]">
            <button
              onClick={() => setView("boot")}
              className={`px-2.5 py-1 rounded transition-colors inline-flex items-center gap-1 ${
                view === "boot"
                  ? "bg-emerald-600/25 text-emerald-300 font-medium"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Cpu className="w-3 h-3" />
              Boot / Kernel Tree
            </button>
            <button
              onClick={() => setView("super")}
              className={`px-2.5 py-1 rounded transition-colors inline-flex items-center gap-1 ${
                view === "super"
                  ? "bg-sky-600/25 text-sky-300 font-medium"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <HardDrive className="w-3 h-3" />
              super.img Map
            </button>
            <button
              onClick={() => setView("diag")}
              className={`px-2.5 py-1 rounded transition-colors inline-flex items-center gap-1 ${
                view === "diag"
                  ? "bg-amber-600/25 text-amber-300 font-medium"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <ShieldAlert className="w-3 h-3" />
              ELF Deps &amp; Fault Log
            </button>
          </div>
        </div>
        <span className="text-[10px] font-mono text-slate-500">
          Read-Only · Backup root untouched
        </span>
      </div>

      {/* VIEW 1: BOOT / KERNEL TREE */}
      {view === "boot" && (
        <div className="flex-1 flex flex-col gap-2.5 min-h-0">
          <div className="flex items-center gap-2 text-xs">
            <input
              value={bootPath}
              onChange={(e) => setBootPath(e.target.value)}
              placeholder="Path to boot.img, init_boot.img, or vendor_boot.img..."
              className="flex-1 bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5 font-mono text-[11px] focus:outline-none focus:border-emerald-500"
            />
            <button
              onClick={browseBoot}
              className="bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-200 px-2.5 py-1.5 rounded inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <FolderOpen className="w-3.5 h-3.5" />
              Browse boot.img
            </button>
            <button
              onClick={() => runBootInspect()}
              disabled={bootBusy || !bootPath.trim()}
              className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white px-3 py-1.5 rounded font-medium whitespace-nowrap"
            >
              {bootBusy ? "Scanning..." : "Inspect"}
            </button>
          </div>

          {!bootReport ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
              Select a local boot.img, init_boot.img, or vendor_boot.img to inspect header, IKCONFIG, ramdisk, and DTBs.
            </div>
          ) : (
            <div className="flex-1 overflow-y-auto space-y-2 pr-1">
              <TreeNode
                title={
                  <span>
                    Header ({bootReport.header.magic} {bootReport.header.header_version})
                  </span>
                }
                badge={
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950/60 border border-emerald-800 text-emerald-300">
                    {fmtBytes(bootReport.image_size_bytes)}
                  </span>
                }
              >
                <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11px] font-mono mb-2">
                  <div>
                    <span className="text-slate-500 font-sans block text-[10px]">Page Size</span>
                    {bootReport.header.page_size} B
                  </div>
                  <div>
                    <span className="text-slate-500 font-sans block text-[10px]">Kernel</span>
                    {fmtBytes(bootReport.header.kernel_size)}
                  </div>
                  <div>
                    <span className="text-slate-500 font-sans block text-[10px]">Ramdisk</span>
                    {fmtBytes(bootReport.header.ramdisk_size)}
                  </div>
                  <div>
                    <span className="text-slate-500 font-sans block text-[10px]">DTB Section</span>
                    {fmtBytes(bootReport.header.dtb_size)}
                  </div>
                  <div>
                    <span className="text-slate-500 font-sans block text-[10px]">OS Version</span>
                    {bootReport.header.os_version ?? "—"}
                  </div>
                  <div>
                    <span className="text-slate-500 font-sans block text-[10px]">Patch Level</span>
                    {bootReport.header.os_patch_level ?? "—"}
                  </div>
                  <div className="col-span-2">
                    <span className="text-slate-500 font-sans block text-[10px]">Board</span>
                    {bootReport.header.board_name ?? "—"}
                  </div>
                </div>
                {bootReport.header.cmdline && (
                  <div className="text-[10px] font-mono bg-[#11161d] border border-[#1c2530] rounded p-2 text-slate-300 break-all">
                    <span className="text-slate-500">cmdline: </span>
                    {bootReport.header.cmdline}
                  </div>
                )}
              </TreeNode>

              <TreeNode
                title={<span>IKCONFIG Kernel Flags</span>}
                badge={
                  bootReport.ikconfig.ikconfig_found ? (
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950/60 border border-emerald-800 text-emerald-300">
                      {bootReport.ikconfig.kernel_compression} · {bootReport.ikconfig.total_config_keys} keys
                    </span>
                  ) : (
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-950/60 border border-amber-800 text-amber-300">
                      not found ({bootReport.ikconfig.kernel_compression})
                    </span>
                  )
                }
              >
                {bootReport.ikconfig.groups ? (
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[11px]">
                    {(
                      [
                        ["Swap / RAM", bootReport.ikconfig.groups.swap_ram],
                        ["Modern Android (11+)", bootReport.ikconfig.groups.modern_android],
                        ["Storage Filesystems", bootReport.ikconfig.groups.storage],
                      ] as Array<[string, Record<string, string>]>
                    ).map(([label, flags]) => (
                      <div key={label} className="bg-[#11161d] border border-[#1c2530] rounded p-2 space-y-1">
                        <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold mb-1">
                          {label}
                        </div>
                        {Object.entries(flags).map(([k, v]) => (
                          <div key={k} className="flex items-center justify-between font-mono text-[10px] gap-2">
                            <span className="text-slate-300 truncate">{k}</span>
                            <span className={`px-1.5 py-0.5 rounded border shrink-0 ${flagBadgeClass(v)}`}>
                              ={v}
                            </span>
                          </div>
                        ))}
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-[11px] text-slate-400">
                    {bootReport.ikconfig.note ?? "IKCONFIG not embedded in this kernel."}
                  </div>
                )}
              </TreeNode>

              <TreeNode
                title={<span>Ramdisk Entries ({bootReport.ramdisk.total_entries} total)</span>}
                badge={
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241] text-slate-300">
                    {bootReport.ramdisk.compression}
                  </span>
                }
              >
                {!bootReport.ramdisk.present ? (
                  <div className="text-[11px] text-slate-500">No ramdisk present in image.</div>
                ) : (
                  <div className="space-y-2 text-[11px]">
                    <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
                      <span className={`px-1.5 py-0.5 rounded border ${bootReport.ramdisk.has_init ? "bg-emerald-950/60 border-emerald-800 text-emerald-300" : "bg-[#18202a] border-[#263241] text-slate-500"}`}>
                        init: {bootReport.ramdisk.has_init ? "yes" : "no"}
                      </span>
                      <span className={`px-1.5 py-0.5 rounded border ${bootReport.ramdisk.has_sepolicy ? "bg-emerald-950/60 border-emerald-800 text-emerald-300" : "bg-[#18202a] border-[#263241] text-slate-500"}`}>
                        sepolicy: {bootReport.ramdisk.has_sepolicy ? "yes" : "no"}
                      </span>
                      <span className={`px-1.5 py-0.5 rounded border ${bootReport.ramdisk.has_sswap ? "bg-emerald-950/60 border-emerald-800 text-emerald-300" : "bg-[#18202a] border-[#263241] text-slate-500"}`}>
                        sbin/sswap: {bootReport.ramdisk.has_sswap ? "yes" : "no"}
                      </span>
                      <span className="px-1.5 py-0.5 rounded border bg-[#18202a] border-[#263241] text-slate-300">
                        fstabs: {bootReport.ramdisk.fstabs.length}
                      </span>
                    </div>
                    {ramdiskFolders.length > 0 && (
                      <div className="space-y-1.5 font-mono text-[10px]">
                        {ramdiskFolders.map(([folder, items]) => (
                          <div key={folder} className="bg-[#11161d] border border-[#1c2530] rounded p-1.5">
                            <div className="text-slate-400 mb-1">{folder}</div>
                            <div className="flex flex-wrap gap-1">
                              {items.map((item) => (
                                <span
                                  key={item}
                                  className={`px-1.5 py-0.5 rounded border ${
                                    isKeyRamdiskEntry(item)
                                      ? "bg-amber-950/50 border-amber-800/70 text-amber-300"
                                      : "bg-[#0b0f14] border-[#263241] text-slate-300"
                                  }`}
                                >
                                  {item}
                                </span>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                    {bootReport.ramdisk.note && (
                      <div className="text-[10px] text-amber-300">{bootReport.ramdisk.note}</div>
                    )}
                  </div>
                )}
              </TreeNode>

              <TreeNode
                title={<span>DTB / FDT Device Trees</span>}
                badge={
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-950/60 border border-sky-800 text-sky-300">
                    {bootReport.dtb.dtb_count} found · {fmtBytes(bootReport.dtb.total_dtb_bytes)}
                  </span>
                }
              >
                {bootReport.dtb.dtbs.length === 0 ? (
                  <div className="text-[11px] text-slate-500">
                    No FDT/DTB (0xD00DFEED) headers detected inside this image.
                  </div>
                ) : (
                  <div className="space-y-1 font-mono text-[10px]">
                    {bootReport.dtb.dtbs.map((d, idx) => (
                      <div
                        key={`${d.offset}-${idx}`}
                        className="flex items-center justify-between px-2 py-1 rounded bg-[#11161d] border border-[#1c2530]"
                      >
                        <span className="text-slate-200">
                          DTB #{idx} <span className="text-slate-500">({d.source}, fdt v{d.fdt_version})</span>
                        </span>
                        <span className="text-sky-300">
                          @ 0x{d.offset.toString(16)} · {fmtBytes(d.size_bytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </TreeNode>
            </div>
          )}
        </div>
      )}

      {/* VIEW 2: SUPER.IMG PARTITION MAP */}
      {view === "super" && (
        <div className="flex-1 flex flex-col gap-2.5 min-h-0">
          <div className="flex items-center gap-2 text-xs">
            <input
              value={superPath}
              onChange={(e) => setSuperPath(e.target.value)}
              placeholder="Path to raw or sparse super.img..."
              className="flex-1 bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5 font-mono text-[11px] focus:outline-none focus:border-sky-500"
            />
            <select
              value={superSlot}
              onChange={(e) => setSuperSlot(Number(e.target.value))}
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1.5 font-mono text-[11px]"
            >
              <option value={0}>Slot 0</option>
              <option value={1}>Slot 1</option>
            </select>
            <button
              onClick={browseSuper}
              className="bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-200 px-2.5 py-1.5 rounded inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <FolderOpen className="w-3.5 h-3.5" />
              Browse super.img
            </button>
            <button
              onClick={() => runSuperInspect()}
              disabled={superBusy || !superPath.trim()}
              className="bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white px-3 py-1.5 rounded font-medium whitespace-nowrap"
            >
              {superBusy ? "Inspecting..." : "Map"}
            </button>
          </div>

          {!superReport ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
              Browse a local super.img to visualize device capacity, group caps, and logical partition sizes.
            </div>
          ) : (
            <div className="flex-1 overflow-y-auto space-y-2.5 pr-1">
              <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-100">
                    super Device ({superReport.slot_layout.toUpperCase()} · slot {superReport.slot_index})
                  </span>
                  <span className="font-mono text-[11px] text-sky-300">
                    {fmtBytes(superReport.super_device_size)} total · {superReport.is_sparse ? "SPARSE" : "RAW"}
                  </span>
                </div>
                <div className="h-4 w-full bg-[#18202a] rounded overflow-hidden flex border border-[#263241]">
                  {superReport.partitions.map((pt, idx) => {
                    const pct =
                      superReport.super_device_size > 0
                        ? (pt.size_bytes / superReport.super_device_size) * 100
                        : 0;
                    if (pct < 0.3) return null;
                    return (
                      <div
                        key={pt.name}
                        title={`${pt.name}: ${fmtBytes(pt.size_bytes)} (${pct.toFixed(1)}%)`}
                        style={{ width: `${pct}%` }}
                        className={`${BAR_COLORS[idx % BAR_COLORS.length]} h-full border-r border-[#0b0f14]`}
                      />
                    );
                  })}
                </div>
                <div className="flex flex-wrap gap-2 text-[10px] font-mono text-slate-400">
                  {superReport.partitions.map((pt, idx) => (
                    <span key={pt.name} className="inline-flex items-center gap-1">
                      <span className={`w-2 h-2 rounded-sm ${BAR_COLORS[idx % BAR_COLORS.length]}`} />
                      {pt.name} ({fmtBytes(pt.size_bytes)})
                    </span>
                  ))}
                </div>
              </div>

              {superReport.groups.map((grp) => {
                const members = superReport.partitions.filter((p) => p.group_name === grp.name);
                const pct =
                  grp.maximum_size > 0 ? Math.min(100, (grp.used_bytes / grp.maximum_size) * 100) : 0;
                return (
                  <TreeNode
                    key={grp.name}
                    title={<span>Group: {grp.name}</span>}
                    badge={
                      <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${pct > 95 ? "bg-rose-950/60 border-rose-800 text-rose-300" : "bg-emerald-950/60 border-emerald-800 text-emerald-300"}`}>
                        {fmtBytes(grp.used_bytes)} / {fmtBytes(grp.maximum_size)} · Free {fmtBytes(grp.free_bytes)}
                      </span>
                    }
                  >
                    <div className="h-2 w-full bg-[#18202a] rounded overflow-hidden mb-2 border border-[#263241]">
                      <div
                        style={{ width: `${pct}%` }}
                        className={`h-full ${pct > 95 ? "bg-rose-500" : pct > 85 ? "bg-amber-500" : "bg-emerald-500"}`}
                      />
                    </div>
                    <div className="space-y-1 font-mono text-[10px]">
                      {members.map((pt, idx) => {
                        const mpct =
                          grp.maximum_size > 0 ? (pt.size_bytes / grp.maximum_size) * 100 : 0;
                        return (
                          <div key={pt.name} className="grid grid-cols-[140px_1fr_90px] items-center gap-2 px-1.5 py-1 rounded bg-[#11161d] border border-[#1c2530]">
                            <span className="text-slate-200 truncate">{pt.name}</span>
                            <div className="h-1.5 bg-[#0b0f14] rounded overflow-hidden">
                              <div
                                style={{ width: `${Math.max(1, mpct)}%` }}
                                className={`h-full ${BAR_COLORS[idx % BAR_COLORS.length]}`}
                              />
                            </div>
                            <span className="text-right text-slate-300">{fmtBytes(pt.size_bytes)}</span>
                          </div>
                        );
                      })}
                    </div>
                  </TreeNode>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* VIEW 3: ELF DEPS & FAULT LOG INSPECTOR */}
      {view === "diag" && (
        <div className="flex-1 grid grid-cols-1 xl:grid-cols-2 gap-3 min-h-0">
          {/* ELF Deps Card */}
          <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 flex flex-col gap-2 min-h-0">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-100 inline-flex items-center gap-1.5">
                <FileSearch className="w-3.5 h-3.5 text-emerald-400" />
                ELF DT_NEEDED Checker
              </span>
              {elfReport && (
                <div className="flex gap-1 text-[10px] font-mono">
                  <span className="px-1.5 py-0.5 rounded bg-emerald-950/60 border border-emerald-800 text-emerald-300">
                    {elfReport.ok_count}/{elfReport.scanned_count} OK
                  </span>
                  <span className="px-1.5 py-0.5 rounded bg-rose-950/60 border border-rose-800 text-rose-300">
                    {elfReport.missing_count} miss
                  </span>
                  <span className="px-1.5 py-0.5 rounded bg-amber-950/60 border border-amber-800 text-amber-300">
                    {elfReport.mismatch_count} arch
                  </span>
                </div>
              )}
            </div>
            <div className="flex gap-1.5 text-[11px]">
              <input
                value={elfTarget}
                onChange={(e) => setElfTarget(e.target.value)}
                placeholder="Binary/.so or dir path..."
                className="flex-1 bg-[#11161d] border border-[#263241] rounded px-2 py-1 font-mono focus:outline-none focus:border-emerald-500"
              />
              <button
                onClick={browseElfFile}
                className="bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-200 px-2 py-1 rounded"
                title="Browse single ELF file"
              >
                <FolderOpen className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => runElfCheck()}
                disabled={elfBusy || !elfTarget.trim()}
                className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white px-2.5 py-1 rounded font-medium"
              >
                {elfBusy ? "..." : "Check"}
              </button>
            </div>
            <input
              value={elfSearchDirs}
              onChange={(e) => setElfSearchDirs(e.target.value)}
              placeholder="Optional search_dirs (comma-separated; blank = auto-derive)"
              className="bg-[#11161d] border border-[#263241] rounded px-2 py-1 font-mono text-[10px] focus:outline-none focus:border-emerald-500"
            />
            {elfReport && (
              <div className="flex gap-1 text-[10px]">
                {(
                  [
                    ["all", "All"],
                    ["missing", `Missing (${elfReport.missing_count})`],
                    ["mismatches", `Mismatch (${elfReport.mismatch_count})`],
                    ["assumed", `Runtime (${elfReport.assumed_runtime_count})`],
                  ] as Array<[ElfFilter, string]>
                ).map(([k, lbl]) => (
                  <button
                    key={k}
                    onClick={() => setElfFilter(k)}
                    className={`px-2 py-0.5 rounded border ${
                      elfFilter === k
                        ? "bg-[#18202a] border-emerald-500 text-emerald-300"
                        : "bg-[#11161d] border-[#263241] text-slate-400"
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
            )}
            <div className="flex-1 overflow-y-auto space-y-1 text-[10px] font-mono pr-1">
              {!elfReport ? (
                <div className="text-slate-500 font-sans text-xs py-6 text-center">
                  Enter a file or directory to inspect ELF32/ELF64 shared library dependencies.
                </div>
              ) : (
                <>
                  {elfReport.note && (
                    <div className="font-sans text-[10px] px-2 py-1 rounded bg-amber-950/30 border border-amber-900/60 text-amber-300">
                      {elfReport.note}
                    </div>
                  )}
                  {(elfFilter === "all" || elfFilter === "missing") &&
                    elfReport.missing.map((m, i) => (
                      <div key={`m-${i}`} className="px-2 py-1 rounded bg-rose-950/30 border border-rose-900/60 text-rose-300">
                        <div className="flex justify-between gap-2">
                          <span className="font-semibold">{m.needed}</span>
                          <span className="text-rose-400">{m.bitness}</span>
                        </div>
                        <div className="text-slate-400 break-all">{m.binary}</div>
                      </div>
                    ))}
                  {(elfFilter === "all" || elfFilter === "mismatches") &&
                    elfReport.mismatches.map((mm, i) => (
                      <div key={`mm-${i}`} className="px-2 py-1 rounded bg-amber-950/30 border border-amber-900/60 text-amber-300">
                        <div className="flex justify-between gap-2">
                          <span className="font-semibold">{mm.needed}</span>
                          <span>
                            {mm.expected_class} ≠ {mm.found_class}
                          </span>
                        </div>
                        <div className="text-slate-400 break-all">{mm.binary}</div>
                        <div className="text-slate-500 break-all">found: {mm.found_path}</div>
                      </div>
                    ))}
                  {(elfFilter === "all" || elfFilter === "assumed") &&
                    elfReport.assumed_runtime.map((ar, i) => (
                      <div key={`ar-${i}`} className="px-2 py-1 rounded bg-[#11161d] border border-[#1c2530] text-slate-400">
                        <span className="text-sky-300">{ar.needed}</span> ({ar.bitness}) ← {ar.binary}
                      </div>
                    ))}
                  {elfReport.missing_count === 0 &&
                    elfReport.mismatch_count === 0 &&
                    elfFilter !== "assumed" && (
                      <div className="text-emerald-400 font-sans text-xs py-4 text-center">
                        All {elfReport.scanned_count} ELF binaries resolved cleanly.
                      </div>
                    )}
                </>
              )}
            </div>
          </div>

          {/* Fault Log Card */}
          <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 flex flex-col gap-2 min-h-0">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-100 inline-flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                Fault &amp; AVC Log Inspector
              </span>
              {faultReport && (
                <span className="text-[10px] font-mono text-slate-400">
                  {faultReport.total_lines} lines · {fmtBytes(faultReport.file_size_bytes)}
                </span>
              )}
            </div>
            <div className="flex gap-1.5 text-[11px]">
              <input
                value={logPath}
                onChange={(e) => setLogPath(e.target.value)}
                placeholder="Path to logcat.txt, last_kmsg, or pmsg..."
                className="flex-1 bg-[#11161d] border border-[#263241] rounded px-2 py-1 font-mono focus:outline-none focus:border-amber-500"
              />
              <button
                onClick={browseLog}
                className="bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-200 px-2 py-1 rounded"
                title="Browse log file"
              >
                <FolderOpen className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => runFaultParse()}
                disabled={faultBusy || !logPath.trim()}
                className="bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white px-2.5 py-1 rounded font-medium"
              >
                {faultBusy ? "..." : "Parse"}
              </button>
            </div>
            {faultReport && (
              <div className="space-y-1.5">
                <div className="flex flex-wrap gap-1 text-[10px]">
                  {(
                    [
                      ["all", "All"],
                      ["avc", `AVC (${faultReport.summary_counts.avc_denials.unique_groups})`],
                      ["fatal", `Fatal (${faultReport.summary_counts.fatal_exceptions.unique_groups})`],
                      ["native", `Native (${faultReport.summary_counts.native_crashes.unique_groups})`],
                      ["linker", `Linker (${faultReport.summary_counts.linker_errors.unique_groups})`],
                      ["anr", `ANR (${faultReport.summary_counts.anrs.unique_groups})`],
                      ["kernel", `Kernel (${faultReport.summary_counts.kernel_panics.unique_groups})`],
                    ] as Array<[FaultCat, string]>
                  ).map(([k, lbl]) => (
                    <button
                      key={k}
                      onClick={() => setFaultCat(k)}
                      className={`px-1.5 py-0.5 rounded border ${
                        faultCat === k
                          ? "bg-[#18202a] border-amber-500 text-amber-300"
                          : "bg-[#11161d] border-[#263241] text-slate-400"
                      }`}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
                <div className="relative">
                  <Search className="w-3 h-3 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                  <input
                    value={faultQuery}
                    onChange={(e) => setFaultQuery(e.target.value)}
                    placeholder="Filter denials, binaries, packages..."
                    className="w-full bg-[#11161d] border border-[#263241] rounded pl-6 pr-2 py-1 text-[10px] font-mono focus:outline-none focus:border-amber-500"
                  />
                </div>
              </div>
            )}
            <div className="flex-1 overflow-y-auto space-y-1 text-[10px] font-mono pr-1">
              {!faultReport ? (
                <div className="text-slate-500 font-sans text-xs py-6 text-center">
                  Browse a logcat, last_kmsg, or pmsg file to summarize crashes, linker errors, and SELinux denials.
                </div>
              ) : (
                <>
                  {(faultCat === "all" || faultCat === "avc") &&
                    faultReport.avc_denials
                      .filter((d) => matchQ(`${d.scontext} ${d.tcontext} ${d.tclass} ${d.perms} ${d.comm ?? ""}`))
                      .map((d, i) => {
                        const key = `avc-${i}`;
                        return (
                          <button
                            key={key}
                            onClick={() => setExpandedSample(expandedSample === key ? null : key)}
                            className="w-full text-left px-2 py-1 rounded bg-amber-950/25 border border-amber-900/60 text-amber-200"
                          >
                            <div className="flex justify-between gap-2">
                              <span className="truncate">
                                AVC {d.tclass} {"{"}
                                {d.perms}
                                {"}"}
                              </span>
                              <span className="px-1 rounded bg-black/30 text-amber-300 shrink-0">
                                ×{d.count}
                              </span>
                            </div>
                            <div className="text-slate-400 break-all">
                              {d.scontext} → {d.tcontext}
                            </div>
                            {expandedSample === key && d.sample && (
                              <div className="mt-1 pt-1 border-t border-amber-900/40 text-slate-300 break-all">
                                {d.sample}
                              </div>
                            )}
                          </button>
                        );
                      })}

                  {(faultCat === "all" || faultCat === "fatal") &&
                    faultReport.fatal_exceptions
                      .filter((f) => matchQ(`${f.process} ${f.exception_type} ${f.message ?? ""}`))
                      .map((f, i) => {
                        const key = `fat-${i}`;
                        return (
                          <button
                            key={key}
                            onClick={() => setExpandedSample(expandedSample === key ? null : key)}
                            className="w-full text-left px-2 py-1 rounded bg-rose-950/30 border border-rose-900/60 text-rose-200"
                          >
                            <div className="flex justify-between gap-2">
                              <span className="truncate font-semibold">{f.exception_type}</span>
                              <span className="px-1 rounded bg-black/30 text-rose-300 shrink-0">
                                ×{f.count}
                              </span>
                            </div>
                            <div className="text-slate-400">{f.process}</div>
                            {expandedSample === key && (
                              <div className="mt-1 pt-1 border-t border-rose-900/40 text-slate-300 space-y-0.5 break-all">
                                {f.message && <div>{f.message}</div>}
                                {f.top_frames.map((fr, idx) => (
                                  <div key={idx} className="text-slate-400">
                                    {fr}
                                  </div>
                                ))}
                              </div>
                            )}
                          </button>
                        );
                      })}

                  {(faultCat === "all" || faultCat === "native") &&
                    faultReport.native_crashes
                      .filter((n) => matchQ(`${n.binary} ${n.signal} ${n.top_frame ?? ""}`))
                      .map((n, i) => {
                        const key = `nat-${i}`;
                        return (
                          <button
                            key={key}
                            onClick={() => setExpandedSample(expandedSample === key ? null : key)}
                            className="w-full text-left px-2 py-1 rounded bg-rose-950/30 border border-rose-900/60 text-rose-200"
                          >
                            <div className="flex justify-between gap-2">
                              <span className="truncate">
                                {n.signal} · {n.binary}
                              </span>
                              <span className="px-1 rounded bg-black/30 text-rose-300 shrink-0">
                                ×{n.count}
                              </span>
                            </div>
                            {n.top_frame && <div className="text-slate-400 break-all">{n.top_frame}</div>}
                            {expandedSample === key && n.sample && (
                              <div className="mt-1 pt-1 border-t border-rose-900/40 text-slate-300 break-all">
                                {n.sample}
                              </div>
                            )}
                          </button>
                        );
                      })}

                  {(faultCat === "all" || faultCat === "linker") &&
                    faultReport.linker_errors
                      .filter((l) => matchQ(`${l.binary} ${l.reason} ${l.missing_ref ?? ""}`))
                      .map((l, i) => {
                        const key = `lnk-${i}`;
                        return (
                          <button
                            key={key}
                            onClick={() => setExpandedSample(expandedSample === key ? null : key)}
                            className="w-full text-left px-2 py-1 rounded bg-rose-950/25 border border-rose-900/60 text-rose-200"
                          >
                            <div className="flex justify-between gap-2">
                              <span className="truncate">LINK · {l.binary}</span>
                              <span className="px-1 rounded bg-black/30 text-rose-300 shrink-0">
                                ×{l.count}
                              </span>
                            </div>
                            <div className="text-slate-400 break-all">{l.reason}</div>
                            {expandedSample === key && l.sample && (
                              <div className="mt-1 pt-1 border-t border-rose-900/40 text-slate-300 break-all">
                                {l.sample}
                              </div>
                            )}
                          </button>
                        );
                      })}

                  {(faultCat === "all" || faultCat === "anr") &&
                    faultReport.anrs
                      .filter((a) => matchQ(`${a.package} ${a.reason ?? ""}`))
                      .map((a, i) => {
                        const key = `anr-${i}`;
                        return (
                          <button
                            key={key}
                            onClick={() => setExpandedSample(expandedSample === key ? null : key)}
                            className="w-full text-left px-2 py-1 rounded bg-amber-950/25 border border-amber-900/60 text-amber-200"
                          >
                            <div className="flex justify-between gap-2">
                              <span className="truncate">ANR · {a.package}</span>
                              <span className="px-1 rounded bg-black/30 text-amber-300 shrink-0">
                                ×{a.count}
                              </span>
                            </div>
                            {a.reason && <div className="text-slate-400 break-all">{a.reason}</div>}
                            {expandedSample === key && a.sample && (
                              <div className="mt-1 pt-1 border-t border-amber-900/40 text-slate-300 break-all">
                                {a.sample}
                              </div>
                            )}
                          </button>
                        );
                      })}

                  {(faultCat === "all" || faultCat === "kernel") &&
                    faultReport.kernel_panics
                      .filter((k) => matchQ(`${k.kind} ${k.summary}`))
                      .map((k, i) => {
                        const key = `krn-${i}`;
                        return (
                          <button
                            key={key}
                            onClick={() => setExpandedSample(expandedSample === key ? null : key)}
                            className="w-full text-left px-2 py-1 rounded bg-sky-950/25 border border-sky-900/60 text-sky-200"
                          >
                            <div className="flex justify-between gap-2">
                              <span className="truncate">{k.kind}</span>
                              <span className="px-1 rounded bg-black/30 text-sky-300 shrink-0">
                                ×{k.count}
                              </span>
                            </div>
                            <div className="text-slate-400 break-all">{k.summary}</div>
                            {expandedSample === key && k.sample && (
                              <div className="mt-1 pt-1 border-t border-sky-900/40 text-slate-300 break-all">
                                {k.sample}
                              </div>
                            )}
                          </button>
                        );
                      })}
                </>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
