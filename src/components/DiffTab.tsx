import React, { useEffect, useMemo, useState } from "react";
import { GitCompare, ArrowLeftRight, Search, ShieldCheck, ShieldAlert, Columns2 } from "lucide-react";
import { api, fmtBytes } from "../api";
import type {
  AuditCategory,
  AuditFinding,
  AuditableTextFile,
  PartitionDiff,
  PortDiffReport,
  PortDiffScope,
  ProjectSummary,
  RomAuditReport,
  SideBySideDiffResult,
} from "../types";

interface Props {
  activeSlug: string | null;
  projects: ProjectSummary[];
  pushLog: (stream: string, line: string) => void;
}

type Mode = "side_by_side" | "single" | "cross" | "audit";
type Filter = "all" | "added" | "removed" | "content_changed" | "metadata_changed";
type TextCategoryFilter = "all" | "build.prop" | "vintf_manifest" | "file_contexts" | "sepolicy_cil";

const AUDIT_CAT_LABELS: Record<AuditCategory, string> = {
  selinux_props: "SELinux Props",
  init_apex: "Init / APEX",
  camera_xml: "Camera XML",
  swap_fstab: "Swap / fstab",
  size_collision: "Size / Case",
};

const SCOPES: Array<{ id: PortDiffScope; label: string }> = [
  { id: "props", label: "Props" },
  { id: "permissions", label: "Permissions" },
  { id: "hardware_blobs", label: "Hardware Blobs" },
  { id: "all", label: "All" },
];

export const DiffTab: React.FC<Props> = ({ activeSlug, projects, pushLog }) => {
  const [mode, setMode] = useState<Mode>("side_by_side");

  // Side-by-side text diff state
  const [sbsTargetMode, setSbsTargetMode] = useState<"stock_vs_work" | "base_vs_donor">("stock_vs_work");
  const [auditableFiles, setAuditableFiles] = useState<AuditableTextFile[]>([]);
  const [sbsCategory, setSbsCategory] = useState<TextCategoryFilter>("all");
  const [sbsRelPath, setSbsRelPath] = useState("");
  const [sbsChangesOnly, setSbsChangesOnly] = useState(false);
  const [sbsDiff, setSbsDiff] = useState<SideBySideDiffResult | null>(null);

  // Single-project diff state
  const [partition, setPartition] = useState("system");
  const [diff, setDiff] = useState<PartitionDiff | null>(null);
  const [filter, setFilter] = useState<Filter>("all");

  // Cross-project porting diff state
  const [baseSlug, setBaseSlug] = useState<string>(activeSlug ?? projects[0]?.slug ?? "");
  const [donorSlug, setDonorSlug] = useState<string>(
    projects.find((p) => p.slug !== (activeSlug ?? ""))?.slug ?? projects[0]?.slug ?? ""
  );
  const [partOptions, setPartOptions] = useState<string[]>(["system", "vendor"]);
  const [crossPart, setCrossPart] = useState("system");
  const [scope, setScope] = useState<PortDiffScope>("props");
  const [normalizeSar, setNormalizeSar] = useState(true);
  const [portReport, setPortReport] = useState<PortDiffReport | null>(null);
  const [auditReport, setAuditReport] = useState<RomAuditReport | null>(null);
  const [auditCat, setAuditCat] = useState<AuditCategory | "all">("all");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (activeSlug && !baseSlug) setBaseSlug(activeSlug);
    if (!donorSlug && projects.length > 0) {
      const other = projects.find((p) => p.slug !== (activeSlug ?? baseSlug));
      if (other) setDonorSlug(other.slug);
    }
  }, [activeSlug, projects]);

  useEffect(() => {
    if (!baseSlug || !donorSlug) return;
    api
      .listCommonPartitions(baseSlug, donorSlug)
      .then((list) => {
        if (list.length > 0) {
          setPartOptions(list);
          if (!list.includes(crossPart)) setCrossPart(list[0]);
        }
      })
      .catch(() => {});
  }, [baseSlug, donorSlug]);

  useEffect(() => {
    if (!baseSlug) return;
    const donorArg = sbsTargetMode === "base_vs_donor" ? donorSlug : null;
    if (sbsTargetMode === "base_vs_donor" && !donorSlug) return;
    api
      .listAuditableTextFiles(baseSlug, donorArg)
      .then((files) => {
        setAuditableFiles(files);
        if (files.length > 0 && !sbsRelPath) setSbsRelPath(files[0].rel_path);
      })
      .catch(() => {});
  }, [baseSlug, donorSlug, sbsTargetMode]);

  const runSideBySideDiff = async (pathOverride?: string) => {
    const targetPath = (pathOverride ?? sbsRelPath).trim();
    if (!baseSlug || !targetPath) return;
    setBusy(true);
    try {
      const donorArg = sbsTargetMode === "base_vs_donor" ? donorSlug : null;
      const res = await api.diffTextFiles(baseSlug, donorArg, targetPath, 1500);
      setSbsDiff(res);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const filteredAuditableFiles = useMemo(() => {
    return auditableFiles.filter((f) => {
      if (sbsCategory !== "all") {
        if (sbsCategory === "vintf_manifest") {
          if (f.category !== "vintf_manifest" && f.category !== "vintf_matrix") return false;
        } else if (f.category !== sbsCategory) {
          return false;
        }
      }
      return true;
    });
  }, [auditableFiles, sbsCategory]);

  const visibleSbsRows = useMemo(() => {
    if (!sbsDiff) return [];
    const q = query.trim().toLowerCase();
    return sbsDiff.rows.filter((r) => {
      if (sbsChangesOnly && r.status === "unchanged") return false;
      if (!q) return true;
      return (
        (r.left_text ?? "").toLowerCase().includes(q) ||
        (r.right_text ?? "").toLowerCase().includes(q)
      );
    });
  }, [sbsDiff, sbsChangesOnly, query]);

  const runSingleDiff = async () => {
    if (!activeSlug || !partition.trim()) return;
    setBusy(true);
    try {
      setDiff(await api.diffPartition(activeSlug, partition.trim()));
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const runCrossDiff = async () => {
    if (!baseSlug || !donorSlug || !crossPart) return;
    setBusy(true);
    try {
      const rep = await api.diffProjects(baseSlug, donorSlug, crossPart, scope, normalizeSar, 200);
      setPortReport(rep);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const runPrePackAudit = async () => {
    if (!baseSlug || !donorSlug) return;
    setBusy(true);
    try {
      const rep = await api.compareDonorBase(baseSlug, donorSlug);
      setAuditReport(rep);
      pushLog(
        rep.summary.error_count > 0 ? "err" : "sys",
        `Pre-Pack Gate: ${rep.summary.error_count} error(s), ${rep.summary.warn_count} warn(s), ${rep.summary.info_count} info`
      );
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const filterFindings = (items: AuditFinding[]) => {
    const q = query.trim().toLowerCase();
    return items.filter((f) => {
      if (auditCat !== "all" && f.category !== auditCat) return false;
      if (!q) return true;
      return (
        f.message.toLowerCase().includes(q) ||
        (f.path ?? "").toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q)
      );
    });
  };

  const filteredProps = useMemo(() => {
    if (!portReport) return [];
    const q = query.trim().toLowerCase();
    if (!q) return portReport.props;
    return portReport.props.filter(
      (p) =>
        p.key.toLowerCase().includes(q) ||
        p.normalized_file.toLowerCase().includes(q) ||
        (p.base_value ?? "").toLowerCase().includes(q) ||
        (p.donor_value ?? "").toLowerCase().includes(q)
    );
  }, [portReport, query]);

  const filteredFiles = useMemo(() => {
    if (!portReport) return [];
    const q = query.trim().toLowerCase();
    if (!q) return portReport.files;
    return portReport.files.filter((f) => f.normalized_path.toLowerCase().includes(q));
  }, [portReport, query]);

  return (
    <div className="bg-[#11161d] border border-[#263241] rounded p-3 h-full flex flex-col min-h-0">
      {/* Mode switch header */}
      <div className="flex items-center justify-between border-b border-[#263241] pb-2 mb-2.5 gap-2">
        <div className="flex items-center gap-2">
          <GitCompare className="w-4 h-4 text-emerald-400" />
          <div className="inline-flex rounded border border-[#263241] bg-[#0b0f14] p-0.5 text-[11px]">
            <button
              onClick={() => setMode("side_by_side")}
              className={`px-2.5 py-1 rounded transition-colors inline-flex items-center gap-1 ${
                mode === "side_by_side"
                  ? "bg-teal-600/25 text-teal-300 font-medium"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Columns2 className="w-3 h-3" />
              Side-by-Side Diff
            </button>
            <button
              onClick={() => setMode("single")}
              className={`px-2.5 py-1 rounded transition-colors ${
                mode === "single"
                  ? "bg-[#18202a] text-slate-100 font-medium"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Tree Diff (stock vs work)
            </button>
            <button
              onClick={() => setMode("cross")}
              className={`px-2.5 py-1 rounded transition-colors inline-flex items-center gap-1 ${
                mode === "cross"
                  ? "bg-emerald-600/25 text-emerald-300 font-medium"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <ArrowLeftRight className="w-3 h-3" />
              Cross-Project Port Diff (base vs donor)
            </button>
            <button
              onClick={() => setMode("audit")}
              className={`px-2.5 py-1 rounded transition-colors inline-flex items-center gap-1 ${
                mode === "audit"
                  ? "bg-amber-600/25 text-amber-300 font-medium"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <ShieldCheck className="w-3 h-3" />
              Pre-Pack Gate
            </button>
          </div>
        </div>
        <span className="text-[10px] font-mono text-slate-500">Read-Only Inspector</span>
      </div>

      {mode === "side_by_side" ? (
        <div className="flex-1 flex flex-col gap-2.5 min-h-0">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={sbsTargetMode}
              onChange={(e) => setSbsTargetMode(e.target.value as typeof sbsTargetMode)}
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono text-[11px]"
            >
              <option value="stock_vs_work">Stock vs Work</option>
              <option value="base_vs_donor">Base vs Port/Donor</option>
            </select>
            <select
              value={baseSlug}
              onChange={(e) => setBaseSlug(e.target.value)}
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono text-[11px]"
            >
              {projects.map((p) => (
                <option key={p.slug} value={p.slug}>
                  {sbsTargetMode === "base_vs_donor" ? `Base: ${p.slug}` : `Project: ${p.slug}`}
                </option>
              ))}
            </select>
            {sbsTargetMode === "base_vs_donor" && (
              <>
                <ArrowLeftRight className="w-3.5 h-3.5 text-slate-500" />
                <select
                  value={donorSlug}
                  onChange={(e) => setDonorSlug(e.target.value)}
                  className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono text-[11px]"
                >
                  {projects.map((p) => (
                    <option key={p.slug} value={p.slug}>
                      Port: {p.slug}
                    </option>
                  ))}
                </select>
              </>
            )}

            <div className="flex items-center gap-1 text-[10px]">
              {(
                [
                  ["all", "All"],
                  ["build.prop", "build.prop"],
                  ["vintf_manifest", "VINTF XML"],
                  ["file_contexts", "file_contexts"],
                  ["sepolicy_cil", "plat_sepolicy.cil"],
                ] as Array<[TextCategoryFilter, string]>
              ).map(([cat, label]) => (
                <button
                  key={cat}
                  onClick={() => setSbsCategory(cat)}
                  className={`px-2 py-1 rounded border ${
                    sbsCategory === cat
                      ? "bg-[#18202a] border-teal-500 text-teal-300"
                      : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-2 text-xs">
            <input
              value={sbsRelPath}
              onChange={(e) => setSbsRelPath(e.target.value)}
              list="auditable-files-list"
              placeholder="Relative path under work/partitions/ (e.g. vendor/build.prop, vendor/etc/vintf/manifest.xml, system/etc/selinux/plat_sepolicy.cil)"
              className="flex-1 bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1 text-xs font-mono text-slate-200 focus:outline-none focus:border-teal-500"
            />
            <datalist id="auditable-files-list">
              {filteredAuditableFiles.map((f) => (
                <option key={f.rel_path} value={f.rel_path}>
                  [{f.category}] {f.rel_path}
                </option>
              ))}
            </datalist>
            <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer whitespace-nowrap">
              <input
                type="checkbox"
                checked={sbsChangesOnly}
                onChange={(e) => setSbsChangesOnly(e.target.checked)}
                className="accent-teal-500"
              />
              Changes only
            </label>
            <button
              onClick={() => runSideBySideDiff()}
              disabled={busy || !baseSlug || !sbsRelPath.trim()}
              className="bg-teal-600 hover:bg-teal-500 disabled:opacity-40 text-white text-xs px-3 py-1 rounded font-medium whitespace-nowrap"
            >
              Diff File
            </button>
          </div>

          {filteredAuditableFiles.length > 0 && (
            <div className="flex items-center gap-1 overflow-x-auto pb-0.5 text-[10px] font-mono">
              {filteredAuditableFiles.slice(0, 12).map((f) => (
                <button
                  key={f.rel_path}
                  onClick={() => {
                    setSbsRelPath(f.rel_path);
                    runSideBySideDiff(f.rel_path);
                  }}
                  className={`px-2 py-0.5 rounded border whitespace-nowrap transition-colors ${
                    sbsRelPath === f.rel_path
                      ? "bg-teal-950/60 border-teal-700 text-teal-200"
                      : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {f.rel_path}
                </button>
              ))}
            </div>
          )}

          {sbsDiff ? (
            <>
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                <div className="flex items-center gap-3">
                  <span className="text-emerald-400">+{sbsDiff.added_lines} added</span>
                  <span className="text-rose-400">-{sbsDiff.removed_lines} removed</span>
                  <span className="text-amber-300">~{sbsDiff.modified_lines} modified</span>
                  <span className="text-slate-500">{sbsDiff.unchanged_lines} unchanged</span>
                </div>
                <div className="relative w-60">
                  <Search className="w-3 h-3 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                  <input
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Filter diff lines..."
                    className="w-full bg-[#0b0f14] border border-[#263241] rounded pl-6 pr-2 py-0.5 text-[11px] font-mono"
                  />
                </div>
              </div>

              <div className="flex-1 overflow-auto border border-[#263241] rounded bg-[#0b0f14]">
                <table className="w-full text-[11px] font-mono border-collapse table-fixed">
                  <thead className="sticky top-0 bg-[#11161d] border-b border-[#263241] text-slate-400 font-sans text-[10px]">
                    <tr>
                      <th className="w-10 py-1 px-1.5 text-right border-r border-[#1e2733]">#</th>
                      <th className="py-1 px-2 text-left border-r border-[#263241] w-[calc(50%-2.5rem)]">
                        {sbsDiff.left_label}
                      </th>
                      <th className="w-10 py-1 px-1.5 text-right border-r border-[#1e2733]">#</th>
                      <th className="py-1 px-2 text-left w-[calc(50%-2.5rem)]">
                        {sbsDiff.right_label}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleSbsRows.map((row, idx) => {
                      const leftBg =
                        row.status === "removed"
                          ? "bg-rose-950/40 text-rose-200"
                          : row.status === "modified"
                          ? "bg-amber-950/35 text-amber-200"
                          : "text-slate-300";
                      const rightBg =
                        row.status === "added"
                          ? "bg-emerald-950/40 text-emerald-200"
                          : row.status === "modified"
                          ? "bg-amber-950/35 text-amber-200"
                          : "text-slate-300";
                      return (
                        <tr key={idx} className="border-b border-[#141b24] align-top">
                          <td className="px-1.5 py-0.5 text-right text-slate-600 border-r border-[#1e2733] select-none">
                            {row.left_line_no ?? ""}
                          </td>
                          <td className={`px-2 py-0.5 border-r border-[#263241] whitespace-pre-wrap break-all ${leftBg}`}>
                            {row.left_text ?? ""}
                          </td>
                          <td className="px-1.5 py-0.5 text-right text-slate-600 border-r border-[#1e2733] select-none">
                            {row.right_line_no ?? ""}
                          </td>
                          <td className={`px-2 py-0.5 whitespace-pre-wrap break-all ${rightBg}`}>
                            {row.right_text ?? ""}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 text-center px-6">
              Select a <code>build.prop</code>, VINTF <code>manifest.xml</code>, <code>file_contexts</code>, or <code>plat_sepolicy.cil</code> file above to audit Stock vs. Port edits side-by-side.
            </div>
          )}
        </div>
      ) : mode === "audit" ? (
        <div className="flex-1 flex flex-col gap-2.5 min-h-0">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={baseSlug}
              onChange={(e) => setBaseSlug(e.target.value)}
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono"
            >
              {projects.map((p) => (
                <option key={p.slug} value={p.slug}>
                  Base: {p.slug}
                </option>
              ))}
            </select>
            <ArrowLeftRight className="w-3.5 h-3.5 text-slate-500" />
            <select
              value={donorSlug}
              onChange={(e) => setDonorSlug(e.target.value)}
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono"
            >
              {projects.map((p) => (
                <option key={p.slug} value={p.slug}>
                  Donor: {p.slug}
                </option>
              ))}
            </select>
            <button
              onClick={runPrePackAudit}
              disabled={busy || !baseSlug || !donorSlug}
              className="ml-auto bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white text-xs px-3 py-1 rounded font-medium inline-flex items-center gap-1.5"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              Run Pre-Pack Audit
            </button>
          </div>

          {auditReport ? (
            <>
              <div className="grid grid-cols-4 gap-2 text-xs">
                <div className="bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">Gate Verdict</div>
                  <div className="text-xs font-mono font-semibold mt-0.5 inline-flex items-center gap-1">
                    {auditReport.summary.boot_safe ? (
                      <>
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                        <span className="text-emerald-300">BOOT SAFE</span>
                      </>
                    ) : (
                      <>
                        <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                        <span className="text-rose-300">BLOCKED</span>
                      </>
                    )}
                  </div>
                </div>
                <div className="bg-[#0b0f14] border border-rose-900/50 rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">ERROR</div>
                  <div className="text-sm font-mono font-semibold text-rose-300">
                    {auditReport.summary.error_count}
                  </div>
                </div>
                <div className="bg-[#0b0f14] border border-amber-900/50 rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">WARN</div>
                  <div className="text-sm font-mono font-semibold text-amber-300">
                    {auditReport.summary.warn_count}
                  </div>
                </div>
                <div className="bg-[#0b0f14] border border-sky-900/50 rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">INFO</div>
                  <div className="text-sm font-mono font-semibold text-sky-300">
                    {auditReport.summary.info_count}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <button
                  onClick={() => setAuditCat("all")}
                  className={`px-2 py-1 rounded border ${
                    auditCat === "all"
                      ? "bg-[#18202a] border-emerald-500 text-emerald-300"
                      : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  All Checks
                </button>
                {(Object.keys(AUDIT_CAT_LABELS) as AuditCategory[]).map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setAuditCat(cat)}
                    className={`px-2 py-1 rounded border ${
                      auditCat === cat
                        ? "bg-[#18202a] border-emerald-500 text-emerald-300"
                        : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {AUDIT_CAT_LABELS[cat]}
                  </button>
                ))}
                <div className="relative flex-1 min-w-[180px] ml-auto">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                  <input
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Filter findings..."
                    className="w-full bg-[#0b0f14] border border-[#263241] rounded pl-7 pr-2 py-1 text-xs font-mono focus:outline-none focus:border-emerald-500"
                  />
                </div>
              </div>

              <div className="flex-1 overflow-y-auto space-y-2 pr-1">
                {(
                  [
                    ["ERROR", filterFindings(auditReport.errors), "bg-rose-950/30 border-rose-900/60 text-rose-300"],
                    ["WARN", filterFindings(auditReport.warnings), "bg-amber-950/25 border-amber-900/60 text-amber-300"],
                    ["INFO", filterFindings(auditReport.info), "bg-sky-950/20 border-sky-900/50 text-sky-300"],
                  ] as Array<[string, AuditFinding[], string]>
                ).map(([label, items, cls]) =>
                  items.length === 0 ? null : (
                    <div key={label} className="space-y-1">
                      <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                        {label} ({items.length})
                      </div>
                      {items.map((f, idx) => (
                        <div key={`${label}-${idx}`} className={`border rounded px-2.5 py-1.5 text-[11px] ${cls}`}>
                          <div className="flex items-start justify-between gap-2">
                            <span>{f.message}</span>
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-black/30 whitespace-nowrap">
                              {AUDIT_CAT_LABELS[f.category]}
                            </span>
                          </div>
                          {f.path && (
                            <div className="text-[10px] font-mono text-slate-400 mt-0.5 break-all">
                              {f.path}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )
                )}
              </div>
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 text-center px-6">
              Runs 5 automated checks across Base &amp; Donor: SELinux property contexts, init .rc/APEX services, camera XML vs libmmcamera_*.so, swap/fstab entries, and NTFS case-collisions/size caps.
            </div>
          )}
        </div>
      ) : mode === "single" ? (
        !activeSlug ? (
          <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
            Select an active project in Projects &amp; Source first.
          </div>
        ) : (
          <div className="flex-1 flex flex-col min-h-0">
            <div className="flex items-center justify-between mb-2.5 gap-2">
              <div className="flex items-center gap-2">
                <input
                  value={partition}
                  onChange={(e) => setPartition(e.target.value)}
                  placeholder="partition (e.g. system)"
                  className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-xs font-mono w-40"
                />
                <button
                  onClick={runSingleDiff}
                  disabled={busy}
                  className="bg-emerald-600 hover:bg-emerald-500 text-white text-xs px-3 py-1 rounded"
                >
                  Run Diff
                </button>
              </div>

              {diff && (
                <div className="flex items-center gap-1 text-[11px]">
                  {(
                    [
                      ["all", `All (${diff.added.length + diff.removed.length + diff.content_changed.length + diff.metadata_changed.length})`],
                      ["added", `Added (${diff.added.length})`],
                      ["removed", `Removed (${diff.removed.length})`],
                      ["content_changed", `Modified (${diff.content_changed.length})`],
                      ["metadata_changed", `Metadata (${diff.metadata_changed.length})`],
                    ] as Array<[Filter, string]>
                  ).map(([k, label]) => (
                    <button
                      key={k}
                      onClick={() => setFilter(k)}
                      className={`px-2 py-1 rounded border ${
                        filter === k
                          ? "bg-[#18202a] border-emerald-500 text-emerald-300"
                          : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {!diff ? (
              <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
                Enter a partition name and click &quot;Run Diff&quot; to inspect stock vs work SHA-256 differences.
              </div>
            ) : (
              <div className="flex-1 overflow-y-auto font-mono text-[11px] space-y-1">
                <div className="text-[11px] font-sans text-slate-400 mb-2">
                  Unchanged files: <span className="text-slate-200 font-mono">{diff.unchanged_count}</span>
                </div>
                {(filter === "all" || filter === "added") &&
                  diff.added.map((e) => (
                    <div key={`a-${e.path}`} className="bg-emerald-950/30 border border-emerald-900/60 rounded px-2 py-1 flex justify-between">
                      <span className="text-emerald-300">+ {e.path}</span>
                      <span className="text-slate-400">{fmtBytes(e.work_size ?? 0)}</span>
                    </div>
                  ))}
                {(filter === "all" || filter === "removed") &&
                  diff.removed.map((e) => (
                    <div key={`r-${e.path}`} className="bg-rose-950/30 border border-rose-900/60 rounded px-2 py-1 flex justify-between">
                      <span className="text-rose-300">- {e.path}</span>
                      <span className="text-slate-400">{fmtBytes(e.stock_size ?? 0)}</span>
                    </div>
                  ))}
                {(filter === "all" || filter === "content_changed") &&
                  diff.content_changed.map((e) => (
                    <div key={`c-${e.path}`} className="bg-amber-950/30 border border-amber-900/60 rounded px-2 py-1 flex justify-between">
                      <span className="text-amber-300">~ {e.path}</span>
                      <span className="text-slate-400">
                        {fmtBytes(e.stock_size ?? 0)} → {fmtBytes(e.work_size ?? 0)}
                      </span>
                    </div>
                  ))}
                {(filter === "all" || filter === "metadata_changed") &&
                  diff.metadata_changed.map((e) => (
                    <div key={`m-${e.path}`} className="bg-sky-950/30 border border-sky-900/60 rounded px-2 py-1">
                      <div className="text-sky-300">M {e.path}</div>
                      <div className="text-[10px] text-slate-400">
                        {e.stock_meta ?? "—"} → {e.work_meta ?? "—"} | {e.stock_context ?? "—"} → {e.work_context ?? "—"}
                      </div>
                    </div>
                  ))}
              </div>
            )}
          </div>
        )
      ) : (
        <div className="flex-1 flex flex-col gap-2.5 min-h-0">
          {/* Controls bar */}
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={baseSlug}
              onChange={(e) => setBaseSlug(e.target.value)}
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono"
            >
              {projects.map((p) => (
                <option key={p.slug} value={p.slug}>
                  Base: {p.slug}
                </option>
              ))}
            </select>
            <ArrowLeftRight className="w-3.5 h-3.5 text-slate-500" />
            <select
              value={donorSlug}
              onChange={(e) => setDonorSlug(e.target.value)}
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono"
            >
              {projects.map((p) => (
                <option key={p.slug} value={p.slug}>
                  Donor: {p.slug}
                </option>
              ))}
            </select>
            <select
              value={crossPart}
              onChange={(e) => setCrossPart(e.target.value)}
              className="bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono"
            >
              {partOptions.map((pt) => (
                <option key={pt} value={pt}>
                  {pt}
                </option>
              ))}
            </select>
            <div className="flex items-center gap-1 text-[11px]">
              {SCOPES.map((s) => (
                <button
                  key={s.id}
                  onClick={() => setScope(s.id)}
                  className={`px-2 py-1 rounded border ${
                    scope === s.id
                      ? "bg-[#18202a] border-emerald-500 text-emerald-300"
                      : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {s.label}
                </button>
              ))}
            </div>
            <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer ml-1">
              <input
                type="checkbox"
                checked={normalizeSar}
                onChange={(e) => setNormalizeSar(e.target.checked)}
              />
              Auto-Normalize SAR
            </label>
            <button
              onClick={runCrossDiff}
              disabled={busy || !baseSlug || !donorSlug}
              className="ml-auto bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs px-3 py-1 rounded font-medium"
            >
              Compare Projects
            </button>
          </div>

          {portReport && (
            <>
              {/* Summary metric cards + SAR detection badges */}
              <div className="grid grid-cols-5 gap-2 text-xs">
                <div className="bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">Layout</div>
                  <div className="text-[10px] font-mono mt-0.5 flex flex-wrap gap-1">
                    <span className={`px-1 rounded border ${portReport.base_sar_detected ? "bg-sky-950 text-sky-300 border-sky-800" : "bg-[#18202a] text-slate-300 border-[#263241]"}`}>
                      B: {portReport.base_sar_detected ? "SAR" : "Classic"}
                    </span>
                    <span className={`px-1 rounded border ${portReport.donor_sar_detected ? "bg-sky-950 text-sky-300 border-sky-800" : "bg-[#18202a] text-slate-300 border-[#263241]"}`}>
                      D: {portReport.donor_sar_detected ? "SAR" : "Classic"}
                    </span>
                  </div>
                </div>
                <div className="bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">Only in Base</div>
                  <div className="text-sm font-mono font-semibold text-rose-300">{portReport.summary.only_in_base}</div>
                </div>
                <div className="bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">Only in Donor</div>
                  <div className="text-sm font-mono font-semibold text-emerald-300">{portReport.summary.only_in_donor}</div>
                </div>
                <div className="bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">Changed</div>
                  <div className="text-sm font-mono font-semibold text-amber-300">{portReport.summary.content_changed}</div>
                </div>
                <div className="bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-400">Props Diff</div>
                  <div className="text-sm font-mono font-semibold text-sky-300">{portReport.summary.prop_diffs}</div>
                </div>
              </div>

              {/* Search box */}
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter results by path, key, or value..."
                  className="w-full bg-[#0b0f14] border border-[#263241] rounded pl-7 pr-2 py-1 text-xs font-mono focus:outline-none focus:border-emerald-500"
                />
              </div>

              {/* Results table */}
              <div className="flex-1 overflow-y-auto border border-[#1c2530] rounded">
                {portReport.scope === "props" ? (
                  <table className="w-full text-[11px] font-mono border-collapse">
                    <thead className="sticky top-0 bg-[#11161d] border-b border-[#263241] font-sans text-slate-400">
                      <tr className="text-left">
                        <th className="py-1.5 px-2">File</th>
                        <th className="py-1.5 px-2">Key</th>
                        <th className="py-1.5 px-2">Status</th>
                        <th className="py-1.5 px-2">Base ({portReport.base_project})</th>
                        <th className="py-1.5 px-2">Donor ({portReport.donor_project})</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredProps.map((p, i) => (
                        <tr key={`${p.normalized_file}-${p.key}-${i}`} className="border-b border-[#1c2530] hover:bg-[#18202a]/50">
                          <td className="py-1 px-2 text-slate-400 whitespace-nowrap">{p.normalized_file}</td>
                          <td className="py-1 px-2 text-slate-100 break-all">{p.key}</td>
                          <td className="py-1 px-2 whitespace-nowrap">
                            <span
                              className={
                                p.status === "only_in_donor"
                                  ? "text-emerald-400"
                                  : p.status === "only_in_base"
                                  ? "text-rose-400"
                                  : "text-amber-300"
                              }
                            >
                              {p.status}
                            </span>
                          </td>
                          <td className="py-1 px-2 text-slate-300 break-all">{p.base_value ?? "—"}</td>
                          <td className="py-1 px-2 text-slate-300 break-all">{p.donor_value ?? "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <table className="w-full text-[11px] font-mono border-collapse">
                    <thead className="sticky top-0 bg-[#11161d] border-b border-[#263241] font-sans text-slate-400">
                      <tr className="text-left">
                        <th className="py-1.5 px-2">Normalized Path</th>
                        <th className="py-1.5 px-2">Status</th>
                        <th className="py-1.5 px-2 text-right">Base Size</th>
                        <th className="py-1.5 px-2 text-right">Donor Size</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredFiles.map((f) => (
                        <tr key={f.normalized_path} className="border-b border-[#1c2530] hover:bg-[#18202a]/50">
                          <td className="py-1 px-2 text-slate-100 break-all">{f.normalized_path}</td>
                          <td className="py-1 px-2 whitespace-nowrap">
                            <span
                              className={
                                f.status === "only_in_donor"
                                  ? "text-emerald-400"
                                  : f.status === "only_in_base"
                                  ? "text-rose-400"
                                  : "text-amber-300"
                              }
                            >
                              {f.status}
                            </span>
                          </td>
                          <td className="py-1 px-2 text-right text-slate-400">
                            {f.base_size != null ? fmtBytes(f.base_size) : "—"}
                          </td>
                          <td className="py-1 px-2 text-right text-slate-400">
                            {f.donor_size != null ? fmtBytes(f.donor_size) : "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {portReport.truncated && (
                  <div className="text-[10px] text-amber-300 font-sans px-2 py-1.5 bg-amber-950/20 border-t border-amber-900/50">
                    Showing first {portReport.limit} entries. Narrow the scope pill or use search to focus.
                  </div>
                )}
              </div>
            </>
          )}

          {!portReport && (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
              Choose Base &amp; Donor projects, pick a scope, and click &quot;Compare Projects&quot;. SAR layout differences are normalized automatically.
            </div>
          )}
        </div>
      )}
    </div>
  );
};
