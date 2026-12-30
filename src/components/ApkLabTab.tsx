import React, { useEffect, useMemo, useState } from "react";
import {
  FileArchive,
  Search,
  RefreshCw,
  ShieldCheck,
  Hammer,
  FolderOpen,
  KeyRound,
  Download,
} from "lucide-react";
import { api, fmtBytes } from "../api";
import type { ApkActionResult, ApkFileInfo, ApkLabWorkspace, ApkToolStatus } from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

const CATEGORIES = ["all", "framework", "priv-app", "app", "jar"] as const;

export const ApkLabTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [status, setStatus] = useState<ApkToolStatus | null>(null);
  const [apks, setApks] = useState<ApkFileInfo[]>([]);
  const [lab, setLab] = useState<ApkLabWorkspace | null>(null);
  const [category, setCategory] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<ApkFileInfo | null>(null);
  const [noSrc, setNoSrc] = useState(true);
  const [lastResult, setLastResult] = useState<ApkActionResult | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAll = async (slug: string) => {
    try {
      const [st, list, ws] = await Promise.all([
        api.getApkToolStatus(),
        api.scanProjectApks(slug),
        api.listApkLabState(slug),
      ]);
      setStatus(st);
      setApks(list);
      setLab(ws);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  useEffect(() => {
    setSelected(null);
    setLastResult(null);
    if (activeSlug) {
      loadAll(activeSlug);
    } else {
      setApks([]);
      setLab(null);
      api.getApkToolStatus().then(setStatus).catch(() => {});
    }
  }, [activeSlug]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return apks.filter((a) => {
      if (category !== "all" && a.category !== category) return false;
      if (!q) return true;
      return a.filename.toLowerCase().includes(q) || a.rel_path.toLowerCase().includes(q);
    });
  }, [apks, category, query]);

  const runAction = async (fn: () => Promise<ApkActionResult>) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      const res = await fn();
      setLastResult(res);
      pushLog(
        res.exit_code === 0 ? "sys" : "err",
        `APK Lab [${res.action}] ${res.target} (exit ${res.exit_code})`
      );
      await loadAll(activeSlug);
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
      {/* Left: Searchable APK/JAR list */}
      <div className="col-span-6 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="flex items-center justify-between border-b border-[#263241] pb-2 mb-2 gap-2">
          <span className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <FileArchive className="w-3.5 h-3.5 text-emerald-400" />
            APKs &amp; JARs ({filtered.length}/{apks.length})
          </span>
          <div className="flex items-center gap-1.5 text-[10px] font-mono">
            <span
              className={`px-1.5 py-0.5 rounded border ${
                status?.java_available && status?.apktool_available && status?.signer_available
                  ? "bg-emerald-950/60 border-emerald-800 text-emerald-300"
                  : "bg-amber-950/60 border-amber-800 text-amber-300"
              }`}
              title={status?.java_version ?? "Java missing"}
            >
              java:{status?.java_available ? "OK" : "NO"} · apktool:{status?.apktool_available ? "3.x" : "NO"} · signer:{status?.signer_available ? "OK" : "NO"}
            </span>
            <button onClick={() => loadAll(activeSlug)} className="text-slate-400 hover:text-slate-100 p-0.5">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="flex items-center gap-1 mb-2 text-[11px]">
          {CATEGORIES.map((c) => (
            <button
              key={c}
              onClick={() => setCategory(c)}
              className={`px-2 py-0.5 rounded border capitalize ${
                category === c
                  ? "bg-[#18202a] border-emerald-500 text-emerald-300"
                  : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
              }`}
            >
              {c}
            </button>
          ))}
        </div>

        <div className="relative mb-2">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by filename or path (e.g. SystemUI, framework-res)..."
            className="w-full bg-[#0b0f14] border border-[#263241] rounded pl-7 pr-2 py-1 text-xs font-mono focus:outline-none focus:border-emerald-500"
          />
        </div>

        <div className="flex-1 overflow-y-auto space-y-1">
          {filtered.length === 0 && (
            <div className="text-xs text-slate-500 py-8 text-center">
              No matching .apk / .jar files under work/partitions/.
            </div>
          )}
          {filtered.slice(0, 300).map((item) => {
            const active = selected?.rel_path === item.rel_path;
            return (
              <button
                key={item.rel_path}
                onClick={() => setSelected(item)}
                className={`w-full text-left px-2 py-1.5 rounded border text-[11px] font-mono transition-colors ${
                  active
                    ? "bg-[#18202a] border-emerald-500/70 text-slate-100"
                    : "bg-[#0b0f14] border-[#263241] text-slate-300 hover:border-slate-500"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-slate-100">{item.filename}</span>
                  <span className="text-[10px] text-slate-400 shrink-0 flex items-center gap-1.5">
                    <span className="px-1 rounded bg-[#18202a] border border-[#263241] text-sky-300">
                      {item.category}
                    </span>
                    {fmtBytes(item.size_bytes)}
                  </span>
                </div>
                <div className="text-[10px] text-slate-500 truncate mt-0.5">{item.rel_path}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Right: Actions & work/apk_lab workspace */}
      <div className="col-span-6 flex flex-col gap-3 min-h-0">
        <div className="bg-[#11161d] border border-[#263241] rounded p-3 space-y-2.5">
          <div className="text-xs uppercase tracking-wider text-slate-300">
            Selected File Actions (writes strictly to work/apk_lab/)
          </div>
          {!selected ? (
            <div className="text-xs text-slate-500 py-2">
              Pick an APK or JAR on the left to install framework, decompile, verify, or sign.
            </div>
          ) : (
            <>
              <div className="bg-[#0b0f14] border border-[#263241] rounded px-2.5 py-1.5 font-mono text-[11px]">
                <div className="text-slate-100 font-semibold">{selected.filename}</div>
                <div className="text-[10px] text-slate-400 truncate">{selected.rel_path}</div>
              </div>
              <label className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={noSrc}
                  onChange={(e) => setNoSrc(e.target.checked)}
                />
                Fast resource-only decompile (<code>--no-src</code>)
              </label>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <button
                  disabled={busy}
                  onClick={() => runAction(() => api.installApkFramework(activeSlug, selected.rel_path))}
                  className="bg-[#18202a] hover:bg-[#222d3b] disabled:opacity-40 border border-[#263241] py-1.5 rounded inline-flex items-center justify-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5 text-sky-400" /> Install Framework
                </button>
                <button
                  disabled={busy}
                  onClick={() => runAction(() => api.decompileApk(activeSlug, selected.rel_path, noSrc))}
                  className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white py-1.5 rounded inline-flex items-center justify-center gap-1.5"
                >
                  <FolderOpen className="w-3.5 h-3.5" /> Decompile
                </button>
                <button
                  disabled={busy}
                  onClick={() => runAction(() => api.signVerifyApk(activeSlug, selected.rel_path, true))}
                  className="bg-[#18202a] hover:bg-[#222d3b] disabled:opacity-40 border border-[#263241] py-1.5 rounded inline-flex items-center justify-center gap-1.5"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" /> Verify Signature
                </button>
                <button
                  disabled={busy}
                  onClick={() => runAction(() => api.signVerifyApk(activeSlug, selected.rel_path, false))}
                  className="bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white py-1.5 rounded inline-flex items-center justify-center gap-1.5"
                >
                  <KeyRound className="w-3.5 h-3.5" /> Zipalign &amp; Sign
                </button>
              </div>
            </>
          )}
        </div>

        <div className="bg-[#11161d] border border-[#263241] rounded p-3 flex-1 min-h-0 flex flex-col gap-2 overflow-y-auto">
          <div className="text-xs uppercase tracking-wider text-slate-300">
            work/apk_lab/ Artifacts
          </div>
          <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
            <div className="bg-[#0b0f14] border border-[#263241] rounded p-2">
              <div className="text-[10px] font-sans text-slate-400 mb-1">
                Decoded Trees ({lab?.decoded_dirs.length ?? 0})
              </div>
              {lab?.decoded_dirs.length ? (
                lab.decoded_dirs.map((d) => (
                  <div key={d} className="flex items-center justify-between py-0.5 gap-1">
                    <span className="truncate text-slate-200">{d}</span>
                    <button
                      disabled={busy}
                      onClick={() => runAction(() => api.rebuildApk(activeSlug, d))}
                      className="text-[10px] font-sans bg-emerald-700 hover:bg-emerald-600 text-white px-1.5 py-0.5 rounded inline-flex items-center gap-1 shrink-0"
                    >
                      <Hammer className="w-2.5 h-2.5" /> Rebuild
                    </button>
                  </div>
                ))
              ) : (
                <div className="text-slate-600 text-[10px]">None yet</div>
              )}
            </div>
            <div className="bg-[#0b0f14] border border-[#263241] rounded p-2">
              <div className="text-[10px] font-sans text-slate-400 mb-1">
                Unsigned / Signed ({(lab?.out_files.length ?? 0) + (lab?.signed_files.length ?? 0)})
              </div>
              {[...(lab?.out_files ?? []), ...(lab?.signed_files ?? [])].map((f) => (
                <div key={f} className="truncate text-slate-300 py-0.5">
                  {f}
                </div>
              ))}
              {(lab?.out_files.length ?? 0) + (lab?.signed_files.length ?? 0) === 0 && (
                <div className="text-slate-600 text-[10px]">None yet</div>
              )}
            </div>
          </div>

          {lastResult && (
            <pre className="flex-1 min-h-24 bg-[#0b0f14] border border-[#263241] rounded p-2 text-[10px] font-mono text-slate-300 overflow-y-auto whitespace-pre-wrap">
              {`[${lastResult.action}] exit=${lastResult.exit_code}\n${(lastResult.stdout + "\n" + lastResult.stderr).trim()}`}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
};
