import React, { useEffect, useMemo, useState } from "react";
import {
  FileSliders,
  Search,
  Plus,
  Trash2,
  RotateCcw,
  RefreshCw,
  Check,
  X,
  Pencil,
  Sparkles,
} from "lucide-react";
import { api, fmtBytes } from "../api";
import type { PropDiff, PropFileContent, PropFileInfo } from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

export const PropsTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [files, setFiles] = useState<PropFileInfo[]>([]);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [content, setContent] = useState<PropFileContent | null>(null);
  const [diff, setDiff] = useState<PropDiff | null>(null);
  const [query, setQuery] = useState("");
  const [modifiedOnly, setModifiedOnly] = useState(false);
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [editingVal, setEditingVal] = useState("");
  const [newKey, setNewKey] = useState("");
  const [newVal, setNewVal] = useState("");
  const [showPresets, setShowPresets] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadFiles = async (slug: string, preserveSelection = true) => {
    try {
      const list = await api.scanPropFiles(slug);
      setFiles(list);
      if (list.length === 0) {
        setSelectedPath(null);
        setContent(null);
        setDiff(null);
      } else if (!preserveSelection || !selectedPath || !list.some((f) => f.rel_path === selectedPath)) {
        setSelectedPath(list[0].rel_path);
      }
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  const loadSelected = async (slug: string, relPath: string) => {
    try {
      const [c, d] = await Promise.all([
        api.readPropFile(slug, relPath),
        api.diffPropFile(slug, relPath),
      ]);
      setContent(c);
      setDiff(d);
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  useEffect(() => {
    setEditingKey(null);
    if (activeSlug) {
      loadFiles(activeSlug, false);
    } else {
      setFiles([]);
      setSelectedPath(null);
      setContent(null);
      setDiff(null);
    }
  }, [activeSlug]);

  useEffect(() => {
    setEditingKey(null);
    if (activeSlug && selectedPath) {
      loadSelected(activeSlug, selectedPath);
    }
  }, [activeSlug, selectedPath]);

  const groupedFiles = useMemo(() => {
    const groups: Record<string, PropFileInfo[]> = {};
    for (const f of files) {
      if (!groups[f.partition]) groups[f.partition] = [];
      groups[f.partition].push(f);
    }
    return Object.entries(groups).sort(([a], [b]) => a.localeCompare(b));
  }, [files]);

  const diffKeyMap = useMemo(() => {
    const added = new Set<string>();
    const changed = new Map<string, string>();
    if (diff) {
      for (const a of diff.added) added.add(a.key);
      for (const c of diff.changed) changed.set(c.key, c.old_value);
    }
    return { added, changed };
  }, [diff]);

  const visibleEntries = useMemo(() => {
    if (!content) return [];
    const q = query.trim().toLowerCase();
    return content.entries.filter((e) => {
      if (modifiedOnly && !diffKeyMap.added.has(e.key) && !diffKeyMap.changed.has(e.key)) {
        return false;
      }
      if (!q) return true;
      return e.key.toLowerCase().includes(q) || e.value.toLowerCase().includes(q);
    });
  }, [content, query, modifiedOnly, diffKeyMap]);

  const handleSaveKey = async (key: string, value: string) => {
    if (!activeSlug || !selectedPath) return;
    setBusy(true);
    try {
      await api.savePropEdits(activeSlug, selectedPath, [{ op: "set", key, value }]);
      setEditingKey(null);
      await loadSelected(activeSlug, selectedPath);
      await loadFiles(activeSlug, true);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleAddKey = async () => {
    const k = newKey.trim();
    if (!activeSlug || !selectedPath || !k) return;
    setBusy(true);
    try {
      await api.savePropEdits(activeSlug, selectedPath, [{ op: "set", key: k, value: newVal }]);
      setNewKey("");
      setNewVal("");
      await loadSelected(activeSlug, selectedPath);
      await loadFiles(activeSlug, true);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteKey = async (key: string) => {
    if (!activeSlug || !selectedPath) return;
    setBusy(true);
    try {
      await api.savePropEdits(activeSlug, selectedPath, [{ op: "delete", key }]);
      await loadSelected(activeSlug, selectedPath);
      await loadFiles(activeSlug, true);
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRevert = async () => {
    if (!activeSlug || !selectedPath) return;
    setBusy(true);
    try {
      await api.revertPropFile(activeSlug, selectedPath);
      await loadSelected(activeSlug, selectedPath);
      await loadFiles(activeSlug, true);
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
      {/* Left: Partition-grouped .prop file selector */}
      <div className="col-span-4 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="flex items-center justify-between border-b border-[#263241] pb-2 mb-2">
          <span className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <FileSliders className="w-3.5 h-3.5 text-emerald-400" />
            Prop Files ({files.length})
          </span>
          <button
            onClick={() => activeSlug && loadFiles(activeSlug, true)}
            className="text-xs text-slate-400 hover:text-slate-100 flex items-center gap-1"
          >
            <RefreshCw className="w-3 h-3" /> Scan
          </button>
        </div>

        <div className="flex-1 overflow-y-auto space-y-3">
          {files.length === 0 && (
            <div className="text-xs text-slate-500 py-8 text-center">
              No *.prop files found under work/partitions/. Unpack a partition first.
            </div>
          )}
          {groupedFiles.map(([partition, items]) => (
            <div key={partition}>
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-1 px-1">
                {partition} ({items.length})
              </div>
              <div className="space-y-1">
                {items.map((f) => {
                  const active = f.rel_path === selectedPath;
                  return (
                    <button
                      key={f.rel_path}
                      onClick={() => setSelectedPath(f.rel_path)}
                      className={`w-full text-left px-2 py-1.5 rounded border text-xs font-mono transition-colors ${
                        active
                          ? "bg-[#18202a] border-emerald-500/70 text-slate-100"
                          : "bg-[#0b0f14] border-[#263241] text-slate-300 hover:border-slate-500"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="truncate">{f.rel_path}</span>
                        {f.has_backup && (
                          <span className="text-[9px] px-1 rounded bg-amber-950 text-amber-300 border border-amber-800 shrink-0">
                            MOD
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-slate-500 mt-0.5 flex justify-between">
                        <span>{fmtBytes(f.size_bytes)}</span>
                        <span>{f.sha256.slice(0, 10)}…</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Right: Key-Value Editor */}
      <div className="col-span-8 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        {!content ? (
          <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
            Select a property file on the left to inspect or edit keys safely inside work/partitions/.
          </div>
        ) : (
          <>
            {/* Top bar */}
            <div className="flex items-center justify-between border-b border-[#263241] pb-2 mb-2 gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-xs font-mono font-semibold text-slate-100 truncate">
                  {content.rel_path}
                </span>
                <span
                  className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950/70 text-emerald-300 border border-emerald-800 shrink-0"
                  title="Saves strictly with Unix LF (\n) line endings"
                >
                  LF
                </span>
                {diff && diff.total_changes > 0 && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800 shrink-0">
                    +{diff.added.length} -{diff.removed.length} ~{diff.changed.length}
                  </span>
                )}
                {content.shadowed_duplicates && content.shadowed_duplicates.length > 0 && (
                  <span
                    className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-rose-950/70 text-rose-300 border border-rose-800 shrink-0"
                    title="Android ro.* uses first-write-wins; shadowed duplicate lines are ignored at runtime"
                  >
                    {content.shadowed_duplicates.length} shadowed dup
                  </span>
                )}
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  onClick={() => setShowPresets((v) => !v)}
                  className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded inline-flex items-center gap-1 text-sky-300"
                >
                  <Sparkles className="w-3 h-3" /> Presets
                </button>
                <button
                  onClick={handleRevert}
                  disabled={busy || !content.has_backup}
                  className="text-[11px] bg-[#18202a] hover:bg-rose-950/60 disabled:opacity-40 border border-[#263241] px-2 py-1 rounded inline-flex items-center gap-1"
                >
                  <RotateCcw className="w-3 h-3" /> Revert File
                </button>
              </div>
            </div>

            {/* Optional read-only presets drawer */}
            {showPresets && (
              <div className="mb-2 bg-[#0b0f14] border border-[#263241] rounded p-2 space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  Common OEM Presets (Click to prefill Add Key — never auto-applied)
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {content.presets.map((p) => (
                    <button
                      key={p.key}
                      onClick={() => {
                        setNewKey(p.key);
                        setNewVal(p.suggested_value);
                      }}
                      title={p.description}
                      className="text-[10px] font-mono bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded text-slate-200"
                    >
                      {p.key}={p.suggested_value || "<val>"}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* Filter + Add Key controls */}
            <div className="flex items-center gap-2 mb-2">
              <div className="relative flex-1">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter by key or value..."
                  className="w-full bg-[#0b0f14] border border-[#263241] rounded pl-7 pr-2 py-1 text-xs font-mono focus:outline-none focus:border-emerald-500"
                />
              </div>
              <button
                onClick={() => setModifiedOnly((v) => !v)}
                className={`text-[11px] px-2.5 py-1 rounded border shrink-0 ${
                  modifiedOnly
                    ? "bg-amber-950/70 border-amber-700 text-amber-300"
                    : "bg-[#0b0f14] border-[#263241] text-slate-400 hover:text-slate-200"
                }`}
              >
                Modified Only ({diff?.total_changes ?? 0})
              </button>
            </div>

            <div className="grid grid-cols-12 gap-1.5 mb-2">
              <input
                value={newKey}
                onChange={(e) => setNewKey(e.target.value)}
                placeholder="new.prop.key"
                className="col-span-5 bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-xs font-mono focus:outline-none focus:border-emerald-500"
              />
              <input
                value={newVal}
                onChange={(e) => setNewVal(e.target.value)}
                placeholder="value"
                className="col-span-5 bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-xs font-mono focus:outline-none focus:border-emerald-500"
              />
              <button
                onClick={handleAddKey}
                disabled={busy || !newKey.trim()}
                className="col-span-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs rounded inline-flex items-center justify-center gap-1"
              >
                <Plus className="w-3.5 h-3.5" /> Add
              </button>
            </div>

            {/* Key-Value Table */}
            <div className="flex-1 overflow-y-auto border border-[#1c2530] rounded">
              <table className="w-full text-[11px] font-mono border-collapse">
                <thead className="sticky top-0 bg-[#11161d] border-b border-[#263241] font-sans text-slate-400">
                  <tr className="text-left">
                    <th className="py-1.5 px-2 w-12">Line</th>
                    <th className="py-1.5 px-2 w-5/12">Key</th>
                    <th className="py-1.5 px-2">Value</th>
                    <th className="py-1.5 px-2 text-right w-24">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleEntries.length === 0 && (
                    <tr>
                      <td colSpan={4} className="py-8 text-center text-slate-500 font-sans">
                        No matching properties ({content.entries.length} total in file).
                      </td>
                    </tr>
                  )}
                  {visibleEntries.map((entry) => {
                    const isEditing = editingKey === entry.key;
                    const isAdded = diffKeyMap.added.has(entry.key);
                    const oldVal = diffKeyMap.changed.get(entry.key);
                    return (
                      <tr
                        key={`${entry.line_number}-${entry.key}`}
                        className={`border-b border-[#1c2530] ${
                          isAdded
                            ? "bg-emerald-950/25"
                            : oldVal !== undefined
                            ? "bg-amber-950/25"
                            : "hover:bg-[#18202a]/50"
                        }`}
                      >
                        <td className="py-1.5 px-2 text-slate-500">{entry.line_number}</td>
                        <td className="py-1.5 px-2 text-slate-100 break-all">
                          <span>{entry.key}</span>
                          {entry.shadowed && (
                            <span
                              className="ml-1.5 text-[9px] px-1 py-0.5 rounded bg-amber-950/80 text-amber-300 border border-amber-800"
                              title={`Shadowed by effective line ${entry.shadowed_by_line ?? "?"} (Android ro.* first-write-wins)`}
                            >
                              SHADOWED (L{entry.shadowed_by_line ?? "?"})
                            </span>
                          )}
                        </td>
                        <td className="py-1.5 px-2 text-slate-300 break-all">
                          {isEditing ? (
                            <input
                              value={editingVal}
                              onChange={(e) => setEditingVal(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter") handleSaveKey(entry.key, editingVal);
                                if (e.key === "Escape") setEditingKey(null);
                              }}
                              autoFocus
                              className="w-full bg-[#0b0f14] border border-emerald-500 rounded px-1.5 py-0.5 text-[11px] font-mono text-slate-100 focus:outline-none"
                            />
                          ) : (
                            <div>
                              <span>{entry.value}</span>
                              {oldVal !== undefined && (
                                <div className="text-[10px] text-amber-400">was: {oldVal}</div>
                              )}
                            </div>
                          )}
                        </td>
                        <td className="py-1.5 px-2 text-right whitespace-nowrap font-sans">
                          {isEditing ? (
                            <span className="inline-flex gap-1">
                              <button
                                onClick={() => handleSaveKey(entry.key, editingVal)}
                                disabled={busy}
                                className="p-1 rounded bg-emerald-700 hover:bg-emerald-600 text-white"
                                title="Save"
                              >
                                <Check className="w-3 h-3" />
                              </button>
                              <button
                                onClick={() => setEditingKey(null)}
                                className="p-1 rounded bg-[#18202a] hover:bg-[#222d3b] text-slate-300"
                                title="Cancel"
                              >
                                <X className="w-3 h-3" />
                              </button>
                            </span>
                          ) : (
                            <span className="inline-flex gap-1">
                              <button
                                onClick={() => {
                                  setEditingKey(entry.key);
                                  setEditingVal(entry.value);
                                }}
                                disabled={busy}
                                className="p-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-300"
                                title="Edit value"
                              >
                                <Pencil className="w-3 h-3" />
                              </button>
                              <button
                                onClick={() => handleDeleteKey(entry.key)}
                                disabled={busy}
                                className="p-1 rounded bg-[#18202a] hover:bg-rose-950/70 border border-[#263241] text-rose-300"
                                title="Delete key"
                              >
                                <Trash2 className="w-3 h-3" />
                              </button>
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {diff && diff.removed.length > 0 && (
              <div className="mt-2 bg-rose-950/20 border border-rose-900/60 rounded px-2 py-1 text-[10px] font-mono text-rose-300">
                Removed keys: {diff.removed.map((r) => r.key).join(", ")}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
