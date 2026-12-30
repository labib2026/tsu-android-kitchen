import React, { useState } from "react";
import { ShieldPlus, Eye, PackageCheck, Plus, Trash2, Sparkles } from "lucide-react";
import { api, fmtBytes } from "../api";
import type { MagiskBuildResult, MagiskOverlayFile } from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

export const MagiskTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [id, setId] = useState("tsu_systemless_tweaks");
  const [name, setName] = useState("TSU Systemless Tweaks");
  const [version, setVersion] = useState("1.0.0");
  const [versionCode, setVersionCode] = useState(100);
  const [author, setAuthor] = useState("TSU Android Kitchen");
  const [description, setDescription] = useState("Systemless Magisk module (LF, pure ZIP32)");
  const [customizeSh, setCustomizeSh] = useState("");
  const [serviceSh, setServiceSh] = useState("");
  const [postFsDataSh, setPostFsDataSh] = useState("");
  const [systemProp, setSystemProp] = useState("");
  const [replaceText, setReplaceText] = useState("");
  const [overlays, setOverlays] = useState<MagiskOverlayFile[]>([]);
  const [newOverlayPath, setNewOverlayPath] = useState("system/etc/tsu_note.conf");
  const [newOverlayContent, setNewOverlayContent] = useState("");
  const [result, setResult] = useState<MagiskBuildResult | null>(null);
  const [busy, setBusy] = useState(false);

  const applyPreset = (preset: "debloat" | "service" | "props" | "overlay") => {
    if (preset === "debloat") {
      setId("tsu_debloat_replace");
      setName("TSU Systemless Debloat");
      setDescription("Hides selected stock apps via .replace markers");
      setReplaceText("system/app/BloatApp\nsystem/priv-app/BloatPrivApp");
    } else if (preset === "service") {
      setId("tsu_boot_tweaks");
      setName("TSU Boot Tweaks");
      setDescription("Runs safe boot tweaks via service.sh");
      setServiceSh(
        "#!/system/bin/sh\n# Wait for boot completion\nuntil [ \"$(getprop sys.boot_completed)\" = \"1\" ]; do\n  sleep 2\ndone\nsettings put global window_animation_scale 0.5\nsettings put global transition_animation_scale 0.5\nsettings put global animator_duration_scale 0.5\n"
      );
    } else if (preset === "props") {
      setId("tsu_prop_overrides");
      setName("TSU System Prop Overrides");
      setDescription("Systemless resetprop overrides via system.prop");
      setSystemProp("# Safe systemless prop overrides\nro.config.media_vol_steps=30\ndebug.sf.hw=1\n");
    } else {
      setOverlays((prev) => [
        ...prev,
        { archive_path: "system/etc/tsu_overlay_placeholder", content: "" },
      ]);
    }
  };

  const addOverlay = () => {
    const p = newOverlayPath.trim();
    if (!p) return;
    setOverlays((prev) => [...prev, { archive_path: p, content: newOverlayContent }]);
    setNewOverlayContent("");
  };

  const buildPayload = (dryRun: boolean) => ({
    id: id.trim(),
    name: name.trim(),
    version: version.trim(),
    version_code: Number(versionCode) || 1,
    author: author.trim(),
    description: description.trim(),
    customize_sh: customizeSh.trim() ? customizeSh : null,
    service_sh: serviceSh.trim() ? serviceSh : null,
    post_fs_data_sh: postFsDataSh.trim() ? postFsDataSh : null,
    system_prop: systemProp.trim() ? systemProp : null,
    replace_dirs: replaceText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean),
    overlay_files: overlays,
    output_zip_name: null,
    dry_run: dryRun,
  });

  const runBuild = async (dryRun: boolean) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      const res = await api.buildMagiskModule(activeSlug, buildPayload(dryRun));
      setResult(res);
      pushLog(
        "sys",
        dryRun
          ? `Previewed Magisk module ${res.zip_name} (${res.files.length} files)`
          : `Built Magisk module ${res.output_zip} (${fmtBytes(res.size_bytes)})`
      );
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  if (!activeSlug) {
    return (
      <div className="h-full flex items-center justify-center text-xs text-slate-400">
        Select or create an active project first to output Magisk modules into <code>out/</code>.
      </div>
    );
  }

  return (
    <div className="h-full grid grid-cols-1 lg:grid-cols-[1.2fr_1fr] gap-3 min-h-0 overflow-hidden">
      {/* Left: Metadata & Scripts */}
      <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 flex flex-col gap-2.5 overflow-y-auto min-h-0">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <ShieldPlus className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100">Magisk Module Builder</h2>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#18202a] border border-[#263241] text-slate-400">
              Pure ZIP32 · LF
            </span>
          </div>
          <div className="flex items-center gap-1.5 text-[10px] font-mono flex-wrap">
            <Sparkles className="w-3 h-3 text-slate-500" />
            {[
              ["debloat", "Debloat .replace"],
              ["service", "service.sh Tweaks"],
              ["props", "system.prop"],
              ["overlay", "+ Empty Overlay"],
            ].map(([key, label]) => (
              <button
                key={key}
                onClick={() => applyPreset(key as "debloat" | "service" | "props" | "overlay")}
                className="px-2 py-0.5 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-slate-300"
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2 text-xs">
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">Module ID ([a-z0-9_])</span>
            <input
              value={id}
              onChange={(e) => setId(e.target.value)}
              className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono text-slate-100 focus:outline-none focus:border-emerald-600"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">Display Name</span>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-slate-100 focus:outline-none focus:border-emerald-600"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">Version</span>
            <input
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">versionCode</span>
            <input
              type="number"
              value={versionCode}
              onChange={(e) => setVersionCode(Number(e.target.value))}
              className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 font-mono text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">Author</span>
            <input
              value={author}
              onChange={(e) => setAuthor(e.target.value)}
              className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">Description</span>
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="w-full bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-slate-100"
            />
          </label>
        </div>

        <label className="space-y-1 text-xs">
          <span className="text-[10px] font-mono uppercase text-slate-400">Debloat .replace Directories (one per line)</span>
          <textarea
            rows={2}
            value={replaceText}
            onChange={(e) => setReplaceText(e.target.value)}
            placeholder="system/app/BloatApp"
            className="w-full bg-[#0b0f14] border border-[#263241] rounded p-2 font-mono text-[11px] text-slate-200 placeholder:text-slate-600"
          />
        </label>

        <div className="grid grid-cols-2 gap-2 text-xs">
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">service.sh (0755)</span>
            <textarea
              rows={3}
              value={serviceSh}
              onChange={(e) => setServiceSh(e.target.value)}
              placeholder="#!/system/bin/sh"
              className="w-full bg-[#0b0f14] border border-[#263241] rounded p-2 font-mono text-[11px] text-slate-200 placeholder:text-slate-600"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">system.prop (0644)</span>
            <textarea
              rows={3}
              value={systemProp}
              onChange={(e) => setSystemProp(e.target.value)}
              placeholder="key=value"
              className="w-full bg-[#0b0f14] border border-[#263241] rounded p-2 font-mono text-[11px] text-slate-200 placeholder:text-slate-600"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">customize.sh (0755)</span>
            <textarea
              rows={2}
              value={customizeSh}
              onChange={(e) => setCustomizeSh(e.target.value)}
              placeholder="Optional install hook"
              className="w-full bg-[#0b0f14] border border-[#263241] rounded p-2 font-mono text-[11px] text-slate-200 placeholder:text-slate-600"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">post-fs-data.sh (0755)</span>
            <textarea
              rows={2}
              value={postFsDataSh}
              onChange={(e) => setPostFsDataSh(e.target.value)}
              placeholder="Optional early boot hook"
              className="w-full bg-[#0b0f14] border border-[#263241] rounded p-2 font-mono text-[11px] text-slate-200 placeholder:text-slate-600"
            />
          </label>
        </div>

        {/* Inline Overlay Files */}
        <div className="space-y-1.5 border-t border-[#263241] pt-2">
          <div className="text-[10px] font-mono uppercase text-slate-400">system/ Overlay Files</div>
          <div className="flex gap-1.5">
            <input
              value={newOverlayPath}
              onChange={(e) => setNewOverlayPath(e.target.value)}
              placeholder="system/etc/custom.conf"
              className="flex-1 bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-200"
            />
            <input
              value={newOverlayContent}
              onChange={(e) => setNewOverlayContent(e.target.value)}
              placeholder="inline content (optional)"
              className="flex-1 bg-[#0b0f14] border border-[#263241] rounded px-2 py-1 text-[11px] font-mono text-slate-200"
            />
            <button
              onClick={addOverlay}
              className="px-2 py-1 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-[11px] text-slate-200 inline-flex items-center gap-1"
            >
              <Plus className="w-3 h-3" /> Add
            </button>
          </div>
          {overlays.map((o, idx) => (
            <div key={`${o.archive_path}-${idx}`} className="flex items-center justify-between text-[11px] font-mono bg-[#0b0f14] border border-[#263241] rounded px-2 py-1">
              <span className="truncate text-slate-300">{o.archive_path}</span>
              <button
                onClick={() => setOverlays((prev) => prev.filter((_, i) => i !== idx))}
                className="text-slate-500 hover:text-rose-400 ml-2"
              >
                <Trash2 className="w-3 h-3" />
              </button>
            </div>
          ))}
        </div>

        <div className="flex items-center justify-end gap-2 pt-1 mt-auto">
          <button
            onClick={() => runBuild(true)}
            disabled={busy}
            className="px-3 py-1.5 rounded bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] text-xs text-slate-200 disabled:opacity-40 inline-flex items-center gap-1.5"
          >
            <Eye className="w-3.5 h-3.5" /> Dry-Run Preview
          </button>
          <button
            onClick={() => runBuild(false)}
            disabled={busy}
            className="px-3 py-1.5 rounded bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-600/60 text-xs font-medium text-emerald-300 disabled:opacity-40 inline-flex items-center gap-1.5"
          >
            <PackageCheck className="w-3.5 h-3.5" /> Build Module Zip
          </button>
        </div>
      </div>

      {/* Right: Output & Preview */}
      <div className="bg-[#11161d] border border-[#263241] rounded-md p-3 flex flex-col gap-2.5 overflow-y-auto min-h-0">
        <div className="text-xs font-semibold text-slate-200">Build Output & Preview</div>
        {!result ? (
          <div className="text-xs text-slate-500 font-mono">
            Click Dry-Run Preview or Build Module Zip to generate <code>module.prop</code> and package into <code>projects/{activeSlug}/out/</code>.
          </div>
        ) : (
          <>
            <div className="bg-[#0b0f14] border border-[#263241] rounded p-2.5 text-[11px] font-mono space-y-1">
              <div className="text-emerald-300 font-semibold">
                {result.dry_run ? "DRY-RUN PREVIEW" : "BUILT PURE ZIP32 MODULE"}
              </div>
              <div className="text-slate-200 break-all">
                {result.output_zip ?? `out/${result.zip_name}`}
              </div>
              <div className="text-slate-400">Size: {fmtBytes(result.size_bytes)} ({result.size_bytes} B)</div>
              {result.sha256 && (
                <div className="text-slate-400 break-all">SHA-256: <span className="text-slate-200">{result.sha256}</span></div>
              )}
            </div>

            <div className="space-y-1">
              <div className="text-[10px] font-mono uppercase text-slate-400">module.prop (LF)</div>
              <pre className="bg-[#0b0f14] border border-[#263241] rounded p-2 text-[11px] font-mono text-slate-300 whitespace-pre-wrap">
                {result.module_prop}
              </pre>
            </div>

            <div className="space-y-1 min-h-0">
              <div className="text-[10px] font-mono uppercase text-slate-400">
                Bundled Files ({result.files.length})
              </div>
              <div className="bg-[#0b0f14] border border-[#263241] rounded divide-y divide-[#1e2733] max-h-64 overflow-y-auto">
                {result.files.map((f) => (
                  <div key={f.archive_path} className="px-2 py-1 flex items-center justify-between text-[11px] font-mono gap-2">
                    <span className="text-slate-200 truncate">{f.archive_path}</span>
                    <span className="text-slate-500 shrink-0">{f.permissions} · {fmtBytes(f.size_bytes)}</span>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
