import React, { useEffect, useState } from "react";
import { Cpu, Shield, FileCode2, RefreshCw } from "lucide-react";
import { api, fmtBytes } from "../api";
import type { BootFileRow, BootUnpackResult, FstabRow, VbmetaInfo } from "../types";

interface Props {
  activeSlug: string | null;
  pushLog: (stream: string, line: string) => void;
}

const SAMPLE_FSTAB = `# Paste fstab.* contents to inspect dm-verity (avb*) and encryption flags
system /system erofs ro wait,avb=vbmeta_system,logical,first_stage_mount
/dev/block/by-name/userdata /data f2fs noatime wait,fileencryption=aes-256-xts:aes-256-cts,check`;

export const BootLabTab: React.FC<Props> = ({ activeSlug, pushLog }) => {
  const [images, setImages] = useState<BootFileRow[]>([]);
  const [unpacked, setUnpacked] = useState<BootUnpackResult | null>(null);
  const [vbmeta, setVbmeta] = useState<VbmetaInfo | null>(null);
  const [disableHashtree, setDisableHashtree] = useState(true);
  const [disableVerification, setDisableVerification] = useState(true);
  const [fstabText, setFstabText] = useState(SAMPLE_FSTAB);
  const [fstabRows, setFstabRows] = useState<FstabRow[]>([]);
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    if (!activeSlug) return;
    try {
      setImages(await api.listBootImages(activeSlug));
    } catch (e) {
      pushLog("err", String(e));
    }
  };

  useEffect(() => {
    refresh();
    setUnpacked(null);
    setVbmeta(null);
  }, [activeSlug]);

  useEffect(() => {
    api.parseFstab(fstabText).then(setFstabRows).catch(() => {});
  }, [fstabText]);

  const handleUnpackBoot = async (name: string) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      setUnpacked(await api.unpackBoot(activeSlug, name));
    } catch (e) {
      pushLog("err", String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRepackBoot = async (name: string) => {
    if (!activeSlug) return;
    setBusy(true);
    try {
      const out = await api.repackBoot(activeSlug, name);
      pushLog("sys", `Repacked boot image to ${out}`);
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

  const toggleFstab = async (lineIndex: number, field: "avb" | "enc") => {
    const edited = await api.applyFstabEdits(fstabText, [
      {
        line_index: lineIndex,
        disable_avb: field === "avb" ? true : null,
        disable_encryption: field === "enc" ? true : null,
      },
    ]);
    setFstabText(edited);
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
      {/* Left: boot/init_boot & vbmeta */}
      <div className="col-span-5 flex flex-col gap-3 min-h-0">
        <div className="bg-[#11161d] border border-[#263241] rounded p-3 flex-1 min-h-0 flex flex-col">
          <div className="flex items-center justify-between mb-2 pb-2 border-b border-[#263241]">
            <span className="text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-emerald-400" />
              Boot &amp; vbmeta Images
            </span>
            <button onClick={refresh} className="text-slate-400 hover:text-slate-100">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="overflow-y-auto space-y-1.5 flex-1">
            {images.length === 0 && (
              <div className="text-xs text-slate-500 py-6 text-center">
                No boot/init_boot/vbmeta images found in stock/ or work/images/.
              </div>
            )}
            {images.map((img) => {
              const isVb = img.name.toLowerCase().includes("vbmeta");
              return (
                <div
                  key={`${img.location}-${img.name}`}
                  className="bg-[#0b0f14] border border-[#263241] rounded p-2 flex items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-mono text-slate-100 truncate">{img.name}</div>
                    <div className="text-[10px] text-slate-400">
                      {img.location} · {fmtBytes(img.size_bytes)} · {img.kind}
                    </div>
                  </div>
                  <div className="flex gap-1 shrink-0">
                    {isVb ? (
                      <button
                        onClick={() => handleInspectVbmeta(img.name)}
                        className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded"
                      >
                        Inspect AVB0
                      </button>
                    ) : (
                      <>
                        <button
                          onClick={() => handleUnpackBoot(img.name)}
                          disabled={busy}
                          className="text-[11px] bg-[#18202a] hover:bg-[#222d3b] border border-[#263241] px-2 py-1 rounded"
                        >
                          Unpack
                        </button>
                        <button
                          onClick={() => handleRepackBoot(img.name)}
                          disabled={busy}
                          className="text-[11px] bg-emerald-700 hover:bg-emerald-600 text-white px-2 py-1 rounded"
                        >
                          Repack
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          {unpacked && (
            <div className="mt-2 pt-2 border-t border-[#263241] text-[11px] font-mono text-slate-300">
              <div className="text-emerald-400">Unpacked: {unpacked.boot_image}</div>
              <div className="text-[10px] text-slate-400 mt-0.5">
                {unpacked.components.join(", ")}
              </div>
            </div>
          )}
        </div>

        <div className="bg-[#11161d] border border-[#263241] rounded p-3">
          <div className="text-xs uppercase tracking-wider text-slate-300 mb-2 flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-amber-400" />
            vbmeta Header Inspector (0x7B, Copy-Only)
          </div>
          {!vbmeta ? (
            <div className="text-xs text-slate-500">Click &quot;Inspect AVB0&quot; on a vbmeta image above.</div>
          ) : (
            <div className="space-y-2 text-xs">
              <div className="font-mono text-[11px] grid grid-cols-2 gap-1 bg-[#0b0f14] border border-[#263241] rounded p-2">
                <span>Magic: <b className="text-emerald-400">{vbmeta.magic}</b></span>
                <span>AVB: {vbmeta.avb_major}.{vbmeta.avb_minor}</span>
                <span>Offset 0x7B: 0x{vbmeta.flags_byte_0x7b.toString(16).padStart(2, "0")}</span>
                <span>Hashtree: {vbmeta.hashtree_disabled ? "OFF" : "ON"}</span>
                <span>Verify: {vbmeta.verification_disabled ? "OFF" : "ON"}</span>
                <span className="truncate">Rel: {vbmeta.release_string || "—"}</span>
              </div>
              <div className="flex items-center gap-4 text-[11px]">
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={disableHashtree}
                    onChange={(e) => setDisableHashtree(e.target.checked)}
                  />
                  Disable Hashtree (0x01)
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={disableVerification}
                    onChange={(e) => setDisableVerification(e.target.checked)}
                  />
                  Disable Verification (0x02)
                </label>
              </div>
              <button
                onClick={handlePatchVbmeta}
                disabled={busy}
                className="w-full bg-amber-600 hover:bg-amber-500 text-white text-xs py-1.5 rounded"
              >
                Write Copy to out/vbmeta_patched.img
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Right: fstab structured table */}
      <div className="col-span-7 bg-[#11161d] border border-[#263241] rounded p-3 flex flex-col min-h-0">
        <div className="text-xs uppercase tracking-wider text-slate-300 mb-2 flex items-center gap-1.5">
          <FileCode2 className="w-3.5 h-3.5 text-sky-400" />
          Structured fstab Inspector &amp; Flag Toggler
        </div>
        <textarea
          value={fstabText}
          onChange={(e) => setFstabText(e.target.value)}
          rows={5}
          className="bg-[#0b0f14] border border-[#263241] rounded p-2 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-emerald-500 mb-2"
        />
        <div className="flex-1 overflow-y-auto">
          <table className="w-full text-[11px] border-collapse">
            <thead>
              <tr className="text-left text-slate-400 border-b border-[#263241]">
                <th className="py-1.5 pr-2">Mount</th>
                <th className="py-1.5 pr-2">FS</th>
                <th className="py-1.5 pr-2">dm-verity (AVB)</th>
                <th className="py-1.5 pr-2">Encryption</th>
                <th className="py-1.5 text-right">Strip</th>
              </tr>
            </thead>
            <tbody className="font-mono">
              {fstabRows.filter((r) => r.is_entry).map((r) => (
                <tr key={r.line_index} className="border-b border-[#1c2530]">
                  <td className="py-1.5 pr-2 text-slate-100">{r.mount_point}</td>
                  <td className="py-1.5 pr-2 text-slate-400">{r.fs_type}</td>
                  <td className="py-1.5 pr-2">
                    {r.has_avb ? (
                      <span className="text-amber-300">{r.avb_flags.join(", ")}</span>
                    ) : (
                      <span className="text-slate-500">none</span>
                    )}
                  </td>
                  <td className="py-1.5 pr-2">
                    {r.encryption_flag ? (
                      <span className="text-sky-300">{r.encryption_flag}</span>
                    ) : (
                      <span className="text-slate-500">none</span>
                    )}
                  </td>
                  <td className="py-1.5 text-right space-x-1 font-sans">
                    {r.has_avb && (
                      <button
                        onClick={() => toggleFstab(r.line_index, "avb")}
                        className="text-[10px] bg-[#18202a] hover:bg-amber-900/50 border border-[#263241] px-1.5 py-0.5 rounded"
                      >
                        -AVB
                      </button>
                    )}
                    {r.encryption_flag && (
                      <button
                        onClick={() => toggleFstab(r.line_index, "enc")}
                        className="text-[10px] bg-[#18202a] hover:bg-sky-900/50 border border-[#263241] px-1.5 py-0.5 rounded"
                      >
                        -Enc
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
