import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";

type TabId = "flash" | "repair" | "patcher" | "diagnostics";

interface DetectedDevice {
  vid: number;
  pid: number;
  bcd_device: number;
  firmware_version: string;
  manufacturer?: string;
  product?: string;
  serial?: string;
  family?: string;
  role: string;
  mode: string;
  guessed_edition?: string;
  bus_info: string;
  has_gip_interface: boolean;
  has_hid_interface: boolean;
  has_msc_interface: boolean;
}

interface EditionSpec {
  edition: string;
  name: string;
  controller_version: string;
  dongle_version: string;
  xbox_wireless: boolean;
  xbox_360_rgh_only: boolean;
  notes: string;
}

interface ColorTheme {
  id: string;
  display_name: string;
  color_id: number;
  accent_hex: string;
}

interface LedPreset {
  id: string;
  name: string;
  hex: string;
}

interface LanguageBundle {
  code: string;
  label: string;
  strings: Record<string, string>;
}

interface SafetyIssue {
  code: string;
  severity: "error" | "warning";
  i18n_key: string;
  message: string;
}

interface PreflightReport {
  can_proceed: boolean;
  issues: SafetyIssue[];
}

interface FlashProgress {
  percent: number;
  stage: string;
  message: string;
}

interface ScanBundle {
  devices: DetectedDevice[];
  conflicts: string[];
  nexus_dll: {
    supported_on_os: boolean;
    found: boolean;
    dll_path?: string;
    notes: string;
  };
  platform: string;
}

export default function App() {
  const [tab, setTab] = useState<TabId>("flash");
  const [langs, setLangs] = useState<LanguageBundle[]>([]);
  const [langCode, setLangCode] = useState("en");

  const [scan, setScan] = useState<ScanBundle | null>(null);
  const [editions, setEditions] = useState<EditionSpec[]>([]);
  const [themes, setThemes] = useState<ColorTheme[]>([]);
  const [presets, setPresets] = useState<LedPreset[]>([]);

  // Flash state
  const [flow, setFlow] = useState<"full_set" | "dongle_only" | "controller_only">("full_set");
  const [step, setStep] = useState<"dongle" | "controller">("dongle");
  const [edition, setEdition] = useState("wuchang");
  const [firmwarePath, setFirmwarePath] = useState("");
  const [autoRekey, setAutoRekey] = useState(false);
  const [rekeyFrom, setRekeyFrom] = useState("0x4317");
  const [rekeyTo, setRekeyTo] = useState("0x86E1");
  const [selectedTheme, setSelectedTheme] = useState<string>("white");
  const [dryRun, setDryRun] = useState(true);
  const [writeEnabled, setWriteEnabled] = useState(false);
  const [keepRegionA, setKeepRegionA] = useState(true);
  const [dongleUpdated, setDongleUpdated] = useState(false);

  const [c1, setC1] = useState("");
  const [c2, setC2] = useState("");
  const [c3, setC3] = useState("");
  const [c4, setC4] = useState("");

  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const [progress, setProgress] = useState<FlashProgress | null>(null);
  const [flashOutput, setFlashOutput] = useState<string>("");

  // Re-pair state
  const [repairScan, setRepairScan] = useState<unknown>(null);
  const [repairPid, setRepairPid] = useState("105D");
  const [repairSerial, setRepairSerial] = useState("");
  const [pairConfirmed, setPairConfirmed] = useState(false);
  const [repairMsg, setRepairMsg] = useState("");

  // UFW & Patcher state
  const [ufwPath, setUfwPath] = useState("");
  const [ufwResult, setUfwResult] = useState("");
  const [nexusDllPath, setNexusDllPath] = useState("");
  const [manifestPath, setManifestPath] = useState("");
  const [patchResult, setPatchResult] = useState("");

  // Diagnostics state
  const [rawInventory, setRawInventory] = useState("");
  const [diagStatus, setDiagStatus] = useState("");

  const curStrings =
    langs.find((l) => l.code === langCode)?.strings ??
    langs.find((l) => l.code === "en")?.strings ??
    {};
  const t = (key: string, fallback: string) => curStrings[key] ?? fallback;

  async function refreshScan() {
    const res = await invoke<ScanBundle>("scan_devices");
    setScan(res);
  }

  useEffect(() => {
    (async () => {
      const [cat, i18n] = await Promise.all([
        invoke<{ editions: EditionSpec[]; themes: ColorTheme[]; presets: LedPreset[] }>(
          "get_catalogs"
        ),
        invoke<LanguageBundle[]>("get_i18n"),
      ]);
      setEditions(cat.editions);
      setThemes(cat.themes);
      setPresets(cat.presets);
      setLangs(i18n);
      await refreshScan();
    })();

    const unlisten = listen<FlashProgress>("flash-progress", (ev) => {
      setProgress(ev.payload);
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, []);

  function buildDockConfig() {
    const norm = (v: string) => (v.trim() ? v.trim() : null);
    return {
      c1_0_25: norm(c1),
      c2_26_50: norm(c2),
      c3_51_75: norm(c3),
      c4_76_100: norm(c4),
    };
  }

  async function pickFile(setter: (p: string) => void, title: string) {
    const chosen = await open({ multiple: false, title });
    if (typeof chosen === "string") setter(chosen);
  }

  async function runPreflightAndFlash() {
    setFlashOutput("");
    const pf = await invoke<PreflightReport>("preflight_flash", {
      req: {
        flow,
        step,
        edition,
        theme_id: selectedTheme || null,
        dock_rgb: buildDockConfig(),
        dongle_already_updated: dongleUpdated,
        dry_run: dryRun,
      },
    });
    setPreflight(pf);
    if (!pf.can_proceed) return;

    if (!firmwarePath) {
      setFlashOutput("Select a local firmware (.ufw / .bin) file first (Bring-Your-Own-Firmware).");
      return;
    }

    try {
      const out = await invoke<string>("execute_flash", {
        req: {
          firmware_path: firmwarePath,
          flow,
          step,
          edition,
          theme_id: selectedTheme || null,
          dock_rgb: buildDockConfig(),
          dongle_already_updated: dongleUpdated,
          dry_run: dryRun,
          write_enabled: writeEnabled,
          keep_region_a: keepRegionA,
          rekey_from: autoRekey ? rekeyFrom : null,
          rekey_to: autoRekey ? rekeyTo : null,
        },
      });
      setFlashOutput(out);
      if (flow === "full_set" && step === "dongle") {
        setDongleUpdated(true);
      }
    } catch (e) {
      setFlashOutput(`Error: ${String(e)}`);
    }
  }

  async function runProbeGip() {
    setFlashOutput("Running read-only C0 + C1 GIP probe...");
    try {
      const res = await invoke<string>("probe_gip_device", {
        chipKeyHex: null,
        imagePath: firmwarePath || ufwPath || null,
        sessionKeyHex: null,
      });
      setFlashOutput(res);
    } catch (e) {
      setFlashOutput(`Error: ${String(e)}`);
    }
  }

  async function runExtractNexus() {
    if (!nexusDllPath) return;
    const outDir = await open({ directory: true, title: "Select Output Folder for Extracted Official Firmware" });
    if (typeof outDir !== "string") return;
    try {
      const res = await invoke<string>("extract_nexus_dll", {
        dllPath: nexusDllPath,
        outDir,
      });
      setUfwResult(res);
    } catch (e) {
      setUfwResult(`Error: ${String(e)}`);
    }
  }

  async function runUfwInspect() {
    if (!ufwPath) return;
    try {
      const res = await invoke<string>("inspect_ufw_file", { path: ufwPath, keyHex: null });
      setUfwResult(res);
    } catch (e) {
      setUfwResult(`Error: ${String(e)}`);
    }
  }

  async function runUfwRekey() {
    if (!ufwPath) return;
    const dest = await save({ title: "Save re-keyed .ufw", defaultPath: "rekeyed.ufw" });
    if (!dest) return;
    try {
      const res = await invoke<string>("rekey_ufw_file", {
        inputPath: ufwPath,
        outputPath: dest,
        fromHex: rekeyFrom,
        toHex: rekeyTo,
      });
      setUfwResult(res);
    } catch (e) {
      setUfwResult(`Error: ${String(e)}`);
    }
  }

  async function runPatchApply() {
    if (!firmwarePath || !manifestPath) {
      setPatchResult("Select both a local firmware file and a JSON patch manifest.");
      return;
    }
    const dest = await save({ title: "Save patched firmware", defaultPath: "patched.bin" });
    if (!dest) return;
    try {
      const res = await invoke<string>("apply_patch_file", {
        firmwarePath,
        manifestPath,
        outputPath: dest,
        dockRgb: buildDockConfig(),
        themeId: selectedTheme || null,
      });
      setPatchResult(res);
    } catch (e) {
      setPatchResult(`Error: ${String(e)}`);
    }
  }

  async function dumpUsb() {
    const res = await invoke<string>("dump_raw_usb", { includeAll: true });
    setRawInventory(res);
  }

  async function exportDiag() {
    const dest = await save({
      title: "Save Diagnostics ZIP",
      defaultPath: "opensir_diagnostics.zip",
    });
    if (!dest) return;
    const saved = await invoke<string>("export_diagnostics", {
      outputPath: dest,
      includePrivate: false,
    });
    setDiagStatus(`Saved sanitized diagnostics to ${saved}`);
  }

  const stage2Invalid =
    c2.trim().length > 0 &&
    /^#?[0-9a-fA-F]{6}$/.test(c2.trim()) &&
    c2.trim().replace("#", "").slice(0, 2).toUpperCase() !== "00";

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>{t("appTitle", "OpenSir — Free & Open Source G7 Pro Utility")}</h1>
          <span className="badge">
            {t("noPaywallBadge", "100% Free · MIT Open Source · No Paywall")} ·{" "}
            {scan?.platform ?? "..."}
          </span>
        </div>
        <div className="topbar-controls">
          <select value={langCode} onChange={(e) => setLangCode(e.target.value)}>
            {langs.map((l) => (
              <option key={l.code} value={l.code}>
                {l.label}
              </option>
            ))}
          </select>
          <button onClick={refreshScan}>{t("scanBtn", "Scan USB Devices")}</button>
        </div>
      </header>

      <nav className="tabs">
        {(["flash", "repair", "patcher", "diagnostics"] as TabId[]).map((id) => (
          <button
            key={id}
            className={`tab-btn ${tab === id ? "active" : ""}`}
            onClick={() => setTab(id)}
          >
            {id === "flash" && t("tab.flash", "Flash Firmware")}
            {id === "repair" && t("tab.repair", "Re-Pair 2.4G")}
            {id === "patcher" && t("tab.patcher", "UFW & Patcher")}
            {id === "diagnostics" && t("tab.diagnostics", "Diagnostics & FAQ")}
          </button>
        ))}
      </nav>

      {scan && scan.conflicts.length > 0 && (
        <div className="alert warning">
          Background app warning: {scan.conflicts.join(", ")} running — close them if USB access stalls.
        </div>
      )}

      {tab === "flash" && (
        <>
          <div className="card">
            <h2>Detected GameSir USB Devices (VID 0x3537)</h2>
            {!scan || scan.devices.length === 0 ? (
              <p className="muted">
                No GameSir G7 Pro detected. Plug in ONLY one device at a time (Dongle first, then Controller via USB-C data cable).
              </p>
            ) : (
              <div className="grid-2">
                {scan.devices.map((d, i) => (
                  <div key={i} className="alert ok">
                    <strong>{d.product ?? "GameSir Device"}</strong> ({d.vid.toString(16).toUpperCase()}:
                    {d.pid.toString(16).toUpperCase().padStart(4, "0")})
                    <div className="muted">
                      Role: {d.role} · Mode: {d.mode} · FW: {d.firmware_version} · {d.bus_info}
                    </div>
                  </div>
                ))}
              </div>
            )}
            {scan && <div className="muted">Nexus DLL Bridge: {scan.nexus_dll.notes}</div>}
            <div className="muted" style={{ marginTop: 6 }}>
              Tip: If your G7 Pro shows as <code>x_input_hid</code> (0x1022) instead of <code>xbox_gip</code>, hold <strong>SHARE + MENU</strong> (or <strong>Xbox + Share</strong>) for 3 seconds to switch into GIP mode.
            </div>
          </div>

          <div className="stepper">
            <div className={`step-pill ${step === "dongle" ? "active" : ""}`}>
              Step 1: 2.4G Dongle {dongleUpdated ? "✓" : ""}
            </div>
            <div className={`step-pill ${step === "controller" ? "active" : ""}`}>
              Step 2: Controller (USB-C)
            </div>
            <div className="step-pill">Step 3: Test 2.4G Wireless</div>
          </div>

          <div className="grid-2">
            <div className="card">
              <h3>1. Target Flow & Edition</h3>
              <div className="row-wrap" style={{ marginBottom: 10 }}>
                <label>
                  Flow:&nbsp;
                  <select
                    value={flow}
                    onChange={(e) => {
                      const v = e.target.value as typeof flow;
                      setFlow(v);
                      setStep(v === "controller_only" ? "controller" : "dongle");
                    }}
                  >
                    <option value="full_set">Full set: Dongle first, then Controller</option>
                    <option value="dongle_only">2.4G Dongle only</option>
                    <option value="controller_only">Controller (USB-C) only</option>
                  </select>
                </label>
                <label>
                  Active Step:&nbsp;
                  <select value={step} onChange={(e) => setStep(e.target.value as typeof step)}>
                    <option value="dongle">Step 1: 2.4G Dongle</option>
                    <option value="controller">Step 2: Controller</option>
                  </select>
                </label>
              </div>

              <label style={{ display: "block", marginBottom: 8 }}>
                Firmware Edition:&nbsp;
                <select value={edition} onChange={(e) => setEdition(e.target.value)}>
                  {editions.map((ed) => (
                    <option key={ed.edition} value={ed.edition}>
                      {ed.name} ({ed.controller_version} / {ed.dongle_version})
                    </option>
                  ))}
                </select>
              </label>

              {edition === "xbox360_rgh" && (
                <div className="alert warning">
                  Xbox 360 Mode is ONLY for modded RGH/Freeboot Xbox 360 consoles running UsbdSecPatch (+ usb_audio360.xex for 3.5mm audio). Do NOT use on Xbox One / Series X|S.
                </div>
              )}

              <div className="row-wrap" style={{ marginTop: 10 }}>
                <button onClick={() => pickFile(setFirmwarePath, "Select Local Firmware (.ufw / .bin)")}>
                  Choose Local Firmware (BYOF)...
                </button>
                <span className="muted">{firmwarePath || "No file chosen"}</span>
              </div>

              <label style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 10 }}>
                <input
                  type="checkbox"
                  checked={autoRekey}
                  onChange={(e) => setAutoRekey(e.target.checked)}
                />
                Re-key dongle UFW header (0x4317 ↔ 0x86E1 for newer 1.5.3/1.5.5 batches)
              </label>

              <label style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
                <input
                  type="checkbox"
                  checked={dryRun}
                  onChange={(e) => setDryRun(e.target.checked)}
                />
                {t("dryRun", "Dry-Run Simulation (safe, no USB writes)")}
              </label>
            </div>

            <div className="card">
              <h3>2. 4-Stage 24-Bit Dock RGB (0–100%)</h3>
              <div className="row-wrap" style={{ marginBottom: 8 }}>
                {presets.map((p) => (
                  <button
                    key={p.id}
                    onClick={() => {
                      setC4(p.hex);
                      setC3(p.hex);
                      setC1(p.hex);
                      setC2("#00" + p.hex.replace("#", "").slice(2));
                    }}
                  >
                    {p.name}
                  </button>
                ))}
                <button
                  onClick={() => {
                    setC1("");
                    setC2("");
                    setC3("");
                    setC4("");
                  }}
                >
                  Reset All
                </button>
              </div>

              <div className="led-row">
                <span>&gt;75% / Full charge (5 bars)</span>
                <input type="text" placeholder="#RRGGBB" value={c4} onChange={(e) => setC4(e.target.value)} />
              </div>
              <div className="led-row">
                <span>51% – 75% (5 bars)</span>
                <input type="text" placeholder="#RRGGBB" value={c3} onChange={(e) => setC3(e.target.value)} />
              </div>
              <div className="led-row">
                <span>26% – 50% (3 bars, #00GGBB only)</span>
                <input type="text" placeholder="#00GGBB" value={c2} onChange={(e) => setC2(e.target.value)} />
              </div>
              <div className="led-row">
                <span>&lt;=25% (1 center bar)</span>
                <input type="text" placeholder="#RRGGBB" value={c1} onChange={(e) => setC1(e.target.value)} />
              </div>
              {stage2Invalid && (
                <div className="alert error" style={{ marginTop: 8 }}>
                  Hardware constraint: Stage 26–50% supports Green/Blue only (#00GGBB — Red must be 00).
                </div>
              )}
            </div>
          </div>

          <div className="card">
            <h3>3. 18 Official GameSir Nexus Color Themes</h3>
            <div className="theme-grid">
              {themes.map((th) => (
                <button
                  key={th.id}
                  className={`theme-item ${selectedTheme === th.id ? "selected" : ""}`}
                  onClick={() => setSelectedTheme(th.id)}
                >
                  <span className="swatch" style={{ background: th.accent_hex }} />
                  <span>{th.display_name}</span>
                </button>
              ))}
            </div>
            <div className="row-wrap" style={{ marginTop: 12 }}>
              <button
                onClick={() => {
                  const th = themes.find((x) => x.id === selectedTheme);
                  if (th) {
                    setC4(th.accent_hex);
                    setC3(th.accent_hex);
                    setC1(th.accent_hex);
                    setC2("#00" + th.accent_hex.replace("#", "").slice(2));
                  }
                }}
              >
                Match Dock RGB to Selected Theme
              </button>
              <button onClick={runProbeGip}>Probe GIP (Read-Only C0+C1)</button>
              <button className="primary" onClick={runPreflightAndFlash}>
                {t("startInstall", "Start Flash")}
              </button>
              <label style={{ display: "flex", gap: 6, alignItems: "center" }}>
                <input
                  type="checkbox"
                  checked={writeEnabled}
                  disabled={dryRun}
                  onChange={(e) => setWriteEnabled(e.target.checked)}
                />
                Write Flash (unchecked = checks only)
              </label>
              <label style={{ display: "flex", gap: 6, alignItems: "center" }}>
                <input
                  type="checkbox"
                  checked={keepRegionA}
                  onChange={(e) => setKeepRegionA(e.target.checked)}
                />
                Keep Boot Region A
              </label>
            </div>

            {preflight &&
              preflight.issues.map((iss, i) => (
                <div key={i} className={`alert ${iss.severity}`} style={{ marginTop: 10 }}>
                  <strong>{iss.code}:</strong> {iss.message}
                </div>
              ))}

            {progress && (
              <div style={{ marginTop: 10 }}>
                <div className="progress-bar">
                  <div className="progress-fill" style={{ width: `${progress.percent}%` }} />
                </div>
                <div className="muted">
                  {progress.percent}% — {progress.message}
                </div>
              </div>
            )}

            {flashOutput && <pre style={{ marginTop: 10 }}>{flashOutput}</pre>}
          </div>
        </>
      )}

      {tab === "repair" && (
        <div className="card">
          <h2>2.4G Wireless Re-Pair (Clean-Room G7Pair Replacement)</h2>
          <p className="muted">
            1. Unplug the controller USB-C cable (critical on ZZZ PID 0x105D). Plug ONLY the 2.4G dongle.
            <br />
            2. Prepare dongle (macOS/Linux native USB reset; Windows optional usbipd-win).
            <br />
            3. Put controller switch in MIDDLE position, hold D-Pad UP + LEFT while plugging USB-C until orange/white flashes fast.
          </p>
          <div className="row-wrap" style={{ marginBottom: 10 }}>
            <button
              onClick={async () => {
                const res = await invoke("repair_scan");
                setRepairScan(res);
              }}
            >
              Scan Re-Pair Candidates
            </button>
            <input
              type="text"
              value={repairPid}
              onChange={(e) => setRepairPid(e.target.value)}
              placeholder="Dongle PID (hex e.g. 105D)"
            />
            <input
              type="text"
              value={repairSerial}
              onChange={(e) => setRepairSerial(e.target.value)}
              placeholder="Optional Serial"
            />
            <button
              onClick={async () => {
                try {
                  const msg = await invoke<string>("repair_prepare", {
                    pidHex: repairPid,
                    serial: repairSerial || null,
                  });
                  setRepairMsg(msg);
                } catch (e) {
                  setRepairMsg(`Error: ${String(e)}`);
                }
              }}
            >
              Prepare Dongle
            </button>
            <button
              onClick={async () => {
                const msg = await invoke<string>("repair_probe_hid");
                setRepairMsg(msg);
              }}
            >
              Probe Factory HID
            </button>
            <button
              className="danger"
              onClick={async () => {
                const msg = await invoke<string>("repair_unstick");
                setRepairMsg(msg);
              }}
            >
              Unstick Dongle
            </button>
          </div>
          <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <input
              type="checkbox"
              checked={pairConfirmed}
              onChange={(e) => setPairConfirmed(e.target.checked)}
            />
            I confirm only the intended G7 Pro dongle/controller are connected and want to pair.
          </label>
          {repairMsg && <pre style={{ marginTop: 10 }}>{repairMsg}</pre>}
          {repairScan !== null && <pre style={{ marginTop: 10 }}>{JSON.stringify(repairScan, null, 2)}</pre>}
        </div>
      )}

      {tab === "patcher" && (
        <div className="grid-2">
          <div className="card">
            <h3>JieLi .UFW Inspector & Re-Keyer</h3>
            <div className="row-wrap" style={{ marginBottom: 8 }}>
              <button onClick={() => pickFile(setUfwPath, "Select JieLi .ufw File")}>
                Choose .ufw File...
              </button>
              <span className="muted">{ufwPath || "No file chosen"}</span>
            </div>
            <div className="row-wrap" style={{ marginBottom: 8 }}>
              <input type="text" value={rekeyFrom} onChange={(e) => setRekeyFrom(e.target.value)} placeholder="From Key" />
              <span>→</span>
              <input type="text" value={rekeyTo} onChange={(e) => setRekeyTo(e.target.value)} placeholder="To Key" />
            </div>
            <div className="row-wrap">
              <button className="primary" onClick={runUfwInspect}>
                Inspect Header & Key Group
              </button>
              <button onClick={runUfwRekey}>Re-Key & Save As...</button>
            </div>
            <hr style={{ borderColor: "var(--border)", margin: "14px 0" }} />
            <div className="row-wrap" style={{ marginBottom: 8 }}>
              <button onClick={() => pickFile(setNexusDllPath, "Select HJC.GameSir.Nexus2_0.dll")}>
                Choose Nexus DLL...
              </button>
              <button onClick={runExtractNexus} disabled={!nexusDllPath}>
                Extract Official .ufw Firmware
              </button>
            </div>
            {ufwResult && <pre style={{ marginTop: 10 }}>{ufwResult}</pre>}
          </div>

          <div className="card">
            <h3>Local JSON Patch Manifest Runner</h3>
            <p className="muted">
              Applies 4-stage Dock RGB, Color Theme ID, and CRC-16 recalculation locally to your selected firmware file.
            </p>
            <div className="row-wrap" style={{ marginBottom: 8 }}>
              <button onClick={() => pickFile(setFirmwarePath, "Select Input Firmware")}>
                Firmware: {firmwarePath ? "Selected" : "Choose..."}
              </button>
              <button onClick={() => pickFile(setManifestPath, "Select Patch Manifest JSON")}>
                Manifest: {manifestPath ? "Selected" : "Choose..."}
              </button>
            </div>
            <button className="primary" onClick={runPatchApply}>
              Apply Manifest & Save Patched Firmware...
            </button>
            {patchResult && <pre style={{ marginTop: 10 }}>{patchResult}</pre>}
          </div>
        </div>
      )}

      {tab === "diagnostics" && (
        <div className="grid-2">
          <div className="card">
            <h3>Hardware Descriptor Dump & Sanitized Diagnostics</h3>
            <div className="row-wrap" style={{ marginBottom: 10 }}>
              <button onClick={dumpUsb}>Capture Raw USB + HID Descriptors</button>
              <button className="primary" onClick={exportDiag}>
                {t("exportDiag", "Export Sanitized Diagnostics (.zip)")}
              </button>
            </div>
            {diagStatus && <div className="alert ok">{diagStatus}</div>}
            <pre>{rawInventory || "Click 'Capture Raw USB + HID Descriptors' to inspect connected USB hardware."}</pre>
          </div>

          <div className="card">
            <h3>Built-in FAQ & Troubleshooting</h3>
            {[1, 2, 3, 4, 5].map((n) => (
              <div key={n} style={{ marginBottom: 12 }}>
                <strong>{t(`faq.q${n}`, `Question ${n}`)}</strong>
                <div className="muted">{t(`faq.a${n}`, "")}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
