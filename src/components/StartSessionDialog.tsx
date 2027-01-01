import { useState } from "react";
import type {
  AcquisitionSource,
  IntervalSeconds,
  SessionMode,
} from "../api/contracts";

const ALL_SOURCES: { id: AcquisitionSource; label: string }[] = [
  { id: "cpu", label: "CPU (Win32 GetSystemTimes)" },
  { id: "memory", label: "Memory (GlobalMemoryStatusEx)" },
  { id: "storage", label: "Storage Volumes (Free/Cap)" },
  { id: "battery", label: "Battery / AC Power" },
  { id: "network", label: "Network (Passive Counters Only)" },
  { id: "process", label: "Process Count Snapshot" },
  { id: "thermal", label: "Thermal (Unsupported w/o Driver)" },
  { id: "gpu", label: "GPU (Read-Only Capability)" },
  { id: "system_events", label: "System Event Channel" },
  { id: "application_events", label: "Application Event Channel" },
];

interface StartSessionDialogProps {
  open: boolean;
  defaultDurationS: number;
  defaultIntervalS: IntervalSeconds;
  defaultAutoClose: boolean;
  onClose: () => void;
  onSubmit: (params: {
    mode: SessionMode;
    duration_s: number;
    interval_s: IntervalSeconds;
    sources: AcquisitionSource[];
    auto_close: boolean;
    max_mib: number;
  }) => void;
}

export function StartSessionDialog({
  open,
  defaultDurationS,
  defaultIntervalS,
  defaultAutoClose,
  onClose,
  onSubmit,
}: StartSessionDialogProps) {
  const [mode, setMode] = useState<SessionMode>("live");
  const [durationS, setDurationS] = useState<number>(defaultDurationS);
  const [intervalS, setIntervalS] = useState<IntervalSeconds>(defaultIntervalS);
  const [maxMib, setMaxMib] = useState<number>(128);
  const [autoClose, setAutoClose] = useState<boolean>(defaultAutoClose);
  const [selected, setSelected] = useState<AcquisitionSource[]>([
    "cpu",
    "memory",
    "storage",
    "battery",
    "network",
    "process",
  ]);
  const [validationError, setValidationError] = useState<string | null>(null);

  if (!open) return null;

  const toggleSource = (src: AcquisitionSource) => {
    setSelected((prev) =>
      prev.includes(src) ? prev.filter((s) => s !== src) : [...prev, src]
    );
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!Number.isInteger(durationS) || durationS < 60 || durationS > 86400) {
      setValidationError("Duration must be an integer between 60 and 86,400 seconds (24h max). No unlimited mode.");
      return;
    }
    if (selected.length === 0) {
      setValidationError("Select at least one acquisition source.");
      return;
    }
    setValidationError(null);
    onSubmit({
      mode,
      duration_s: durationS,
      interval_s: intervalS,
      sources: selected,
      auto_close: autoClose,
      max_mib: maxMib,
    });
  };

  return (
    <div className="modal-backdrop" role="presentation">
      <form
        className="modal-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="start-session-title"
        onSubmit={handleSubmit}
      >
        <div className="space-between">
          <h2 id="start-session-title" style={{ margin: 0, fontSize: 18 }}>
            Start Bounded Observation Session
          </h2>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
        </div>

        {validationError && (
          <div className="alert-banner error" role="alert">
            {validationError}
          </div>
        )}

        <div className="row">
          <label className="field" style={{ flex: 1 }}>
            <span>Mode</span>
            <select
              aria-label="Session mode"
              value={mode}
              onChange={(e) => setMode(e.target.value as SessionMode)}
            >
              <option value="live">Live (RAM Only — Zero Disk Persistence)</option>
              <option value="record">Timed Recording (Local SQLite Session DB)</option>
            </select>
          </label>

          <label className="field" style={{ flex: 1 }}>
            <span>Sampling Cadence</span>
            <select
              aria-label="Sampling cadence"
              value={intervalS}
              onChange={(e) => setIntervalS(Number(e.target.value) as IntervalSeconds)}
            >
              <option value={1}>1 second</option>
              <option value={5}>5 seconds</option>
              <option value={10}>10 seconds</option>
              <option value={30}>30 seconds</option>
            </select>
          </label>
        </div>

        <div className="row">
          <label className="field" style={{ flex: 1 }}>
            <span>Duration (60..86400s, immutable once started)</span>
            <input
              type="number"
              min={60}
              max={86400}
              step={1}
              value={durationS}
              onChange={(e) => setDurationS(Number(e.target.value))}
            />
          </label>
          <div className="row" style={{ marginTop: 18 }}>
            {[
              { l: "1m", v: 60 },
              { l: "5m", v: 300 },
              { l: "30m", v: 1800 },
              { l: "1h", v: 3600 },
              { l: "24h", v: 86400 },
            ].map((p) => (
              <button
                key={p.v}
                type="button"
                className="btn"
                onClick={() => setDurationS(p.v)}
              >
                {p.l}
              </button>
            ))}
          </div>
        </div>

        {mode === "record" && (
          <label className="field">
            <span>Per-Session Cap (16..256 MiB, includes SQLite + WAL)</span>
            <input
              type="number"
              min={16}
              max={256}
              value={maxMib}
              onChange={(e) => setMaxMib(Number(e.target.value))}
            />
          </label>
        )}

        <fieldset style={{ border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12 }}>
          <legend className="muted" style={{ fontSize: 12 }}>
            Explicit Sources ({selected.length} selected)
          </legend>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
            {ALL_SOURCES.map((s) => (
              <label key={s.id} className="row" style={{ fontSize: 12.5, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={selected.includes(s.id)}
                  onChange={() => toggleSource(s.id)}
                />
                <span>{s.label}</span>
              </label>
            ))}
          </div>
        </fieldset>

        <label className="row" style={{ fontSize: 12.5, cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={autoClose}
            onChange={(e) => setAutoClose(e.target.checked)}
          />
          <span>
            Auto-close PulseRust on natural deadline completion (default off; Live mode discards RAM summary)
          </span>
        </label>

        <div className="row" style={{ justifyContent: "flex-end" }}>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary">
            Start {mode === "live" ? "Live Session" : "Timed Recording"}
          </button>
        </div>
      </form>
    </div>
  );
}
