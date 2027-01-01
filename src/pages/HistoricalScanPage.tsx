import { useState } from "react";
import type { EventChannel, JobStatusResult } from "../api/contracts";
import type { StringCatalog } from "../i18n/strings";
import { Countdown } from "../components/Countdown";

interface HistoricalScanPageProps {
  t: StringCatalog;
  status: JobStatusResult;
  busy: boolean;
  onStartScan: (params: {
    from_ms: number;
    to_ms: number;
    timeout_s: number;
    max_records: number;
    channels: EventChannel[];
    include_dump_inventory: boolean;
  }) => void;
  onStopJob: () => void;
}

export function HistoricalScanPage({
  t,
  status,
  busy,
  onStartScan,
  onStopJob,
}: HistoricalScanPageProps) {
  const [lookbackHours, setLookbackHours] = useState<number>(24);
  const [timeoutS, setTimeoutS] = useState<number>(60);
  const [maxRecords, setMaxRecords] = useState<number>(20000);
  const [channels, setChannels] = useState<EventChannel[]>(["System", "Application"]);
  const [includeDumps, setIncludeDumps] = useState<boolean>(true);
  const [err, setErr] = useState<string | null>(null);

  const isActive =
    status.state === "starting" ||
    status.state === "active" ||
    status.state === "stopping" ||
    status.state === "finalizing";

  const toggleChannel = (ch: EventChannel) => {
    setChannels((prev) =>
      prev.includes(ch) ? prev.filter((c) => c !== ch) : [...prev, ch]
    );
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (lookbackHours < 1 || lookbackHours > 720) {
      setErr("Lookback range must be 1..720 hours (max 30 days).");
      return;
    }
    if (timeoutS < 1 || timeoutS > 120) {
      setErr("Scan timeout must be 1..120 seconds.");
      return;
    }
    if (maxRecords < 1 || maxRecords > 100000) {
      setErr("Max records must be 1..100,000.");
      return;
    }
    if (channels.length === 0) {
      setErr("Select at least one allowlisted Windows Event Log channel.");
      return;
    }
    setErr(null);
    const toMs = Date.now();
    const fromMs = toMs - lookbackHours * 3600 * 1000;
    onStartScan({
      from_ms: fromMs,
      to_ms: toMs,
      timeout_s: timeoutS,
      max_records: maxRecords,
      channels,
      include_dump_inventory: includeDumps,
    });
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card space-between">
        <div>
          <h1 style={{ margin: 0, fontSize: 19 }}>{t.navHistorical}</h1>
          <p className="muted" style={{ margin: "4px 0 0 0", fontSize: 12.5 }}>
            Bounded on-demand Windows Event Log investigation (max 30 days, 120s, 100k records, 256 MiB). Never clears logs or fabricates unrecorded sensor history.
          </p>
        </div>
        <Countdown status={status} />
      </div>

      <form className="card" onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {err && (
          <div className="alert-banner error" role="alert">
            {err}
          </div>
        )}

        <div className="row">
          <label className="field" style={{ flex: 1 }}>
            <span>Lookback Window (hours, 1..720 = max 30d)</span>
            <input
              type="number"
              min={1}
              max={720}
              value={lookbackHours}
              onChange={(e) => setLookbackHours(Number(e.target.value))}
            />
          </label>
          <div className="row" style={{ marginTop: 18 }}>
            {[
              { l: "1h", v: 1 },
              { l: "24h", v: 24 },
              { l: "7d", v: 168 },
              { l: "30d", v: 720 },
            ].map((p) => (
              <button key={p.v} type="button" className="btn" onClick={() => setLookbackHours(p.v)}>
                {p.l}
              </button>
            ))}
          </div>
        </div>

        <div className="row">
          <label className="field" style={{ flex: 1 }}>
            <span>Timeout (1..120 seconds)</span>
            <input
              type="number"
              min={1}
              max={120}
              value={timeoutS}
              onChange={(e) => setTimeoutS(Number(e.target.value))}
            />
          </label>
          <label className="field" style={{ flex: 1 }}>
            <span>Max Records (1..100,000)</span>
            <input
              type="number"
              min={1}
              max={100000}
              value={maxRecords}
              onChange={(e) => setMaxRecords(Number(e.target.value))}
            />
          </label>
        </div>

        <fieldset style={{ border: "1px solid var(--border-subtle)", borderRadius: 8, padding: 12 }}>
          <legend className="muted" style={{ fontSize: 12 }}>
            Allowlisted Windows Event Channels (read-only; never enables disabled channels)
          </legend>
          <div className="row">
            {(["System", "Application", "Diagnostics"] as EventChannel[]).map((ch) => (
              <label key={ch} className="row" style={{ cursor: "pointer", marginRight: 16 }}>
                <input
                  type="checkbox"
                  checked={channels.includes(ch)}
                  onChange={() => toggleChannel(ch)}
                />
                <span>{ch}</span>
              </label>
            ))}
          </div>
        </fieldset>

        <label className="row" style={{ cursor: "pointer", fontSize: 13 }}>
          <input
            type="checkbox"
            checked={includeDumps}
            onChange={(e) => setIncludeDumps(e.target.checked)}
          />
          <span>
            Include P0 crash dump metadata inventory (Minidump / MEMORY.DMP / LiveKernelReports / WER — existence &amp; size only, never reads raw dump bytes)
          </span>
        </label>

        <div className="row">
          <button type="submit" className="btn btn-primary" disabled={isActive || busy}>
            {t.btnStartHistorical}
          </button>
          <button type="button" className="btn btn-danger" disabled={!isActive || !status.id} onClick={onStopJob}>
            {t.btnStopJob}
          </button>
        </div>
      </form>
    </div>
  );
}
