import type { JobStatusResult } from "../api/contracts";
import { QualityBadge } from "./QualityBadge";

export function formatDurationMs(ms: number): string {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

interface CountdownProps {
  status: JobStatusResult;
}

export function Countdown({ status }: CountdownProps) {
  const isRunning =
    status.state === "starting" ||
    status.state === "active" ||
    status.state === "stopping" ||
    status.state === "finalizing";

  return (
    <div className="row" role="status" aria-live="polite">
      <QualityBadge value={status.state} />
      {status.kind && <span className="badge badge-muted">{status.kind}</span>}
      <span className="tabular" style={{ fontSize: 15, fontWeight: 600 }} title="Backend authoritative remaining time">
        {isRunning ? formatDurationMs(status.remaining_ms) : "00:00:00"}
      </span>
      <span className="muted tabular" style={{ fontSize: 12 }}>
        reads: {status.source_calls} | gaps: {status.gaps} | {formatBytes(status.bytes)}
      </span>
    </div>
  );
}
