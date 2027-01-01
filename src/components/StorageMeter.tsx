import type { StorageResult } from "../api/contracts";
import { formatBytes } from "./Countdown";

const MIB = 1024 * 1024;
const ROUTINE_CAP = 768 * MIB;
const ARCHIVE_CAP = 1024 * MIB;
const SUPPORT_CAP = 256 * MIB;
const TOTAL_CAP = 2048 * MIB;
const FREE_FLOOR = 1024 * MIB;

interface StorageMeterProps {
  storage: StorageResult;
}

function MeterRow({ label, used, cap }: { label: string; used: number; cap: number }) {
  const pct = Math.min(100, Math.round((used / cap) * 100));
  const cls = pct >= 95 ? "meter-fill crit" : pct >= 80 ? "meter-fill warn" : "meter-fill";
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
      <div className="space-between" style={{ fontSize: 12.5 }}>
        <span>{label}</span>
        <span className="tabular muted">
          {formatBytes(used)} / {formatBytes(cap)} ({pct}%)
        </span>
      </div>
      <div className="meter-track" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
        <div className={cls} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function StorageMeter({ storage }: StorageMeterProps) {
  const total = storage.routine_bytes + storage.archive_bytes + storage.support_bytes;
  const floorOk = storage.free_bytes >= FREE_FLOOR;

  return (
    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="space-between">
        <strong>Managed Storage Quotas (Hard Cap: 2 GiB Binary)</strong>
        <span className="muted tabular" style={{ fontSize: 12 }}>
          Last measured:{" "}
          {storage.measured_ms ? new Date(storage.measured_ms).toISOString() : "not yet measured (cached)"}
        </span>
      </div>
      <MeterRow label="Total Managed Root" used={total} cap={TOTAL_CAP} />
      <MeterRow label="Routine Datasets (7d TTL eligible)" used={storage.routine_bytes} cap={ROUTINE_CAP} />
      <MeterRow label="Protected Critical Archives (manual delete only)" used={storage.archive_bytes} cap={ARCHIVE_CAP} />
      <MeterRow label="Support (Catalog, Logs <=32 MiB, Temp, Reserve)" used={storage.support_bytes} cap={SUPPORT_CAP} />
      <div className="space-between" style={{ fontSize: 12.5, paddingTop: 4 }}>
        <span>Volume Free Space (1 GiB safety floor outside managed cap)</span>
        <span className="tabular" style={{ color: floorOk ? "var(--status-healthy)" : "var(--status-critical)", fontWeight: 600 }}>
          {formatBytes(storage.free_bytes)} ({floorOk ? "FLOOR OK" : "BELOW 1 GiB FLOOR — STOP"})
        </span>
      </div>
    </div>
  );
}
