import { useState } from "react";
import type { DatasetListItem, StorageResult } from "../api/contracts";
import type { StringCatalog } from "../i18n/strings";
import { StorageMeter } from "../components/StorageMeter";

interface StoragePageProps {
  t: StringCatalog;
  storage: StorageResult;
  datasets: DatasetListItem[];
  busy: boolean;
  onRefreshStorage: () => void;
  onRunMaintenance: () => void;
  onOffloadDataset: (datasetId: string) => void;
  onDeleteDataset: (datasetId: string) => void;
}

export function StoragePage({
  t,
  storage,
  datasets,
  busy,
  onRefreshStorage,
  onRunMaintenance,
  onOffloadDataset,
  onDeleteDataset,
}: StoragePageProps) {
  const [targetId, setTargetId] = useState<string>("");

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card space-between">
        <div>
          <h1 style={{ margin: 0, fontSize: 19 }}>{t.navStorage}</h1>
          <p className="muted" style={{ margin: "4px 0 0 0", fontSize: 12.5 }}>
            No background housekeeping while idle or closed. Cleanup runs only on launch metadata check or explicit maintenance below.
          </p>
        </div>
        <div className="row">
          <button type="button" className="btn" disabled={busy} onClick={onRefreshStorage}>
            {t.btnRefreshStorage}
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={onRunMaintenance}>
            {t.btnRunMaintenance}
          </button>
        </div>
      </div>

      <StorageMeter storage={storage} />

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <strong>Emergency External Volume Offload &amp; Confirmed Deletion (OFF-001 / RET-006)</strong>
        <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
          Emergency offload streams directly to a separate external volume (&le;4 MiB buffer, zero internal staging) and verifies SHA-256 on reopen without auto-deleting the source. Delete only after confirming offload.
        </p>
        <div className="row">
          <select
            aria-label="Select dataset for offload or deletion"
            value={targetId}
            onChange={(e) => setTargetId(e.target.value)}
            style={{ minWidth: 280 }}
          >
            <option value="">-- Select App-Owned Dataset --</option>
            {datasets.map((d) => (
              <option key={d.id} value={d.id}>
                {d.id} ({d.mode} | {d.state})
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-warning"
            disabled={!targetId || busy}
            onClick={() => targetId && onOffloadDataset(targetId)}
          >
            {t.btnOffload}
          </button>
          <button
            type="button"
            className="btn btn-danger"
            disabled={!targetId || busy}
            onClick={() => targetId && onDeleteDataset(targetId)}
          >
            {t.btnDelete}
          </button>
        </div>
      </div>
    </div>
  );
}
