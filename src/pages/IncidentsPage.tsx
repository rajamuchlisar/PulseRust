import { useState } from "react";
import type {
  DatasetListItem,
  DatasetQueryItem,
  EvidenceGetResult,
  IncidentStatusValue,
} from "../api/contracts";
import type { StringCatalog } from "../i18n/strings";
import { DataTable, type ColumnDef } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { QualityBadge } from "../components/QualityBadge";

interface IncidentsPageProps {
  t: StringCatalog;
  datasets: DatasetListItem[];
  selectedDatasetId: string | null;
  incidents: DatasetQueryItem[];
  dumps: DatasetQueryItem[];
  selectedEvidence: EvidenceGetResult | null;
  busy: boolean;
  onSelectDataset: (id: string) => void;
  onRunAnalysis: (datasetId: string) => void;
  onInspectEvidence: (datasetId: string, detailRef: string) => void;
  onAddNote: (datasetId: string, incidentId: string, body: string, expectedRev: number) => void;
  onUpdateStatus: (
    datasetId: string,
    incidentId: string,
    status: IncidentStatusValue,
    expectedRev: number
  ) => void;
  onPromoteIncident: (datasetId: string, incidentId: string) => void;
}

export function IncidentsPage({
  t,
  datasets,
  selectedDatasetId,
  incidents,
  dumps,
  selectedEvidence,
  busy,
  onSelectDataset,
  onRunAnalysis,
  onInspectEvidence,
  onAddNote,
  onUpdateStatus,
  onPromoteIncident,
}: IncidentsPageProps) {
  const [noteBody, setNoteBody] = useState("");
  const [noteRev, setNoteRev] = useState(0);
  const [statusVal, setStatusVal] = useState<IncidentStatusValue>("investigating");
  const [statusRev, setStatusRev] = useState(1);

  const columns: ColumnDef<DatasetQueryItem>[] = [
    {
      key: "utc_ms",
      label: "Time (UTC)",
      sortValue: (r) => r.utc_ms ?? 0,
      csvValue: (r) => (r.utc_ms ? new Date(r.utc_ms).toISOString() : "unknown"),
      render: (r) => (
        <span className="tabular">
          {r.utc_ms ? new Date(r.utc_ms).toISOString() : "unknown"}
        </span>
      ),
    },
    {
      key: "quality",
      label: "Severity",
      sortValue: (r) => r.quality,
      render: (r) => <QualityBadge value={r.quality} />,
    },
    {
      key: "summary",
      label: "Signature & State",
      sortValue: (r) => r.summary,
      render: (r) => <span>{r.summary}</span>,
    },
    {
      key: "actions",
      label: "Actions",
      render: (r) => (
        <div className="row">
          <button
            type="button"
            className="btn"
            onClick={(e) => {
              e.stopPropagation();
              if (selectedDatasetId) onInspectEvidence(selectedDatasetId, r.detail_ref);
            }}
          >
            Inspect Facts/Gaps
          </button>
          <button
            type="button"
            className="btn btn-warning"
            disabled={busy}
            onClick={(e) => {
              e.stopPropagation();
              if (selectedDatasetId) onPromoteIncident(selectedDatasetId, r.id);
            }}
          >
            {t.btnPromote}
          </button>
        </div>
      ),
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card space-between">
        <div>
          <h1 style={{ margin: 0, fontSize: 19 }}>{t.navIncidents}</h1>
          <p className="muted" style={{ margin: "4px 0 0 0", fontSize: 12.5 }}>
            {t.bsodDisclaimer}
          </p>
        </div>
        <div className="row">
          <select
            aria-label="Select dataset for incident review"
            value={selectedDatasetId ?? ""}
            onChange={(e) => onSelectDataset(e.target.value)}
          >
            <option value="">-- Select Saved Dataset --</option>
            {datasets.map((d) => (
              <option key={d.id} value={d.id}>
                {d.id} ({d.mode} | {d.state})
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!selectedDatasetId || busy}
            onClick={() => selectedDatasetId && onRunAnalysis(selectedDatasetId)}
          >
            {t.btnAnalyze}
          </button>
        </div>
      </div>

      {!selectedDatasetId ? (
        <EmptyState
          title="Select a Saved Dataset"
          description="Incidents are generated deterministically from saved Historical Scans, Timed Recordings, or Imported Archives."
        />
      ) : (
        <>
          <DataTable
            rows={incidents}
            columns={columns}
            emptyMessage="No incidents detected in this dataset yet. Click Run Offline Analysis to evaluate deterministic rules."
            onRowClick={(r) => onInspectEvidence(selectedDatasetId, r.detail_ref)}
          />

          {dumps.length > 0 && (
            <div className="card">
              <strong style={{ fontSize: 13 }}>Crash Dump Metadata Inventory (P0 — No Raw Dump Reads)</strong>
              <div className="row" style={{ marginTop: 8 }}>
                {dumps.map((d) => (
                  <div key={d.id} className="card" style={{ background: "var(--bg-surface)", padding: 10 }}>
                    <QualityBadge value={d.quality} />
                    <div style={{ fontSize: 12, marginTop: 4 }}>{d.summary}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {selectedEvidence && selectedEvidence.kind === "incident" && (
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div className="space-between">
                <strong>Incident Evidence Detail ({selectedEvidence.id})</strong>
                <QualityBadge value={selectedEvidence.redacted ? "redacted" : "raw"} />
              </div>
              <pre
                className="tabular"
                style={{
                  background: "var(--bg-surface)",
                  padding: 12,
                  borderRadius: 6,
                  overflowX: "auto",
                  fontSize: 12,
                  margin: 0,
                  whiteSpace: "pre-wrap",
                }}
              >
                {selectedEvidence.text}
              </pre>
              <div className="row">
                <input
                  type="text"
                  aria-label="Investigation note"
                  placeholder="Add owner investigation note (separate from raw evidence)..."
                  value={noteBody}
                  onChange={(e) => setNoteBody(e.target.value)}
                  style={{ flex: 1 }}
                />
                <input
                  type="number"
                  aria-label="Expected note revision"
                  min={0}
                  value={noteRev}
                  onChange={(e) => setNoteRev(Number(e.target.value))}
                  style={{ width: 72 }}
                />
                <button
                  type="button"
                  className="btn"
                  disabled={!noteBody.trim() || busy}
                  onClick={() => {
                    onAddNote(selectedDatasetId, selectedEvidence.id, noteBody.trim(), noteRev);
                    setNoteBody("");
                    setNoteRev((r) => r + 1);
                  }}
                >
                  Save Note
                </button>
              </div>
              <div className="row">
                <select
                  aria-label="Incident workflow status"
                  value={statusVal}
                  onChange={(e) => setStatusVal(e.target.value as IncidentStatusValue)}
                >
                  <option value="open">open</option>
                  <option value="investigating">investigating</option>
                  <option value="resolved">resolved</option>
                  <option value="archived">archived</option>
                </select>
                <input
                  type="number"
                  aria-label="Expected status revision"
                  min={1}
                  value={statusRev}
                  onChange={(e) => setStatusRev(Number(e.target.value))}
                  style={{ width: 72 }}
                />
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() => {
                    onUpdateStatus(selectedDatasetId, selectedEvidence.id, statusVal, statusRev);
                    setStatusRev((r) => r + 1);
                  }}
                >
                  Update Status
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
