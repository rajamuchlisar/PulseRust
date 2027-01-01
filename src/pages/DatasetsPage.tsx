import { useState } from "react";
import type {
  DatasetListItem,
  DatasetQueryItem,
  EvidenceGetResult,
  ExportFormat,
  QueryKind,
  SortOrder,
} from "../api/contracts";
import type { StringCatalog } from "../i18n/strings";
import { formatBytes } from "../components/Countdown";
import { DataTable, type ColumnDef } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { QualityBadge } from "../components/QualityBadge";

interface DatasetsPageProps {
  t: StringCatalog;
  datasets: DatasetListItem[];
  selectedDatasetId: string | null;
  queryKind: QueryKind;
  querySort: SortOrder;
  queryItems: DatasetQueryItem[];
  selectedEvidence: EvidenceGetResult | null;
  busy: boolean;
  onSelectDataset: (id: string) => void;
  onQueryChange: (kind: QueryKind, sort: SortOrder) => void;
  onInspectEvidence: (datasetId: string, detailRef: string) => void;
  onImportArchive: () => void;
  onExportDataset: (datasetId: string, format: ExportFormat, raw: boolean) => void;
  onRecoverDataset: (datasetId: string) => void;
  onDeleteDataset: (datasetId: string) => void;
}

export function DatasetsPage({
  t,
  datasets,
  selectedDatasetId,
  queryKind,
  querySort,
  queryItems,
  selectedEvidence,
  busy,
  onSelectDataset,
  onQueryChange,
  onInspectEvidence,
  onImportArchive,
  onExportDataset,
  onRecoverDataset,
  onDeleteDataset,
}: DatasetsPageProps) {
  const [exportFormat, setExportFormat] = useState<ExportFormat>("zip");
  const [exportRaw, setExportRaw] = useState<boolean>(false);

  const dsCols: ColumnDef<DatasetListItem>[] = [
    {
      key: "id",
      label: "Dataset ID",
      sortValue: (r) => r.id,
      render: (r) => <span className="tabular">{r.id}</span>,
    },
    {
      key: "mode",
      label: "Mode",
      sortValue: (r) => r.mode,
      render: (r) => <span className="badge badge-cyan">{r.mode}</span>,
    },
    {
      key: "state",
      label: "State",
      sortValue: (r) => r.state,
      render: (r) => <QualityBadge value={r.state} />,
    },
    {
      key: "bytes",
      label: "Size",
      sortValue: (r) => r.bytes,
      render: (r) => <span className="tabular">{formatBytes(r.bytes)}</span>,
    },
    {
      key: "created_ms",
      label: "Created (UTC)",
      sortValue: (r) => r.created_ms,
      csvValue: (r) => new Date(r.created_ms).toISOString(),
      render: (r) => <span className="tabular">{new Date(r.created_ms).toISOString()}</span>,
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
              onSelectDataset(r.id);
            }}
          >
            Inspect
          </button>
          {r.state === "interrupted" && (
            <button
              type="button"
              className="btn btn-warning"
              disabled={busy}
              onClick={(e) => {
                e.stopPropagation();
                onRecoverDataset(r.id);
              }}
            >
              Recover
            </button>
          )}
          <button
            type="button"
            className="btn btn-danger"
            disabled={busy}
            onClick={(e) => {
              e.stopPropagation();
              onDeleteDataset(r.id);
            }}
          >
            Delete
          </button>
        </div>
      ),
    },
  ];

  const queryCols: ColumnDef<DatasetQueryItem>[] = [
    {
      key: "utc_ms",
      label: "UTC Timestamp",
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
      label: "Quality/Severity",
      sortValue: (r) => r.quality,
      render: (r) => <QualityBadge value={r.quality} />,
    },
    {
      key: "summary",
      label: "Summary",
      sortValue: (r) => r.summary,
      render: (r) => <span>{r.summary}</span>,
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card space-between">
        <div>
          <h1 style={{ margin: 0, fontSize: 19 }}>{t.navDatasets}</h1>
          <p className="muted" style={{ margin: "4px 0 0 0", fontSize: 12.5 }}>
            Offline analysis reads saved or imported datasets strictly from local SQLite — zero Windows collector access (DATA-002).
          </p>
        </div>
        <button type="button" className="btn btn-primary" disabled={busy} onClick={onImportArchive}>
          {t.btnImportArchive}
        </button>
      </div>

      <DataTable
        rows={datasets}
        columns={dsCols}
        emptyMessage="No saved or imported datasets yet. Run a Timed Recording, Historical Scan, or Import an Evidence ZIP."
        onRowClick={(r) => onSelectDataset(r.id)}
      />

      {selectedDatasetId ? (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="space-between">
            <strong>Offline Inspector: {selectedDatasetId}</strong>
            <div className="row">
              <select
                aria-label="Query table kind"
                value={queryKind}
                onChange={(e) => onQueryChange(e.target.value as QueryKind, querySort)}
              >
                <option value="event">Windows Events</option>
                <option value="reading">Sensor Readings</option>
                <option value="aggregate">Aggregates (10s buckets)</option>
                <option value="incident">Incidents</option>
                <option value="gap">Coverage Gaps</option>
                <option value="dump">Dump Inventory</option>
                <option value="alert">Alerts</option>
                <option value="process">Process Events</option>
              </select>
              <select
                aria-label="Query sort order"
                value={querySort}
                onChange={(e) => onQueryChange(queryKind, e.target.value as SortOrder)}
              >
                <option value="time_desc">Newest First</option>
                <option value="time_asc">Oldest First</option>
              </select>
            </div>
          </div>

          <div className="row" style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 10 }}>
            <select
              aria-label="Export format"
              value={exportFormat}
              onChange={(e) => setExportFormat(e.target.value as ExportFormat)}
            >
              <option value="zip">ZIP Bundle (manifest + SHA-256 + reports)</option>
              <option value="csv">CSV (formula-injection escaped)</option>
              <option value="json">JSON</option>
              <option value="jsonl">JSONL</option>
              <option value="md">Markdown Report</option>
              <option value="txt">Plain Text</option>
              <option value="sqlite">SQLite Snapshot (Raw Consent Required)</option>
            </select>
            <label className="row" style={{ fontSize: 12.5, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={exportRaw}
                onChange={(e) => setExportRaw(e.target.checked)}
              />
              <span>Include raw unredacted artifacts (requires explicit consent confirmation)</span>
            </label>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => onExportDataset(selectedDatasetId, exportFormat, exportRaw)}
            >
              {t.btnExport}
            </button>
          </div>

          <DataTable
            rows={queryItems}
            columns={queryCols}
            emptyMessage={`No ${queryKind} rows found in dataset ${selectedDatasetId}.`}
            onRowClick={(r) => onInspectEvidence(selectedDatasetId, r.detail_ref)}
          />

          {selectedEvidence && (
            <div className="card" style={{ background: "var(--bg-surface)" }}>
              <div className="space-between" style={{ marginBottom: 6 }}>
                <strong>
                  Redacted Evidence Preview ({selectedEvidence.kind}:{selectedEvidence.id})
                </strong>
                {selectedEvidence.sha256 && (
                  <span className="muted tabular" style={{ fontSize: 11 }}>
                    SHA-256: {selectedEvidence.sha256.slice(0, 20)}...
                  </span>
                )}
              </div>
              <pre
                className="tabular"
                style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: 12, overflowX: "auto" }}
              >
                {selectedEvidence.text}
              </pre>
            </div>
          )}
        </div>
      ) : (
        <EmptyState
          title="No Dataset Selected"
          description="Click any dataset row above to browse events, readings, gaps, dumps, and redacted evidence offline."
        />
      )}
    </div>
  );
}
