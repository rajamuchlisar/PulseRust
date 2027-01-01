import type { AppInfoSnapshot, JobStatusResult, StorageResult } from "../api/contracts";
import type { StringCatalog } from "../i18n/strings";
import { Countdown } from "../components/Countdown";
import { QualityBadge } from "../components/QualityBadge";
import { StorageMeter } from "../components/StorageMeter";

interface OverviewPageProps {
  t: StringCatalog;
  status: JobStatusResult;
  storage: StorageResult;
  appInfo: AppInfoSnapshot | null;
  busy: boolean;
  onOpenStart: () => void;
  onStopJob: () => void;
  onDiscoverHardware: () => void;
  onGoHistorical: () => void;
  onGoDatasets: () => void;
  onRecoverDataset: (datasetId: string) => void;
}

export function OverviewPage({
  t,
  status,
  storage,
  appInfo,
  busy,
  onOpenStart,
  onStopJob,
  onDiscoverHardware,
  onGoHistorical,
  onGoDatasets,
  onRecoverDataset,
}: OverviewPageProps) {
  const isActive =
    status.state === "starting" ||
    status.state === "active" ||
    status.state === "stopping" ||
    status.state === "finalizing";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card">
        <div className="space-between">
          <div>
            <h1 style={{ margin: 0, fontSize: 20 }}>{t.appTitle} — {t.navOverview}</h1>
            <p className="muted" style={{ margin: "4px 0 0 0", fontSize: 13 }}>
              {isActive ? "Active bounded job in progress — Rust owns authoritative deadline." : t.idleBanner}
            </p>
          </div>
          <Countdown status={status} />
        </div>

        <div className="row" style={{ marginTop: 14 }}>
          <button
            type="button"
            className="btn btn-primary"
            disabled={isActive || busy}
            onClick={onOpenStart}
          >
            {t.btnStartSession}
          </button>
          <button
            type="button"
            className="btn btn-danger"
            disabled={!isActive || !status.id}
            onClick={onStopJob}
          >
            {t.btnStopJob}
          </button>
          <button
            type="button"
            className="btn"
            disabled={isActive || busy}
            onClick={onDiscoverHardware}
          >
            {t.btnDiscoverHardware}
          </button>
          <button type="button" className="btn" onClick={onGoHistorical}>
            {t.btnStartHistorical}
          </button>
          <button type="button" className="btn" onClick={onGoDatasets}>
            {t.navDatasets}
          </button>
        </div>

        {status.stop_reason && status.state === "idle" && (
          <div className="alert-banner" style={{ marginTop: 12 }}>
            Last job summary ({status.id ?? "none"}): stop reason{" "}
            <strong className="tabular">{status.stop_reason}</strong> | source calls:{" "}
            <strong className="tabular">{status.source_calls}</strong> | gaps:{" "}
            <strong className="tabular">{status.gaps}</strong>
          </div>
        )}
      </div>

      {appInfo && appInfo.interrupted_datasets.length > 0 && (
        <div className="alert-banner warn">
          <strong>Interrupted Datasets Detected on Launch (Not Auto-Resumed — SES-008 / REC-001)</strong>
          <p className="muted" style={{ margin: "4px 0 8px 0" }}>
            Prior recording/scan runs ended unexpectedly. PulseRust never auto-resumes capture. Run explicit local SQLite recovery to verify committed data:
          </p>
          <div className="row">
            {appInfo.interrupted_datasets.map((id) => (
              <button
                key={id}
                type="button"
                className="btn btn-warning"
                disabled={isActive || busy}
                onClick={() => onRecoverDataset(id)}
              >
                {t.btnRecover}: {id}
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="card">
        <div className="space-between" style={{ marginBottom: 10 }}>
          <strong>Hardware Capability Snapshot (Explicit Discovery Only — HW-001 / SES-007)</strong>
          <span className="muted" style={{ fontSize: 12 }}>
            {appInfo?.cached_capabilities.length
              ? `${appInfo.cached_capabilities.length} component(s) cached`
              : "Not discovered yet (zero open-time probing)"}
          </span>
        </div>
        {!appInfo || appInfo.cached_capabilities.length === 0 ? (
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            Click &ldquo;{t.btnDiscoverHardware}&rdquo; to run a single bounded (max 30s) standard-user hardware discovery job.
          </p>
        ) : (
          <div className="grid-cards">
            {appInfo.cached_capabilities.map((cap) => (
              <div key={cap.component_id} className="card" style={{ background: "var(--bg-surface)" }}>
                <div className="space-between">
                  <strong style={{ fontSize: 13 }}>{cap.name}</strong>
                  <QualityBadge value={cap.status} />
                </div>
                <div className="muted tabular" style={{ fontSize: 11.5, marginTop: 4 }}>
                  {cap.kind} | {cap.provider} v{cap.provider_version}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <StorageMeter storage={storage} />

      <div className="alert-banner muted" style={{ fontSize: 12 }}>
        {t.noBackgroundNotice} {t.bsodDisclaimer}
      </div>
    </div>
  );
}
