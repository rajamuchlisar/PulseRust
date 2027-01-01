import type { AppInfoSnapshot, JobStatusResult } from "../api/contracts";
import type { StringCatalog } from "../i18n/strings";
import { Chart } from "../components/Chart";
import { Countdown } from "../components/Countdown";
import { EmptyState } from "../components/EmptyState";
import { MetricCard } from "../components/MetricCard";
import { QualityBadge } from "../components/QualityBadge";

interface SessionPageProps {
  t: StringCatalog;
  status: JobStatusResult;
  appInfo: AppInfoSnapshot | null;
  onOpenStart: () => void;
  onStopJob: () => void;
}

export function SessionPage({
  t,
  status,
  appInfo,
  onOpenStart,
  onStopJob,
}: SessionPageProps) {
  const isActive =
    status.state === "starting" ||
    status.state === "active" ||
    status.state === "stopping" ||
    status.state === "finalizing";

  const metricsMap = appInfo?.live.metrics ?? {};
  const metricKeys = Object.keys(metricsMap);
  const alerts = appInfo?.live.alerts ?? [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card space-between">
        <div>
          <h1 style={{ margin: 0, fontSize: 19 }}>{t.navSession}</h1>
          <p className="muted" style={{ margin: "4px 0 0 0", fontSize: 12.5 }}>
            {t.unsupportedNote}
          </p>
        </div>
        <div className="row">
          <Countdown status={status} />
          <button type="button" className="btn btn-primary" disabled={isActive} onClick={onOpenStart}>
            {t.btnStartSession}
          </button>
          <button type="button" className="btn btn-danger" disabled={!isActive || !status.id} onClick={onStopJob}>
            {t.btnStopJob}
          </button>
        </div>
      </div>

      {alerts.length > 0 && (
        <div className="card">
          <strong style={{ fontSize: 13 }}>Active-Session Alerts (Memory-Only in Live Mode — ALT-001/003)</strong>
          <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 8 }}>
            {alerts.map((a) => (
              <div key={a.id} className="row">
                <QualityBadge value={a.severity} />
                <span className="tabular muted">{new Date(a.utc_ms).toISOString()}</span>
                <span>{a.message}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {metricKeys.length === 0 ? (
        <EmptyState
          title="No Live or Recorded Telemetry in Memory"
          description="PulseRust never polls sensors on launch or while idle. Start a bounded Live (RAM-only) or Timed Recording session to view real sensor metrics."
          actionLabel={t.btnStartSession}
          onAction={onOpenStart}
        />
      ) : (
        <>
          <div className="grid-cards">
            {metricKeys.map((key) => {
              const pts = metricsMap[key] ?? [];
              const latest = pts[pts.length - 1];
              if (!latest) return null;
              return (
                <MetricCard
                  key={key}
                  title={`${latest.metric} (${latest.sensor_id})`}
                  value={latest.value}
                  unit={latest.unit}
                  quality={latest.quality}
                  subtitle={`provider=${latest.provider} | samples=${pts.length}`}
                />
              );
            })}
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(420px, 1fr))", gap: 12 }}>
            {metricKeys.map((key) => {
              const pts = metricsMap[key] ?? [];
              const first = pts[0];
              if (!first) return null;
              return (
                <Chart
                  key={key}
                  title={`${first.metric} — ${first.sensor_id}`}
                  unit={first.unit}
                  points={pts}
                />
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
