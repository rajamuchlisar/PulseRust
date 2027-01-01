import { useEffect, useState } from "react";
import type {
  AppInfoSnapshot,
  IntervalSeconds,
  LocaleCode,
  SettingsResult,
  ThemeMode,
} from "../api/contracts";
import type { StringCatalog } from "../i18n/strings";

interface SettingsPageProps {
  t: StringCatalog;
  settings: SettingsResult;
  appInfo: AppInfoSnapshot | null;
  busy: boolean;
  isActiveJob: boolean;
  onSaveSettings: (params: {
    duration_s: number;
    interval_s: IntervalSeconds;
    auto_close: boolean;
    theme: ThemeMode;
    locale: LocaleCode;
    expected_revision: number;
  }) => void;
  onResetSettings: (expectedRevision: number) => void;
  onBackup: () => void;
  onRestore: () => void;
  onExportDiagLog: () => void;
}

export function SettingsPage({
  t,
  settings,
  appInfo,
  busy,
  isActiveJob,
  onSaveSettings,
  onResetSettings,
  onBackup,
  onRestore,
  onExportDiagLog,
}: SettingsPageProps) {
  const [durationS, setDurationS] = useState(settings.duration_s);
  const [intervalS, setIntervalS] = useState<IntervalSeconds>(settings.interval_s);
  const [autoClose, setAutoClose] = useState(settings.auto_close);
  const [theme, setTheme] = useState<ThemeMode>(settings.theme);
  const [locale, setLocale] = useState<LocaleCode>(settings.locale);

  useEffect(() => {
    setDurationS(settings.duration_s);
    setIntervalS(settings.interval_s);
    setAutoClose(settings.auto_close);
    setTheme(settings.theme);
    setLocale(settings.locale);
  }, [settings]);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    onSaveSettings({
      duration_s: durationS,
      interval_s: intervalS,
      auto_close: autoClose,
      theme,
      locale,
      expected_revision: settings.revision,
    });
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <form className="card" onSubmit={handleSave} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div className="space-between">
          <div>
            <h1 style={{ margin: 0, fontSize: 19 }}>{t.navSettings}</h1>
            <p className="muted" style={{ margin: "4px 0 0 0", fontSize: 12.5 }}>
              Preferences apply to the next bounded session only (never extend an active deadline). No autostart, tray, or remote settings exist.
            </p>
          </div>
          <span className="badge badge-muted tabular">rev {settings.revision}</span>
        </div>

        <div className="row">
          <label className="field" style={{ flex: 1 }}>
            <span>Default Session Duration (60..86400s)</span>
            <input
              type="number"
              min={60}
              max={86400}
              value={durationS}
              onChange={(e) => setDurationS(Number(e.target.value))}
            />
          </label>
          <label className="field" style={{ flex: 1 }}>
            <span>Default Sampling Interval</span>
            <select
              value={intervalS}
              onChange={(e) => setIntervalS(Number(e.target.value) as IntervalSeconds)}
            >
              <option value={1}>1s</option>
              <option value={5}>5s</option>
              <option value={10}>10s</option>
              <option value={30}>30s</option>
            </select>
          </label>
        </div>

        <div className="row">
          <label className="field" style={{ flex: 1 }}>
            <span>Theme</span>
            <select value={theme} onChange={(e) => setTheme(e.target.value as ThemeMode)}>
              <option value="dark">Dark Graphite (Default)</option>
              <option value="light">Light</option>
              <option value="system">System</option>
            </select>
          </label>
          <label className="field" style={{ flex: 1 }}>
            <span>Language / Bahasa (LOC-001)</span>
            <select value={locale} onChange={(e) => setLocale(e.target.value as LocaleCode)}>
              <option value="en">English (en)</option>
              <option value="id">Bahasa Indonesia (id)</option>
            </select>
          </label>
        </div>

        <label className="row" style={{ cursor: "pointer", fontSize: 13 }}>
          <input
            type="checkbox"
            checked={autoClose}
            onChange={(e) => setAutoClose(e.target.checked)}
          />
          <span>Auto-close app after natural deadline completion (default off)</span>
        </label>

        <div className="row">
          <button type="submit" className="btn btn-primary" disabled={busy || isActiveJob}>
            {t.btnSaveSettings}
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy || isActiveJob}
            onClick={() => onResetSettings(settings.revision)}
          >
            {t.btnResetSettings}
          </button>
        </div>
      </form>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <strong>Manual Backup, Validated Restore &amp; Diagnostics Log (BAK-001 / UPD-002 / LOG-001)</strong>
        <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
          Updates are strictly manual offline binary replacements. Always backup your catalog before replacing the portable executable.
        </p>
        <div className="row">
          <button type="button" className="btn" disabled={busy || isActiveJob} onClick={onBackup}>
            {t.btnBackup}
          </button>
          <button type="button" className="btn btn-warning" disabled={busy || isActiveJob} onClick={onRestore}>
            {t.btnRestore}
          </button>
          <button type="button" className="btn" disabled={busy} onClick={onExportDiagLog}>
            {t.btnExportDiagLog}
          </button>
        </div>
      </div>

      <div className="card">
        <strong>About PulseRust (APP-002)</strong>
        <div className="grid-cards" style={{ marginTop: 10 }}>
          <div>
            <span className="muted">Product / Version:</span>{" "}
            <strong className="tabular">
              {appInfo?.product_name ?? "PulseRust"} v{appInfo?.version ?? "2.0.0"}
            </strong>
          </div>
          <div>
            <span className="muted">Architecture / OS:</span>{" "}
            <strong className="tabular">
              {appInfo?.arch ?? "x86_64"} / {appInfo?.os ?? "windows"}
            </strong>
          </div>
          <div>
            <span className="muted">Rule Engine Version:</span>{" "}
            <strong className="tabular">{appInfo?.rule_version ?? "2.0.0"}</strong>
          </div>
          <div>
            <span className="muted">License:</span> <strong>{appInfo?.license ?? "MIT"}</strong>
          </div>
          <div>
            <span className="muted">Data Root (Redacted):</span>{" "}
            <span className="tabular">{appInfo?.data_root ?? "local user-scoped"}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
