import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Database,
  HardDrive,
  History,
  LayoutDashboard,
  Menu,
  Settings as SettingsIcon,
} from "lucide-react";
import {
  confirmAppClose,
  fetchAppInfo,
  invokeCommand,
  isTauriRuntime,
  onCloseConfirmRequired,
  PulseRustCommandError,
} from "./api/client";
import type {
  AppInfoSnapshot,
  ConfirmAction,
  DatasetListItem,
  DatasetQueryItem,
  EvidenceGetResult,
  ExportFormat,
  IncidentStatusValue,
  JobStatusResult,
  QueryKind,
  SettingsResult,
  SortOrder,
  StorageResult,
} from "./api/contracts";
import { STRINGS } from "./i18n/strings";
import { ConfirmDialog } from "./components/ConfirmDialog";
import { Countdown } from "./components/Countdown";
import { ErrorPanel } from "./components/ErrorPanel";
import { StartSessionDialog } from "./components/StartSessionDialog";
import { DatasetsPage } from "./pages/DatasetsPage";
import { HistoricalScanPage } from "./pages/HistoricalScanPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { SessionPage } from "./pages/SessionPage";
import { SettingsPage } from "./pages/SettingsPage";
import { StoragePage } from "./pages/StoragePage";
import "./styles/tokens.css";

type NavPage =
  | "overview"
  | "session"
  | "historical"
  | "incidents"
  | "datasets"
  | "storage"
  | "settings";

const DEFAULT_STATUS: JobStatusResult = {
  id: null,
  kind: null,
  state: "idle",
  remaining_ms: 0,
  stop_reason: null,
  source_calls: 0,
  bytes: 0,
  last_commit_ms: null,
  gaps: 0,
};

const DEFAULT_SETTINGS: SettingsResult = {
  duration_s: 1800,
  interval_s: 1,
  auto_close: false,
  theme: "dark",
  locale: "en",
  revision: 1,
};

const DEFAULT_STORAGE: StorageResult = {
  routine_bytes: 0,
  archive_bytes: 0,
  support_bytes: 0,
  free_bytes: 0,
  measured_ms: null,
};

interface PendingConfirm {
  action: ConfirmAction;
  targetId: string;
  token: string;
  summary: string;
  onProceed: (token: string) => Promise<void>;
}

export default function App() {
  const [page, setPage] = useState<NavPage>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [status, setStatus] = useState<JobStatusResult>(DEFAULT_STATUS);
  const [settings, setSettings] = useState<SettingsResult>(DEFAULT_SETTINGS);
  const [storage, setStorage] = useState<StorageResult>(DEFAULT_STORAGE);
  const [datasets, setDatasets] = useState<DatasetListItem[]>([]);
  const [appInfo, setAppInfo] = useState<AppInfoSnapshot | null>(null);

  const [selectedDatasetId, setSelectedDatasetId] = useState<string | null>(null);
  const [queryKind, setQueryKind] = useState<QueryKind>("event");
  const [querySort, setQuerySort] = useState<SortOrder>("time_desc");
  const [queryItems, setQueryItems] = useState<DatasetQueryItem[]>([]);
  const [incidentItems, setIncidentItems] = useState<DatasetQueryItem[]>([]);
  const [dumpItems, setDumpItems] = useState<DatasetQueryItem[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState<EvidenceGetResult | null>(null);

  const [startDialogOpen, setStartDialogOpen] = useState(false);
  const [closeConfirmOpen, setCloseConfirmOpen] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorBanner, setErrorBanner] = useState<{ code?: string; message: string } | null>(null);
  const [infoBanner, setInfoBanner] = useState<string | null>(null);

  const t = STRINGS[settings.locale] ?? STRINGS.en;
  const isActiveJob =
    status.state === "starting" ||
    status.state === "active" ||
    status.state === "stopping" ||
    status.state === "finalizing";

  const reportError = useCallback((err: unknown) => {
    if (err instanceof PulseRustCommandError) {
      setErrorBanner({ code: err.code, message: err.message });
    } else if (err instanceof Error) {
      setErrorBanner({ message: err.message });
    } else {
      setErrorBanner({ message: String(err) });
    }
  }, []);

  // Apply theme attribute to document root
  useEffect(() => {
    const resolved =
      settings.theme === "system"
        ? window.matchMedia?.("(prefers-color-scheme: light)").matches
          ? "light"
          : "dark"
        : settings.theme;
    document.documentElement.setAttribute("data-theme", resolved);
  }, [settings.theme]);

  // Initial local-only hydration (ZERO hardware/Event Log/dump reads — SES-007)
  const refreshLocalState = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const [st, cfg, sto, dsl, info] = await Promise.all([
        invokeCommand("status_get", {}),
        invokeCommand("settings_get", {}),
        invokeCommand("storage_get", {}),
        invokeCommand("datasets_list", { cursor: null, limit: 200 }),
        fetchAppInfo().catch(() => null),
      ]);
      setStatus(st);
      setSettings(cfg);
      setStorage(sto);
      setDatasets(dsl.items);
      if (info) setAppInfo(info);
    } catch (err) {
      reportError(err);
    }
  }, [reportError]);

  useEffect(() => {
    void refreshLocalState();
    let unlisten: (() => void) | null = null;
    void onCloseConfirmRequired(() => setCloseConfirmOpen(true)).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, [refreshLocalState]);

  // Poll ONLY local backend status snapshot WHILE a job is active (never polls when idle — SES-007, TEL-002!)
  useEffect(() => {
    if (!isActiveJob || !isTauriRuntime()) return;
    const timer = window.setInterval(() => {
      void (async () => {
        try {
          const [st, info] = await Promise.all([
            invokeCommand("status_get", {}),
            fetchAppInfo().catch(() => null),
          ]);
          setStatus(st);
          if (info) setAppInfo(info);
          if (st.state === "idle") {
            const [sto, dsl] = await Promise.all([
              invokeCommand("storage_get", {}),
              invokeCommand("datasets_list", { cursor: null, limit: 200 }),
            ]);
            setStorage(sto);
            setDatasets(dsl.items);
          }
        } catch {
          // Non-fatal UI snapshot refresh error
        }
      })();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [isActiveJob]);

  const loadDatasetViews = useCallback(
    async (datasetId: string, kind: QueryKind, sort: SortOrder) => {
      if (!datasetId || !isTauriRuntime()) return;
      setBusy(true);
      try {
        const now = Date.now() + 86_400_000;
        const [qRes, incRes, dmpRes] = await Promise.all([
          invokeCommand("dataset_query", {
            dataset_id: datasetId,
            kind,
            from_ms: 0,
            to_ms: now,
            cursor: null,
            limit: 500,
            search: null,
            sort,
          }),
          invokeCommand("dataset_query", {
            dataset_id: datasetId,
            kind: "incident",
            from_ms: 0,
            to_ms: now,
            cursor: null,
            limit: 200,
            search: null,
            sort: "time_desc",
          }),
          invokeCommand("dataset_query", {
            dataset_id: datasetId,
            kind: "dump",
            from_ms: 0,
            to_ms: now,
            cursor: null,
            limit: 100,
            search: null,
            sort: "time_desc",
          }),
        ]);
        setQueryItems(qRes.items);
        setIncidentItems(incRes.items);
        setDumpItems(dmpRes.items);
      } catch (err) {
        reportError(err);
      } finally {
        setBusy(false);
      }
    },
    [reportError]
  );

  const handleSelectDataset = useCallback(
    (id: string) => {
      setSelectedDatasetId(id || null);
      setSelectedEvidence(null);
      if (id) {
        void loadDatasetViews(id, queryKind, querySort);
      }
    },
    [loadDatasetViews, queryKind, querySort]
  );

  const handleStopJob = useCallback(async () => {
    if (!status.id) return;
    try {
      await invokeCommand("job_stop", { job_id: status.id });
      setInfoBanner(`Stop requested for job ${status.id} (draining <=5s).`);
      const st = await invokeCommand("status_get", {});
      setStatus(st);
    } catch (err) {
      reportError(err);
    }
  }, [status.id, reportError]);

  const requestOwnerConfirmation = useCallback(
    async (
      action: ConfirmAction,
      targetId: string,
      onProceed: (token: string) => Promise<void>
    ) => {
      try {
        const res = await invokeCommand("confirmation_issue", { action, target_id: targetId });
        setPendingConfirm({
          action,
          targetId,
          token: res.token,
          summary: res.summary,
          onProceed,
        });
      } catch (err) {
        reportError(err);
      }
    },
    [reportError]
  );

  const navItems: { id: NavPage; label: string; icon: React.ReactNode }[] = [
    { id: "overview", label: t.navOverview, icon: <LayoutDashboard size={16} /> },
    { id: "session", label: t.navSession, icon: <Activity size={16} /> },
    { id: "historical", label: t.navHistorical, icon: <History size={16} /> },
    { id: "incidents", label: t.navIncidents, icon: <AlertTriangle size={16} /> },
    { id: "datasets", label: t.navDatasets, icon: <Database size={16} /> },
    { id: "storage", label: t.navStorage, icon: <HardDrive size={16} /> },
    { id: "settings", label: t.navSettings, icon: <SettingsIcon size={16} /> },
  ];

  return (
    <div className={`app-shell${sidebarCollapsed ? " sidebar-collapsed" : ""}`}>
      <header className="topbar">
        <div className="row">
          <button
            type="button"
            className="btn"
            aria-label="Toggle navigation sidebar"
            onClick={() => setSidebarCollapsed((c) => !c)}
          >
            <Menu size={16} />
          </button>
          <strong style={{ fontSize: 15, letterSpacing: 0.3 }}>{t.appTitle}</strong>
          <span className="badge badge-muted">v2.0 Portable</span>
        </div>
        <div className="row">
          <Countdown status={status} />
          <button
            type="button"
            className="btn btn-primary"
            disabled={isActiveJob || busy}
            onClick={() => setStartDialogOpen(true)}
          >
            {t.btnStartSession}
          </button>
          {isActiveJob && status.id && (
            <button type="button" className="btn btn-danger" onClick={() => void handleStopJob()}>
              {t.btnStopJob}
            </button>
          )}
        </div>
      </header>

      <nav className="sidebar" aria-label="Primary navigation">
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className="nav-btn"
            aria-current={page === item.id ? "page" : undefined}
            onClick={() => setPage(item.id)}
          >
            {item.icon}
            {!sidebarCollapsed && <span className="sidebar-label">{item.label}</span>}
          </button>
        ))}
      </nav>

      <main className="main-content">
        {errorBanner && (
          <ErrorPanel
            code={errorBanner.code}
            message={errorBanner.message}
            onDismiss={() => setErrorBanner(null)}
          />
        )}
        {infoBanner && (
          <div className="alert-banner space-between" role="status">
            <span>{infoBanner}</span>
            <button type="button" className="btn" onClick={() => setInfoBanner(null)}>
              Close
            </button>
          </div>
        )}

        {page === "overview" && (
          <OverviewPage
            t={t}
            status={status}
            storage={storage}
            appInfo={appInfo}
            busy={busy}
            onOpenStart={() => setStartDialogOpen(true)}
            onStopJob={() => void handleStopJob()}
            onDiscoverHardware={() => {
              void (async () => {
                setBusy(true);
                try {
                  await invokeCommand("discovery_start", {
                    sources: ["cpu", "memory", "storage", "battery", "gpu", "network", "thermal", "process"],
                  });
                  setStatus(await invokeCommand("status_get", {}));
                  setInfoBanner("Explicit hardware discovery started (max 30s).");
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onGoHistorical={() => setPage("historical")}
            onGoDatasets={() => setPage("datasets")}
            onRecoverDataset={(id) => {
              void (async () => {
                setBusy(true);
                try {
                  await invokeCommand("recovery_start", { dataset_id: id });
                  setInfoBanner(`Local SQLite integrity recovery completed for ${id}.`);
                  await refreshLocalState();
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
          />
        )}

        {page === "session" && (
          <SessionPage
            t={t}
            status={status}
            appInfo={appInfo}
            onOpenStart={() => setStartDialogOpen(true)}
            onStopJob={() => void handleStopJob()}
          />
        )}

        {page === "historical" && (
          <HistoricalScanPage
            t={t}
            status={status}
            busy={busy}
            onStartScan={(params) => {
              void (async () => {
                setBusy(true);
                try {
                  const res = await invokeCommand("historical_start", params);
                  setStatus(await invokeCommand("status_get", {}));
                  setInfoBanner(`Historical Event Log scan started (job ${res.job_id}).`);
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onStopJob={() => void handleStopJob()}
          />
        )}

        {page === "incidents" && (
          <IncidentsPage
            t={t}
            datasets={datasets}
            selectedDatasetId={selectedDatasetId}
            incidents={incidentItems}
            dumps={dumpItems}
            selectedEvidence={selectedEvidence}
            busy={busy}
            onSelectDataset={handleSelectDataset}
            onRunAnalysis={(dsId) => {
              void (async () => {
                setBusy(true);
                try {
                  await invokeCommand("analysis_start", {
                    dataset_id: dsId,
                    rule_version: appInfo?.rule_version ?? "2.0.0",
                  });
                  setInfoBanner(`Offline deterministic analysis completed for ${dsId}.`);
                  await loadDatasetViews(dsId, queryKind, querySort);
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onInspectEvidence={(dsId, detailRef) => {
              void (async () => {
                try {
                  const ev = await invokeCommand("evidence_get", {
                    dataset_id: dsId,
                    detail_ref: detailRef,
                  });
                  setSelectedEvidence(ev);
                } catch (err) {
                  reportError(err);
                }
              })();
            }}
            onAddNote={(dsId, incId, body, expectedRev) => {
              void (async () => {
                try {
                  await invokeCommand("incident_note", {
                    dataset_id: dsId,
                    incident_id: incId,
                    body,
                    expected_revision: expectedRev,
                  });
                  setInfoBanner("Incident note saved.");
                } catch (err) {
                  reportError(err);
                }
              })();
            }}
            onUpdateStatus={(dsId, incId, stVal: IncidentStatusValue, expectedRev) => {
              void (async () => {
                try {
                  await invokeCommand("incident_status", {
                    dataset_id: dsId,
                    incident_id: incId,
                    status: stVal,
                    expected_revision: expectedRev,
                  });
                  setInfoBanner(`Incident status updated to ${stVal}.`);
                  await loadDatasetViews(dsId, queryKind, querySort);
                } catch (err) {
                  reportError(err);
                }
              })();
            }}
            onPromoteIncident={(dsId, incId) => {
              void requestOwnerConfirmation("promote", incId, async (token) => {
                await invokeCommand("promote_start", {
                  dataset_id: dsId,
                  incident_id: incId,
                  confirmation_token: token,
                });
                setInfoBanner(`Incident ${incId} promoted to verified SHA-256 protected archive.`);
                await refreshLocalState();
              });
            }}
          />
        )}

        {page === "datasets" && (
          <DatasetsPage
            t={t}
            datasets={datasets}
            selectedDatasetId={selectedDatasetId}
            queryKind={queryKind}
            querySort={querySort}
            queryItems={queryItems}
            selectedEvidence={selectedEvidence}
            busy={busy}
            onSelectDataset={handleSelectDataset}
            onQueryChange={(k, s) => {
              setQueryKind(k);
              setQuerySort(s);
              if (selectedDatasetId) void loadDatasetViews(selectedDatasetId, k, s);
            }}
            onInspectEvidence={(dsId, detailRef) => {
              void (async () => {
                try {
                  setSelectedEvidence(
                    await invokeCommand("evidence_get", {
                      dataset_id: dsId,
                      detail_ref: detailRef,
                    })
                  );
                } catch (err) {
                  reportError(err);
                }
              })();
            }}
            onImportArchive={() => {
              void (async () => {
                setBusy(true);
                try {
                  const picked = await invokeCommand("path_select", { purpose: "import" });
                  await invokeCommand("import_start", { source_token: picked.token });
                  setInfoBanner("Evidence archive verified and imported into isolated read-only dataset.");
                  await refreshLocalState();
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onExportDataset={(dsId, format: ExportFormat, raw: boolean) => {
              const runExport = async (consentToken: string | null) => {
                const picked = await invokeCommand("path_select", { purpose: "export" });
                await invokeCommand("export_start", {
                  dataset_id: dsId,
                  format,
                  destination_token: picked.token,
                  raw,
                  consent_token: consentToken,
                  from_ms: 0,
                  to_ms: Date.now() + 86_400_000,
                });
                setInfoBanner(`Dataset ${dsId} exported (${format}, ${raw ? "RAW" : "redacted"}) to ${picked.display_path}.`);
              };
              if (raw) {
                void requestOwnerConfirmation("raw_export", dsId, (tok) => runExport(tok));
              } else {
                void runExport(null).catch(reportError);
              }
            }}
            onRecoverDataset={(id) => {
              void (async () => {
                setBusy(true);
                try {
                  await invokeCommand("recovery_start", { dataset_id: id });
                  setInfoBanner(`Recovery reconciled dataset ${id}.`);
                  await refreshLocalState();
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onDeleteDataset={(id) => {
              void requestOwnerConfirmation("delete_dataset", id, async (token) => {
                await invokeCommand("delete_confirmed", {
                  target_id: id,
                  kind: "dataset",
                  confirmation_token: token,
                });
                if (selectedDatasetId === id) setSelectedDatasetId(null);
                setInfoBanner(`Dataset ${id} deleted after confirmation.`);
                await refreshLocalState();
              });
            }}
          />
        )}

        {page === "storage" && (
          <StoragePage
            t={t}
            storage={storage}
            datasets={datasets}
            busy={busy}
            onRefreshStorage={() => {
              void (async () => {
                setBusy(true);
                try {
                  await invokeCommand("storage_refresh", {});
                  setStorage(await invokeCommand("storage_get", {}));
                  setInfoBanner("Storage budgets refreshed from local filesystem.");
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onRunMaintenance={() => {
              void (async () => {
                setBusy(true);
                try {
                  await invokeCommand("maintenance_start", {});
                  setInfoBanner("Bounded local maintenance completed.");
                  await refreshLocalState();
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onOffloadDataset={(dsId) => {
              void (async () => {
                setBusy(true);
                try {
                  const picked = await invokeCommand("path_select", { purpose: "offload" });
                  await invokeCommand("offload_start", {
                    dataset_id: dsId,
                    archive_id: null,
                    destination_token: picked.token,
                  });
                  setInfoBanner(
                    `Direct streaming offload verified to ${picked.display_path}. Source was NOT auto-deleted.`
                  );
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onDeleteDataset={(id) => {
              void requestOwnerConfirmation("delete_dataset", id, async (token) => {
                await invokeCommand("delete_confirmed", {
                  target_id: id,
                  kind: "dataset",
                  confirmation_token: token,
                });
                setInfoBanner(`Dataset ${id} deleted after confirmation.`);
                await refreshLocalState();
              });
            }}
          />
        )}

        {page === "settings" && (
          <SettingsPage
            t={t}
            settings={settings}
            appInfo={appInfo}
            busy={busy}
            isActiveJob={isActiveJob}
            onSaveSettings={(params) => {
              void (async () => {
                setBusy(true);
                try {
                  await invokeCommand("settings_update", params);
                  setSettings(await invokeCommand("settings_get", {}));
                  setInfoBanner("Settings saved atomically (applies to next session).");
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onResetSettings={(rev) => {
              void (async () => {
                setBusy(true);
                try {
                  await invokeCommand("settings_reset", { expected_revision: rev });
                  setSettings(await invokeCommand("settings_get", {}));
                  setInfoBanner("Preferences reset to defaults (user datasets untouched).");
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onBackup={() => {
              void (async () => {
                setBusy(true);
                try {
                  const picked = await invokeCommand("path_select", { purpose: "backup" });
                  await invokeCommand("backup_start", {
                    path_token: picked.token,
                    confirmation_token: null,
                  });
                  setInfoBanner(`Validated SQLite catalog backup written to ${picked.display_path}.`);
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
            onRestore={() => {
              void requestOwnerConfirmation("restore", "catalog", async (confirmTok) => {
                const picked = await invokeCommand("path_select", { purpose: "restore" });
                await invokeCommand("restore_start", {
                  path_token: picked.token,
                  confirmation_token: confirmTok,
                });
                setInfoBanner("Catalog restored from validated backup.");
                await refreshLocalState();
              });
            }}
            onExportDiagLog={() => {
              void (async () => {
                setBusy(true);
                try {
                  const picked = await invokeCommand("path_select", { purpose: "export" });
                  await invokeCommand("diagnostics_log_export", {
                    destination_token: picked.token,
                  });
                  setInfoBanner(`Redacted local diagnostics log exported to ${picked.display_path}.`);
                } catch (err) {
                  reportError(err);
                } finally {
                  setBusy(false);
                }
              })();
            }}
          />
        )}
      </main>

      <footer className="statusbar">
        <span>{t.noBackgroundNotice}</span>
        <span className="tabular">
          Datasets: {datasets.length} | State: {status.state.toUpperCase()}
        </span>
      </footer>

      <StartSessionDialog
        open={startDialogOpen}
        defaultDurationS={settings.duration_s}
        defaultIntervalS={settings.interval_s}
        defaultAutoClose={settings.auto_close}
        onClose={() => setStartDialogOpen(false)}
        onSubmit={(params) => {
          setStartDialogOpen(false);
          void (async () => {
            setBusy(true);
            try {
              const res = await invokeCommand("session_start", params);
              setStatus(await invokeCommand("status_get", {}));
              setPage("session");
              setInfoBanner(`Started ${params.mode} session (job ${res.job_id}, ${params.duration_s}s).`);
            } catch (err) {
              reportError(err);
            } finally {
              setBusy(false);
            }
          })();
        }}
      />

      <ConfirmDialog
        open={closeConfirmOpen}
        title={t.closeConfirmTitle}
        body={t.closeConfirmBody}
        confirmLabel={t.closeConfirmExit}
        cancelLabel={t.closeConfirmKeep}
        danger
        onCancel={() => setCloseConfirmOpen(false)}
        onConfirm={() => {
          setCloseConfirmOpen(false);
          void confirmAppClose();
        }}
      />

      <ConfirmDialog
        open={pendingConfirm !== null}
        title={`Confirm ${pendingConfirm?.action ?? ""}`}
        body={pendingConfirm?.summary ?? ""}
        confirmLabel="Confirm Action"
        cancelLabel="Cancel"
        danger={pendingConfirm?.action.startsWith("delete") || pendingConfirm?.action === "restore"}
        onCancel={() => setPendingConfirm(null)}
        onConfirm={() => {
          const pc = pendingConfirm;
          setPendingConfirm(null);
          if (!pc) return;
          void (async () => {
            setBusy(true);
            try {
              await pc.onProceed(pc.token);
            } catch (err) {
              reportError(err);
            } finally {
              setBusy(false);
            }
          })();
        }}
      />
    </div>
  );
}
