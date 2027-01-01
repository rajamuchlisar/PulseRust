/**
 * Indonesian (id) and English (en) UI string catalogs (LOC-001).
 * Exported UTC timestamps and sensor units remain locale-invariant.
 */

import type { LocaleCode } from "../api/contracts";

export interface StringCatalog {
  appTitle: string;
  tagline: string;
  navOverview: string;
  navSession: string;
  navHistorical: string;
  navIncidents: string;
  navDatasets: string;
  navStorage: string;
  navSettings: string;
  stateIdle: string;
  stateActive: string;
  stateStopping: string;
  stateFinalizing: string;
  btnStartSession: string;
  btnStopJob: string;
  btnDiscoverHardware: string;
  btnStartHistorical: string;
  btnRefreshStorage: string;
  btnRunMaintenance: string;
  btnImportArchive: string;
  btnExport: string;
  btnOffload: string;
  btnPromote: string;
  btnDelete: string;
  btnRecover: string;
  btnAnalyze: string;
  btnSaveSettings: string;
  btnResetSettings: string;
  btnBackup: string;
  btnRestore: string;
  btnExportDiagLog: string;
  idleBanner: string;
  noBackgroundNotice: string;
  closeConfirmTitle: string;
  closeConfirmBody: string;
  closeConfirmKeep: string;
  closeConfirmExit: string;
  unsupportedNote: string;
  bsodDisclaimer: string;
}

export const STRINGS: Record<LocaleCode, StringCatalog> = {
  en: {
    appTitle: "PulseRust",
    tagline: "Portable, on-demand Windows observability & incident diagnostics",
    navOverview: "Overview",
    navSession: "Live / Recording",
    navHistorical: "Historical Scan",
    navIncidents: "Incidents",
    navDatasets: "Datasets (Offline)",
    navStorage: "Storage & Offload",
    navSettings: "Settings & About",
    stateIdle: "IDLE",
    stateActive: "ACTIVE",
    stateStopping: "STOPPING",
    stateFinalizing: "FINALIZING",
    btnStartSession: "Start Bounded Session",
    btnStopJob: "Stop Job",
    btnDiscoverHardware: "Discover Hardware (Explicit)",
    btnStartHistorical: "Run Historical Scan",
    btnRefreshStorage: "Refresh Storage",
    btnRunMaintenance: "Run Local Maintenance",
    btnImportArchive: "Import Evidence ZIP",
    btnExport: "Export Dataset",
    btnOffload: "Emergency External Offload",
    btnPromote: "Promote to Protected Archive",
    btnDelete: "Delete (Confirmed)",
    btnRecover: "Recover Incomplete Dataset",
    btnAnalyze: "Run Offline Analysis",
    btnSaveSettings: "Save Settings",
    btnResetSettings: "Reset Preferences",
    btnBackup: "Backup Catalog",
    btnRestore: "Restore Catalog",
    btnExportDiagLog: "Export Redacted Diagnostic Log",
    idleBanner: "Idle — zero hardware, Event Log, or dump polling active.",
    noBackgroundNotice: "Portable local-first: no background service, no tray, no autostart, no network egress.",
    closeConfirmTitle: "Active Job Running — Confirm Exit",
    closeConfirmBody:
      "Closing PulseRust will immediately cancel active acquisition, drain pre-deadline buffers (max 5s), and exit all app-owned workers. Cancel to return to your session with its original deadline intact.",
    closeConfirmKeep: "Keep Session Running",
    closeConfirmExit: "Stop & Exit PulseRust",
    unsupportedNote: "Unsupported / unavailable metrics are shown distinctly from 0 — no values are fabricated.",
    bsodDisclaimer:
      "Absence of a crash dump does not prove no BSOD occurred. EventLog 6008 / Kernel-Power 41 indicate unclean shutdown, not a confirmed root cause.",
  },
  id: {
    appTitle: "PulseRust",
    tagline: "Observabilitas & diagnostik insiden Windows portabel sesuai permintaan",
    navOverview: "Ringkasan",
    navSession: "Live / Perekaman",
    navHistorical: "Pemindaian Historis",
    navIncidents: "Insiden",
    navDatasets: "Dataset (Offline)",
    navStorage: "Penyimpanan & Offload",
    navSettings: "Pengaturan & Tentang",
    stateIdle: "DIAM",
    stateActive: "AKTIF",
    stateStopping: "MENGHENTIKAN",
    stateFinalizing: "FINALISASI",
    btnStartSession: "Mulai Sesi Terbatas",
    btnStopJob: "Hentikan Tugas",
    btnDiscoverHardware: "Temukan Perangkat Keras",
    btnStartHistorical: "Jalankan Scan Historis",
    btnRefreshStorage: "Segarkan Penyimpanan",
    btnRunMaintenance: "Jalankan Pemeliharaan Lokal",
    btnImportArchive: "Impor Arsip ZIP",
    btnExport: "Ekspor Dataset",
    btnOffload: "Offload Darurat Eksternal",
    btnPromote: "Promosikan ke Arsip Terlindungi",
    btnDelete: "Hapus (Konfirmasi)",
    btnRecover: "Pulihkan Dataset Terputus",
    btnAnalyze: "Analisis Offline",
    btnSaveSettings: "Simpan Pengaturan",
    btnResetSettings: "Reset Preferensi",
    btnBackup: "Cadangkan Katalog",
    btnRestore: "Pulihkan Katalog",
    btnExportDiagLog: "Ekspor Log Diagnostik Tersamar",
    idleBanner: "Diam — tidak ada pembacaan hardware, Event Log, atau dump yang berjalan.",
    noBackgroundNotice: "Portabel lokal: tanpa service latar belakang, tanpa tray, tanpa autostart, tanpa lalu lintas jaringan.",
    closeConfirmTitle: "Tugas Aktif Berjalan — Konfirmasi Keluar",
    closeConfirmBody:
      "Menutup PulseRust akan membatalkan akuisisi aktif, menyelesaikan buffer maksimal 5 detik, dan menutup semua proses milik aplikasi. Pilih Batal untuk mempertahankan sesi dengan tenggat asli.",
    closeConfirmKeep: "Pertahankan Sesi",
    closeConfirmExit: "Hentikan & Keluar",
    unsupportedNote: "Sensor tidak didukung/tidak tersedia ditampilkan terpisah dari angka 0 — tanpa nilai buatan.",
    bsodDisclaimer:
      "Tidak adanya file dump bukan bukti tidak terjadi BSOD. EventLog 6008 / Kernel-Power 41 menandakan shutdown tidak bersih, bukan penyebab pasti.",
  },
};
