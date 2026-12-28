'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { app, BrowserWindow, Tray, Menu, Notification, dialog, ipcMain, nativeImage } = require('electron');

const signatures = require('./data/signatures.json');
const storage = require('./services/storage');
const systemStatus = require('./services/systemStatus');
const defenderEngine = require('./services/defenderEngine');
const quarantine = require('./services/quarantine');
const { MinipulScanner } = require('./services/minipulScanner');
const trojanAudit = require('./services/trojanAudit');
const { FolderGuard } = require('./services/folderGuard');
const { AutoProtect } = require('./services/autoProtect');

const APP_TITLE = 'Minipul Defender';
const ICON_PATH = path.join(__dirname, '..', '..', 'assets', 'icon.png');
const TRAY_ICON_PATH = path.join(__dirname, '..', '..', 'assets', 'tray-icon.png');

let mainWindow = null;
let tray = null;
let shownTrayNotice = false;
app.isQuiting = false;

const scanner = new MinipulScanner();
const autoProtect = new AutoProtect({
  scanner,
  onProgress: (progress) => sendToRenderer('autoprotect:progress', progress),
  onComplete: (summary) => sendToRenderer('autoprotect:complete', summary),
  onNotification: ({ title, body }) => showNotification(title, body)
});
const folderGuard = new FolderGuard({
  onEvent: (event) => {
    sendToRenderer('guard:event', event);
  },
  onThreatNotification: ({ title, body }) => {
    showNotification(title, body);
  }
});

function sendToRenderer(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function showNotification(title, body) {
  try {
    if (Notification.isSupported()) {
      new Notification({
        title,
        body,
        icon: ICON_PATH
      }).show();
    }
  } catch {
    // Abaikan jika notifikasi dibatasi OS
  }
}

function ensureMainWindowVisible() {
  if (!mainWindow || mainWindow.isDestroyed()) {
    createWindow();
    return;
  }
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 780,
    minWidth: 960,
    minHeight: 640,
    title: APP_TITLE,
    backgroundColor: '#0b1220',
    icon: ICON_PATH,
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false
    }
  });

  mainWindow.setMenuBarVisibility(false);
  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });

  mainWindow.on('close', (event) => {
    if (!app.isQuiting) {
      event.preventDefault();
      mainWindow.hide();
      if (!shownTrayNotice) {
        shownTrayNotice = true;
        showNotification(
          APP_TITLE,
          'Minipul Defender tetap aktif melindungi sistem dari System Tray.'
        );
      }
    }
  });
}

function updateTrayMenu() {
  if (!tray) return;
  const gStatus = folderGuard.getStatus();
  const menu = Menu.buildFromTemplate([
    {
      label: 'Buka Minipul Defender',
      click: () => ensureMainWindowVisible()
    },
    {
      label: 'Amankan & Bersihkan Otomatis',
      click: () => {
        ensureMainWindowVisible();
        sendToRenderer('app:quickAction', { action: 'autoSecure' });
      }
    },
    {
      label: 'Mulai Scan Cepat',
      click: () => {
        ensureMainWindowVisible();
        sendToRenderer('app:quickAction', { action: 'quickScan' });
      }
    },
    { type: 'separator' },
    {
      label: `Folder Guard: ${gStatus.isActive ? 'Aktif' : 'Nonaktif'}`,
      enabled: false
    },
    {
      label: gStatus.isActive ? 'Nonaktifkan Folder Guard' : 'Aktifkan Folder Guard',
      click: () => {
        const next = !storage.getConfig().folderGuardEnabled;
        storage.updateConfig({ folderGuardEnabled: next });
        folderGuard.restart();
        updateTrayMenu();
        sendToRenderer('guard:event', {
          kind: 'info',
          title: next ? 'Folder Guard Diaktifkan' : 'Folder Guard Dinonaktifkan',
          detail: 'Status diubah melalui menu System Tray.',
          timestamp: new Date().toISOString()
        });
      }
    },
    { type: 'separator' },
    {
      label: 'Keluar',
      click: () => {
        app.isQuiting = true;
        folderGuard.stop();
        app.quit();
      }
    }
  ]);
  tray.setContextMenu(menu);
}

function createTray() {
  try {
    const icon = nativeImage.createFromPath(TRAY_ICON_PATH);
    tray = new Tray(icon.isEmpty() ? ICON_PATH : icon);
    tray.setToolTip('Minipul Defender — Proteksi Aktif');
    tray.on('double-click', () => ensureMainWindowVisible());
    updateTrayMenu();
  } catch {
    // Jika environment tidak mendukung tray
  }
}

function registerIpcHandlers() {
  // Sistem
  ipcMain.handle('system:status', async () => systemStatus.getSystemStatus());
  ipcMain.handle('system:openSecurity', async () => systemStatus.openWindowsSecurity());
  ipcMain.handle('system:relaunchAdmin', async () => {
    // Lepas single-instance lock terlebih dahulu agar proses Admin yang baru
    // tidak kalah lock lalu langsung menutup diri.
    app.releaseSingleInstanceLock();
    const res = await systemStatus.relaunchAsAdmin(app);
    if (res.ok) {
      app.isQuiting = true;
      autoProtect.stopScheduler();
      folderGuard.stop();
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.hide();
      }
      if (tray) {
        try { tray.destroy(); } catch {}
        tray = null;
      }
      setTimeout(() => app.exit(0), 500);
    } else {
      // Ambil kembali lock bila pengguna membatalkan dialog UAC
      app.requestSingleInstanceLock();
    }
    return res;
  });

  // Proteksi & Pembersihan Otomatis
  ipcMain.handle('autoprotect:run', async () => autoProtect.runAutoSecure({ trigger: 'manual' }));
  ipcMain.handle('autoprotect:status', async () => autoProtect.getStatus());

  // Pemindaian
  ipcMain.handle('scan:start', async (_event, options = {}) => {
    const result = await scanner.startScan({
      type: options.type || 'quick',
      targetPath: options.targetPath || null,
      onProgress: (progress) => sendToRenderer('scan:progress', progress),
      onThreat: (threat) => sendToRenderer('scan:threat', threat)
    });
    sendToRenderer('scan:complete', result);
    if (result.ok && !result.cancelled && result.threatsFound > 0) {
      showNotification(
        `Ditemukan ${result.threatsFound} Ancaman`,
        'Buka Minipul Defender untuk mengkarantina atau menghapus ancaman tersebut.'
      );
    }
    return result;
  });

  ipcMain.handle('scan:cancel', async () => scanner.cancelScan());

  ipcMain.handle('scan:pickFolder', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Pilih Folder atau Drive USB untuk Dipindai',
      properties: ['openDirectory']
    });
    if (res.canceled || !res.filePaths.length) return null;
    return res.filePaths[0];
  });

  ipcMain.handle('scan:pickFile', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Pilih File untuk Dipindai',
      properties: ['openFile']
    });
    if (res.canceled || !res.filePaths.length) return null;
    return res.filePaths[0];
  });

  ipcMain.handle('scan:createSafeTest', async () => {
    try {
      const downloadsDir = path.join(os.homedir(), 'Downloads');
      const targetDir = fs.existsSync(downloadsDir) ? downloadsDir : os.tmpdir();
      const testPath = path.join(targetDir, 'minipul-test-aman.txt');
      const content = [
        'FILE UJI DETEKSI AMAN MINIPUL DEFENDER',
        'File ini 100% aman dan tidak berbahaya.',
        `Marker: ${signatures.safeTestMarker}`,
        `Dibuat pada: ${new Date().toISOString()}`
      ].join('\r\n');
      fs.writeFileSync(testPath, content, 'utf8');
      storage.addHistory({
        type: 'system',
        severity: 'Info',
        title: 'File uji deteksi aman dibuat',
        detail: testPath,
        targetPath: testPath
      });
      return { ok: true, filePath: testPath };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  });

  // Windows Defender Engine
  ipcMain.handle('defender:threats', async () => defenderEngine.getDefenderThreats());
  ipcMain.handle('defender:update', async () => {
    const res = await defenderEngine.updateSignatures();
    storage.addHistory({
      type: 'update',
      severity: res.ok ? 'Aman' : 'Sedang',
      title: 'Pembaruan definisi virus',
      detail: res.message
    });
    return res;
  });
  ipcMain.handle('defender:remediate', async () => {
    const res = await defenderEngine.remediateDefenderThreats();
    storage.addHistory({
      type: 'threat',
      severity: res.ok ? 'Aman' : 'Tinggi',
      title: 'Tindakan pembersihan Windows Defender',
      detail: res.message
    });
    return res;
  });

  // Aksi Ancaman
  ipcMain.handle('threat:quarantine', async (_event, payload = {}) => {
    const res = quarantine.quarantineFile(payload.filePath, {
      threatName: payload.threatName,
      severity: payload.severity,
      reason: payload.reason
    });
    if (res.ok) {
      storage.addHistory({
        type: 'quarantine',
        severity: payload.severity || 'Tinggi',
        title: `Dikarantina: ${res.entry.fileName}`,
        detail: res.entry.threatName,
        targetPath: res.entry.originalPath
      });
    }
    return res;
  });

  ipcMain.handle('threat:delete', async (_event, filePath) => {
    try {
      if (!filePath || !fs.existsSync(filePath)) {
        return { ok: false, error: 'File tidak ditemukan atau sudah dihapus.' };
      }
      fs.unlinkSync(filePath);
      storage.addHistory({
        type: 'threat',
        severity: 'Info',
        title: `File dihapus permanen: ${path.basename(filePath)}`,
        detail: filePath,
        targetPath: filePath
      });
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        error: `Gagal menghapus file: ${err.message}. Hentikan proses yang memakainya atau jalankan sebagai Administrator.`
      };
    }
  });

  ipcMain.handle('threat:whitelist', async (_event, payload = {}) => {
    const res = storage.addWhitelist({
      targetPath: payload.filePath,
      hash: payload.sha256,
      reason: payload.reason || 'Diabaikan pengguna dari hasil pemindaian'
    });
    storage.addHistory({
      type: 'system',
      severity: 'Info',
      title: 'Ditambahkan ke pengecualian',
      detail: payload.filePath || payload.sha256 || '',
      targetPath: payload.filePath || null
    });
    return { ok: true, config: res.config };
  });

  // Audit Trojan
  ipcMain.handle('audit:run', async () => {
    const res = await trojanAudit.runFullAudit();
    storage.addHistory({
      type: 'audit',
      severity: res.summary.totalSuspicious > 0 ? 'Tinggi' : 'Aman',
      title: 'Audit Persistensi Trojan selesai',
      detail: `${res.summary.totalSuspicious} temuan mencurigakan (Exclusions: ${res.summary.exclusionsSuspicious}, Startup: ${res.summary.startupSuspicious}, Tasks: ${res.summary.tasksSuspicious}, Proses: ${res.summary.processesSuspicious}).`
    });
    return res;
  });

  ipcMain.handle('audit:removeExclusion', async (_event, { category, value }) => {
    const res = await trojanAudit.removeDefenderExclusion(category, value);
    if (res.ok) {
      storage.addHistory({ type: 'audit', severity: 'Aman', title: 'Exclusion dihapus', detail: `${category}: ${value}` });
    }
    return res;
  });

  ipcMain.handle('audit:removeStartup', async (_event, item) => {
    const res = await trojanAudit.removeStartupItem(item);
    if (res.ok) {
      storage.addHistory({ type: 'audit', severity: 'Aman', title: 'Item startup dihapus', detail: item.name });
    }
    return res;
  });

  ipcMain.handle('audit:manageTask', async (_event, { taskPath, taskName, action }) => {
    const res = await trojanAudit.manageScheduledTask(taskPath, taskName, action);
    if (res.ok) {
      storage.addHistory({ type: 'audit', severity: 'Aman', title: `Tugas ${action === 'disable' ? 'dinonaktifkan' : 'dihapus'}`, detail: taskName });
    }
    return res;
  });

  ipcMain.handle('audit:killProcess', async (_event, pid) => {
    const res = await trojanAudit.terminateProcess(pid);
    if (res.ok) {
      storage.addHistory({ type: 'audit', severity: 'Aman', title: 'Proses dihentikan', detail: `PID ${pid}` });
    }
    return res;
  });

  // Karantina
  ipcMain.handle('quarantine:list', async () => quarantine.listQuarantine());
  ipcMain.handle('quarantine:restore', async (_event, id) => {
    const res = quarantine.restoreFile(id);
    if (res.ok) {
      storage.addHistory({
        type: 'quarantine',
        severity: 'Info',
        title: `File dipulihkan: ${res.entry.fileName}`,
        detail: res.restoredPath,
        targetPath: res.restoredPath
      });
    }
    return res;
  });
  ipcMain.handle('quarantine:delete', async (_event, id) => {
    const res = quarantine.deleteQuarantined(id);
    if (res.ok) {
      storage.addHistory({
        type: 'quarantine',
        severity: 'Info',
        title: `File karantina dihapus permanen: ${res.entry.fileName}`,
        detail: res.entry.originalPath
      });
    }
    return res;
  });

  // Folder Guard
  ipcMain.handle('guard:status', async () => folderGuard.getStatus());
  ipcMain.handle('guard:toggle', async (_event, patch = {}) => {
    storage.updateConfig(patch);
    const status = folderGuard.restart();
    autoProtect.restartScheduler();
    updateTrayMenu();
    return status;
  });
  ipcMain.handle('guard:addFolder', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Pilih Folder yang Ingin Dipantau Real-Time',
      properties: ['openDirectory']
    });
    if (res.canceled || !res.filePaths.length) return { canceled: true };
    const chosen = path.resolve(res.filePaths[0]);
    const cfg = storage.getConfig();
    if (!cfg.watchedFolders.some((f) => path.resolve(f).toLowerCase() === chosen.toLowerCase())) {
      cfg.watchedFolders.push(chosen);
      storage.updateConfig({ watchedFolders: cfg.watchedFolders });
      folderGuard.restart();
      updateTrayMenu();
    }
    return { canceled: false, status: folderGuard.getStatus() };
  });
  ipcMain.handle('guard:removeFolder', async (_event, folderPath) => {
    const cfg = storage.getConfig();
    const norm = path.resolve(folderPath).toLowerCase();
    const next = cfg.watchedFolders.filter((f) => path.resolve(f).toLowerCase() !== norm);
    storage.updateConfig({ watchedFolders: next });
    const status = folderGuard.restart();
    updateTrayMenu();
    return status;
  });

  // Pengaturan & Riwayat
  ipcMain.handle('settings:get', async () => {
    const cfg = storage.getConfig();
    let autoStart = false;
    try {
      autoStart = Boolean(app.getLoginItemSettings().openAtLogin);
    } catch {}
    return { config: cfg, autoStart };
  });
  ipcMain.handle('settings:update', async (_event, patch) => {
    const next = storage.updateConfig(patch);
    autoProtect.restartScheduler();
    return { ok: true, config: next };
  });
  ipcMain.handle('settings:setAutoStart', async (_event, enabled) => {
    try {
      app.setLoginItemSettings({ openAtLogin: Boolean(enabled) });
      return { ok: true, autoStart: Boolean(enabled) };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  });
  ipcMain.handle('settings:removeWhitelist', async (_event, id) => {
    const config = storage.removeWhitelist(id);
    return { ok: true, config };
  });
  ipcMain.handle('history:get', async () => storage.getHistory());
  ipcMain.handle('history:clear', async () => storage.clearHistory());
}

// Single-instance lock (dengan retry singkat saat proses baru menggantikan proses non-admin)
const isElevatedRelaunch = process.argv.includes('--elevated-relaunch');

function acquireLockSync() {
  return app.requestSingleInstanceLock();
}

function startAppInstance() {
  app.on('second-instance', () => {
    ensureMainWindowVisible();
  });

  app.whenReady().then(() => {
    app.setAppUserModelId('com.minipul.defender');
    registerIpcHandlers();
    createWindow();
    createTray();
    folderGuard.start();
    autoProtect.startScheduler();
    updateTrayMenu();
  });

  app.on('before-quit', () => {
    app.isQuiting = true;
    autoProtect.stopScheduler();
    folderGuard.stop();
  });

  app.on('window-all-closed', () => {
    // Tetap hidup di system tray kecuali pengguna memilih Keluar
  });
}

if (acquireLockSync()) {
  startAppInstance();
} else if (isElevatedRelaunch) {
  let attempts = 0;
  const maxAttempts = 10;
  const retryTimer = setInterval(() => {
    attempts += 1;
    if (acquireLockSync()) {
      clearInterval(retryTimer);
      startAppInstance();
    } else if (attempts >= maxAttempts) {
      clearInterval(retryTimer);
      app.quit();
    }
  }, 200);
} else {
  app.quit();
}
