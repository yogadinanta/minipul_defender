'use strict';

const fs = require('fs');
const path = require('path');
const signatures = require('../data/signatures.json');
const storage = require('./storage');
const { scanSingleFile } = require('./minipulScanner');
const { getVaultDir } = require('./quarantine');
const { cleanThreatAutomatically } = require('./autoProtect');
const { runPowerShellJson, toArray } = require('./psRunner');

const RISKY_EXTS = new Set(signatures.riskyExtensions.map((e) => e.toLowerCase()));

class FolderGuard {
  constructor({ onEvent, onThreatNotification }) {
    this.onEvent = onEvent || (() => {});
    this.onThreatNotification = onThreatNotification || (() => {});
    this.watchers = new Map();
    this.pendingTimers = new Map();
    this.knownUsbDrives = new Set();
    this.usbTimer = null;
    this.events = [];
    this.isActive = false;
  }

  recordEvent(ev) {
    const item = {
      timestamp: new Date().toISOString(),
      ...ev
    };
    this.events.unshift(item);
    if (this.events.length > 80) this.events.length = 80;
    this.onEvent(item);
    return item;
  }

  start() {
    this.stop();
    const cfg = storage.getConfig();
    if (!cfg.folderGuardEnabled) {
      this.isActive = false;
      return this.getStatus();
    }

    this.isActive = true;
    const vaultLower = path.resolve(getVaultDir()).toLowerCase();

    for (const dir of cfg.watchedFolders) {
      if (!dir || !fs.existsSync(dir)) continue;
      if (path.resolve(dir).toLowerCase().startsWith(vaultLower)) continue;
      try {
        const watcher = fs.watch(dir, { recursive: true }, (_eventType, filename) => {
          if (!filename) return;
          const fullPath = path.join(dir, filename.toString());
          this.scheduleFileCheck(fullPath);
        });
        watcher.on('error', () => {
          // Jangan crash jika folder dihapus atau akses ditolak
        });
        this.watchers.set(dir, watcher);
      } catch (err) {
        this.recordEvent({
          kind: 'warning',
          title: 'Gagal memantau folder',
          detail: `${dir}: ${err.message}`
        });
      }
    }

    if (cfg.usbAutoScan) {
      this.startUsbMonitor();
    }

    const modeLabel = cfg.autoCleanEnabled
      ? (cfg.autoCleanAction === 'quarantine' ? 'Auto-Karantina' : 'Auto-Hapus')
      : 'Pantau Manual';
    this.recordEvent({
      kind: 'info',
      title: 'Proteksi Real-Time Aktif',
      detail: `Memantau ${this.watchers.size} folder • Mode: ${modeLabel}.`
    });

    return this.getStatus();
  }

  stop() {
    for (const watcher of this.watchers.values()) {
      try { watcher.close(); } catch {}
    }
    this.watchers.clear();

    for (const timer of this.pendingTimers.values()) {
      clearTimeout(timer);
    }
    this.pendingTimers.clear();

    if (this.usbTimer) {
      clearInterval(this.usbTimer);
      this.usbTimer = null;
    }

    this.isActive = false;
    return this.getStatus();
  }

  restart() {
    return this.start();
  }

  scheduleFileCheck(filePath) {
    const resolved = path.resolve(filePath);
    const lower = resolved.toLowerCase();
    const vaultLower = path.resolve(getVaultDir()).toLowerCase();
    if (lower.startsWith(vaultLower)) return;
    if (lower.endsWith('.tmp') || lower.endsWith('.crdownload') || lower.endsWith('.part')) return;

    const ext = path.extname(lower);
    const base = path.basename(lower);
    const shouldCheck =
      RISKY_EXTS.has(ext) ||
      base === 'autorun.inf' ||
      base.includes('minipul-test');

    if (!shouldCheck) return;

    if (this.pendingTimers.has(lower)) {
      clearTimeout(this.pendingTimers.get(lower));
    }

    const timer = setTimeout(() => {
      this.pendingTimers.delete(lower);
      this.inspectFile(resolved).catch(() => {});
    }, 600);

    this.pendingTimers.set(lower, timer);
  }

  async inspectFile(filePath, sourceLabel = 'Folder Guard') {
    if (!fs.existsSync(filePath)) return null;
    const hit = await scanSingleFile(filePath);
    if (!hit) return null;

    const cfg = storage.getConfig();
    let cleaned = false;
    let actionMsg = 'Menunggu tindakan pengguna.';
    let cleanMode = null;

    if (cfg.autoCleanEnabled) {
      const cleanRes = await cleanThreatAutomatically(hit, {
        action: cfg.autoCleanAction || 'delete',
        cleanFolders: cfg.autoCleanFolders,
        sourceLabel
      });

      if (cleanRes.ok) {
        cleaned = true;
        cleanMode = cleanRes.mode;
        if (cleanRes.mode === 'deleted_folder') {
          actionMsg = `Folder berbahaya "${path.basename(cleanRes.removedPath)}" dihapus otomatis.`;
        } else if (cleanRes.mode === 'deleted_file') {
          actionMsg = 'File berbahaya dihapus otomatis.';
        } else if (cleanRes.mode === 'quarantined') {
          actionMsg = 'Otomatis dipindahkan ke Karantina terenkripsi.';
        } else {
          actionMsg = 'Ancaman sudah dibersihkan.';
        }
      } else {
        actionMsg = cleanRes.error || 'Gagal membersihkan otomatis.';
        storage.addHistory({
          type: 'guard',
          severity: hit.severity,
          title: `${sourceLabel}: ${hit.threatName}`,
          detail: `${hit.fileName} — ${actionMsg}`,
          targetPath: hit.filePath
        });
      }
    } else {
      storage.addHistory({
        type: 'guard',
        severity: hit.severity,
        title: `${sourceLabel}: ${hit.threatName}`,
        detail: `${hit.fileName} — ${actionMsg}`,
        targetPath: hit.filePath
      });
    }

    const event = this.recordEvent({
      kind: 'threat',
      title: cleaned ? `Dibersihkan: ${hit.threatName}` : hit.threatName,
      detail: `${hit.fileName} (${hit.severity}) — ${actionMsg}`,
      filePath: hit.filePath,
      threat: hit,
      cleaned,
      cleanMode,
      quarantined: cleanMode === 'quarantined'
    });

    this.onThreatNotification({
      title: cleaned
        ? `Ancaman Dibersihkan Otomatis (${hit.severity})`
        : `Ancaman Terdeteksi (${hit.severity})`,
      body: `${hit.fileName}: ${actionMsg}`,
      event
    });

    return hit;
  }

  async pollUsbDrives(isInitial = false) {
    const res = await runPowerShellJson(
      'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" | Select-Object -ExpandProperty DeviceID | ConvertTo-Json -Compress',
      { timeoutMs: 8000 }
    );
    const current = new Set(toArray(res.data).filter((d) => typeof d === 'string'));

    if (!isInitial) {
      for (const drive of current) {
        if (!this.knownUsbDrives.has(drive)) {
          const root = `${drive}\\`;
          this.recordEvent({
            kind: 'usb',
            title: `Flashdisk / USB terdeteksi (${drive})`,
            detail: `Memeriksa & membersihkan otomatis autorun.inf dan file berisiko di ${root}...`
          });
          await this.scanUsbRoot(root);
        }
      }
    }

    this.knownUsbDrives = current;
  }

  async scanUsbRoot(rootPath) {
    try {
      const entries = fs.readdirSync(rootPath, { withFileTypes: true });
      let checked = 0;
      let found = 0;
      for (const entry of entries) {
        if (!entry.isFile()) continue;
        const full = path.join(rootPath, entry.name);
        const ext = path.extname(entry.name).toLowerCase();
        if (RISKY_EXTS.has(ext) || entry.name.toLowerCase() === 'autorun.inf') {
          checked += 1;
          const hit = await this.inspectFile(full, `Auto-Scan USB (${rootPath})`);
          if (hit) found += 1;
        }
      }
      this.recordEvent({
        kind: found > 0 ? 'threat' : 'info',
        title: `Auto-Scan USB selesai (${rootPath})`,
        detail: `${checked} file berisiko diperiksa, ${found} ancaman ditangani.`
      });
    } catch {
      // Abaikan jika USB dilepas saat pemindaian
    }
  }

  startUsbMonitor() {
    this.pollUsbDrives(true).catch(() => {});
    this.usbTimer = setInterval(() => {
      const cfg = storage.getConfig();
      if (!cfg.folderGuardEnabled || !cfg.usbAutoScan) return;
      this.pollUsbDrives(false).catch(() => {});
    }, 5000);
  }

  getStatus() {
    const cfg = storage.getConfig();
    return {
      isActive: this.isActive,
      folderGuardEnabled: Boolean(cfg.folderGuardEnabled),
      autoCleanEnabled: Boolean(cfg.autoCleanEnabled),
      autoCleanAction: cfg.autoCleanAction || 'delete',
      autoCleanFolders: Boolean(cfg.autoCleanFolders),
      scheduledAutoCleanMinutes: Number(cfg.scheduledAutoCleanMinutes) || 0,
      autoQuarantineCritical: Boolean(cfg.autoQuarantineCritical),
      usbAutoScan: Boolean(cfg.usbAutoScan),
      totalAutoCleaned: Number(cfg.totalAutoCleaned) || 0,
      lastAutoSecure: cfg.lastAutoSecure || null,
      watchedFolders: cfg.watchedFolders || [],
      activeWatchCount: this.watchers.size,
      events: this.events
    };
  }
}

module.exports = { FolderGuard };
