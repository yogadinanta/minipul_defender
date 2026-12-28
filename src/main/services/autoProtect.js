'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const storage = require('./storage');
const quarantine = require('./quarantine');
const systemStatus = require('./systemStatus');
const defenderEngine = require('./defenderEngine');
const trojanAudit = require('./trojanAudit');
const { runPowerShell, runPowerShellJson, toArray } = require('./psRunner');

const APP_ROOT = path.resolve(__dirname, '..', '..', '..');
const MALICIOUS_FOLDER_REGEX = /(keygen|key[-_ ]?gen|crack|cracked|patcher|activator|kmspico|kmsauto|ravartar|posilod|stealer|njrat|asyncrat|minipul[-_ ]?test[-_ ]?folder)/i;
const MAX_FOLDER_ENTRIES = 50;

function normWin(p) {
  return path.resolve(String(p || '')).toLowerCase().replace(/\\+$/, '');
}

function isSameOrInside(target, base) {
  const t = normWin(target);
  const b = normWin(base);
  if (!t || !b) return false;
  return t === b || t.startsWith(`${b}\\`);
}

function isStrictlyInside(target, base) {
  const t = normWin(target);
  const b = normWin(base);
  if (!t || !b) return false;
  return t.startsWith(`${b}\\`);
}

/**
 * Penjaga keamanan ketat agar penghapusan otomatis tidak pernah menyentuh
 * folder sistem Windows, Program Files, root drive, folder pengguna utama,
 * folder aplikasi sendiri, maupun ruang karantina.
 */
function isProtectedPath(targetPath) {
  if (!targetPath || typeof targetPath !== 'string') return true;
  const resolved = path.resolve(targetPath);
  const norm = normWin(resolved);

  // Root drive (mis. C:\, D:\)
  if (/^[a-z]:$/.test(norm) || /^[a-z]:\\$/.test(resolved.toLowerCase())) {
    return true;
  }

  // Direktori sistem (beserta seluruh isinya)
  const protectedTrees = [
    process.env.WINDIR || 'C:\\Windows',
    process.env.ProgramFiles || 'C:\\Program Files',
    process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)',
    APP_ROOT,
    quarantine.getVaultDir()
  ];
  for (const tree of protectedTrees) {
    if (tree && isSameOrInside(resolved, tree)) return true;
  }

  // Folder akar penting (dirinya sendiri tidak boleh dihapus, isinya tetap boleh dipindai)
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const protectedExact = [
    'C:\\ProgramData',
    'C:\\Users',
    'C:\\Users\\Public',
    home,
    path.join(home, 'Downloads'),
    path.join(home, 'Desktop'),
    path.join(home, 'Documents'),
    path.join(home, 'Pictures'),
    path.join(home, 'Videos'),
    path.join(home, 'Music'),
    path.join(home, 'OneDrive'),
    path.join(home, 'AppData'),
    localAppData,
    appData,
    path.join(localAppData, 'Temp'),
    os.tmpdir()
  ];

  for (const exact of protectedExact) {
    if (exact && norm === normWin(exact)) return true;
  }

  return false;
}

function countEntriesCapped(dirPath, cap) {
  let count = 0;
  const stack = [dirPath];
  while (stack.length > 0) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      return cap + 1;
    }
    for (const entry of entries) {
      count += 1;
      if (count > cap) return count;
      if (entry.isDirectory()) {
        stack.push(path.join(current, entry.name));
      }
    }
  }
  return count;
}

/**
 * Mengembalikan folder induk yang aman dihapus apabila file ancaman berada
 * di dalam subfolder khusus malware/crack/keygen pada area rawan.
 */
function findRemovableMaliciousFolder(filePath) {
  if (!filePath || typeof filePath !== 'string') return null;
  const resolvedFile = path.resolve(filePath);
  const parentDir = path.dirname(resolvedFile);

  if (isProtectedPath(parentDir)) return null;

  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const allowedRoots = [
    path.join(home, 'Downloads'),
    path.join(home, 'Desktop'),
    os.tmpdir(),
    path.join(localAppData, 'Temp'),
    'C:\\Users\\Public'
  ];

  const isInsideAllowed = allowedRoots.some((root) => root && isStrictlyInside(parentDir, root));
  if (!isInsideAllowed) return null;

  const folderName = path.basename(parentDir);
  if (!MALICIOUS_FOLDER_REGEX.test(folderName)) return null;

  if (!fs.existsSync(parentDir)) return null;
  const entryCount = countEntriesCapped(parentDir, MAX_FOLDER_ENTRIES);
  if (entryCount > MAX_FOLDER_ENTRIES) return null;

  return parentDir;
}

async function stopProcessesLockingExecutable(filePath) {
  const normTarget = normWin(filePath);
  const res = await runPowerShellJson(
    `Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress`,
    { timeoutMs: 8000 }
  );
  const procs = toArray(res.data);
  const killed = [];
  for (const p of procs) {
    if (p.ExecutablePath && normWin(p.ExecutablePath) === normTarget) {
      const pid = Number(p.ProcessId);
      if (Number.isInteger(pid) && pid > 4 && pid !== process.pid) {
        const k = await trojanAudit.terminateProcess(pid);
        if (k.ok) killed.push(pid);
      }
    }
  }
  return killed;
}

/**
 * Membersihkan 1 ancaman file (atau folder malware induknya) secara otomatis.
 */
async function cleanThreatAutomatically(threat, options = {}) {
  const filePath = threat && threat.filePath;
  if (!filePath || typeof filePath !== 'string') {
    return { ok: false, error: 'Path ancaman tidak valid.' };
  }

  const resolved = path.resolve(filePath);
  if (isProtectedPath(resolved)) {
    return { ok: false, blocked: true, error: 'Path sistem dilindungi dan tidak boleh dihapus otomatis.' };
  }

  const cfg = storage.getConfig();
  const action = options.action || cfg.autoCleanAction || 'delete';
  const cleanFolders = options.cleanFolders !== undefined ? Boolean(options.cleanFolders) : Boolean(cfg.autoCleanFolders);
  const sourceLabel = options.sourceLabel || 'Auto-Clean';

  if (action === 'quarantine') {
    if (!fs.existsSync(resolved)) {
      return { ok: true, mode: 'already_gone', removedPath: resolved };
    }
    const qRes = quarantine.quarantineFile(resolved, {
      threatName: threat.threatName || 'Ancaman Terdeteksi',
      severity: threat.severity || 'Tinggi',
      reason: `${sourceLabel}: ${threat.reason || 'Dikarantina otomatis'}`
    });
    if (qRes.ok) {
      storage.incrementAutoCleaned(1);
      storage.addHistory({
        type: 'autoclean',
        severity: threat.severity || 'Tinggi',
        title: `${sourceLabel} (Karantina): ${qRes.entry.fileName}`,
        detail: `${qRes.entry.threatName} dipindahkan ke ruang karantina terenkripsi.`,
        targetPath: resolved
      });
      return { ok: true, mode: 'quarantined', removedPath: resolved, entry: qRes.entry };
    }
    return { ok: false, error: qRes.error };
  }

  // Mode 'delete': cek dulu apakah berada di dalam folder malware khusus
  if (cleanFolders) {
    const malFolder = findRemovableMaliciousFolder(resolved);
    if (malFolder && !isProtectedPath(malFolder)) {
      try {
        if (fs.existsSync(resolved)) {
          await stopProcessesLockingExecutable(resolved);
        }
        fs.rmSync(malFolder, { recursive: true, force: true });
        storage.incrementAutoCleaned(1);
        storage.addHistory({
          type: 'autoclean',
          severity: threat.severity || 'Tinggi',
          title: `${sourceLabel} (Folder Dihapus): ${path.basename(malFolder)}`,
          detail: `Folder malware berisi ${threat.threatName || path.basename(resolved)} telah dihapus permanen.`,
          targetPath: malFolder
        });
        return { ok: true, mode: 'deleted_folder', removedPath: malFolder };
      } catch (err) {
        // Fallback ke hapus file tunggal jika folder gagal dihapus penuh
      }
    }
  }

  if (!fs.existsSync(resolved)) {
    return { ok: true, mode: 'already_gone', removedPath: resolved };
  }

  const tryUnlink = () => {
    fs.unlinkSync(resolved);
  };

  try {
    tryUnlink();
  } catch (err) {
    if (err.code === 'EBUSY' || err.code === 'EPERM' || err.code === 'EACCES') {
      const killed = await stopProcessesLockingExecutable(resolved);
      if (killed.length > 0) {
        await new Promise((r) => setTimeout(r, 250));
      }
      try {
        tryUnlink();
      } catch (retryErr) {
        return {
          ok: false,
          needsAdmin: retryErr.code === 'EPERM' || retryErr.code === 'EACCES',
          error: `File terkunci atau butuh hak Administrator: ${retryErr.message}`
        };
      }
    } else {
      return { ok: false, error: `Gagal menghapus file: ${err.message}` };
    }
  }

  storage.incrementAutoCleaned(1);
  storage.addHistory({
    type: 'autoclean',
    severity: threat.severity || 'Tinggi',
    title: `${sourceLabel} (Dihapus): ${path.basename(resolved)}`,
    detail: `${threat.threatName || 'Ancaman'} berhasil dihapus otomatis.`,
    targetPath: resolved
  });

  return { ok: true, mode: 'deleted_file', removedPath: resolved };
}

class AutoProtect {
  constructor({ scanner, onProgress, onComplete, onNotification }) {
    this.scanner = scanner;
    this.onProgress = onProgress || (() => {});
    this.onComplete = onComplete || (() => {});
    this.onNotification = onNotification || (() => {});
    this.isRunning = false;
    this.schedulerTimer = null;
  }

  getStatus() {
    const cfg = storage.getConfig();
    return {
      isRunning: this.isRunning,
      autoCleanEnabled: Boolean(cfg.autoCleanEnabled),
      autoCleanAction: cfg.autoCleanAction || 'delete',
      autoCleanFolders: Boolean(cfg.autoCleanFolders),
      scheduledAutoCleanMinutes: Number(cfg.scheduledAutoCleanMinutes) || 0,
      totalAutoCleaned: Number(cfg.totalAutoCleaned) || 0,
      lastAutoSecure: cfg.lastAutoSecure || null
    };
  }

  async runAutoSecure({ trigger = 'manual', onProgress } = {}) {
    if (this.isRunning || (this.scanner && this.scanner.isScanning)) {
      return { ok: false, busy: true, error: 'Pemindaian atau pengamanan otomatis sedang berjalan.' };
    }

    this.isRunning = true;
    const startedAt = Date.now();
    const emit = (payload) => {
      if (typeof onProgress === 'function') onProgress(payload);
      this.onProgress(payload);
    };

    const summary = {
      ok: true,
      trigger,
      startedAt: new Date(startedAt).toISOString(),
      completedAt: null,
      elapsedMs: 0,
      scannedCount: 0,
      threatsDetected: 0,
      filesDeleted: 0,
      foldersDeleted: 0,
      quarantined: 0,
      processesKilled: 0,
      exclusionsRemoved: 0,
      startupRemoved: 0,
      tasksCleaned: 0,
      defenderRemediated: false,
      realtimeRestored: false,
      needsAdminForSome: false,
      warnings: [],
      cleanedItems: []
    };

    try {
      const cfg = storage.getConfig();
      const totalSteps = 5;

      // Tahap 1: Memindai ancaman (Dual-Engine)
      emit({
        step: 1,
        totalSteps,
        label: 'Memindai ancaman sistem...',
        detail: 'Menjalankan pemindaian cepat Minipul Engine & Windows Defender.'
      });

      const scanRes = await this.scanner.startScan({ type: 'quick' });
      const threats = (scanRes && scanRes.threats) || [];
      summary.scannedCount = (scanRes && scanRes.scannedCount) || 0;
      summary.threatsDetected = threats.length;

      // Tahap 2: Menghentikan proses kritis berbahaya
      emit({
        step: 2,
        totalSteps,
        label: 'Memeriksa & menghentikan proses berbahaya...',
        detail: 'Hanya proses berisiko Kritis yang dihentikan otomatis.'
      });

      const procs = await trojanAudit.auditSuspiciousProcesses();
      const criticalProcs = procs.filter((p) => p.suspicious && p.severity === 'Kritis');
      for (const proc of criticalProcs) {
        const res = await trojanAudit.terminateProcess(proc.pid);
        if (res.ok) {
          summary.processesKilled += 1;
          summary.cleanedItems.push({ kind: 'process', name: `${proc.name} (PID ${proc.pid})` });
        } else {
          if (res.needsAdmin) summary.needsAdminForSome = true;
          summary.warnings.push(`Proses ${proc.name}: ${res.error}`);
        }
      }

      // Tahap 3: Menghapus / mengkarantina file & folder berbahaya
      emit({
        step: 3,
        totalSteps,
        label: cfg.autoCleanAction === 'quarantine'
          ? 'Mengkarantina file berbahaya...'
          : 'Menghapus file & folder berbahaya...',
        detail: `${threats.length} temuan diproses secara otomatis.`
      });

      const cleanableThreats = threats.filter(
        (t) => t.source !== 'Windows Defender' || (t.fileExistsOnDisk && t.filePath)
      );
      const seenFolders = new Set();
      for (const threat of cleanableThreats) {
        // Lewati jika folder induknya sudah dihapus pada iterasi sebelumnya
        const parentNorm = normWin(path.dirname(threat.filePath || ''));
        if (seenFolders.has(parentNorm)) continue;

        const cleanRes = await cleanThreatAutomatically(threat, {
          action: cfg.autoCleanAction || 'delete',
          cleanFolders: cfg.autoCleanFolders,
          sourceLabel: trigger === 'scheduled' ? 'Auto-Clean Terjadwal' : 'Auto-Secure'
        });

        if (cleanRes.ok) {
          if (cleanRes.mode === 'deleted_folder') {
            summary.foldersDeleted += 1;
            seenFolders.add(normWin(cleanRes.removedPath));
            summary.cleanedItems.push({ kind: 'folder', name: cleanRes.removedPath });
          } else if (cleanRes.mode === 'deleted_file') {
            summary.filesDeleted += 1;
            summary.cleanedItems.push({ kind: 'file', name: cleanRes.removedPath });
          } else if (cleanRes.mode === 'quarantined') {
            summary.quarantined += 1;
            summary.cleanedItems.push({ kind: 'quarantine', name: cleanRes.removedPath });
          }
        } else {
          if (cleanRes.needsAdmin) summary.needsAdminForSome = true;
          if (!cleanRes.blocked) {
            summary.warnings.push(`${threat.fileName}: ${cleanRes.error}`);
          }
        }
      }

      // Bersihkan ancaman aktif Windows Defender jika Defender aktif
      const hasActiveDefender = threats.some((t) => t.source === 'Windows Defender' && t.isActive);
      if (hasActiveDefender) {
        const rem = await defenderEngine.remediateDefenderThreats();
        if (rem.ok) {
          summary.defenderRemediated = true;
        } else {
          if (rem.needsAdmin) summary.needsAdminForSome = true;
          summary.warnings.push(rem.message);
        }
      }

      // Tahap 4: Membersihkan persistensi trojan kritis (Exclusion, Startup, Tasks)
      emit({
        step: 4,
        totalSteps,
        label: 'Membersihkan persistensi trojan kritis...',
        detail: 'Memeriksa Exclusion Defender, Startup Registry, dan Tugas Terjadwal.'
      });

      const [exclusions, startups, tasks] = await Promise.all([
        trojanAudit.auditDefenderExclusions(),
        trojanAudit.auditStartupItems(),
        trojanAudit.auditScheduledTasks()
      ]);

      for (const ex of exclusions.filter((i) => i.suspicious && i.severity === 'Kritis')) {
        const r = await trojanAudit.removeDefenderExclusion(ex.category, ex.value);
        if (r.ok) {
          summary.exclusionsRemoved += 1;
          summary.cleanedItems.push({ kind: 'exclusion', name: `${ex.category}: ${ex.value}` });
        } else {
          if (r.needsAdmin) summary.needsAdminForSome = true;
          summary.warnings.push(`Exclusion ${ex.value}: ${r.error}`);
        }
      }

      for (const su of startups.filter((i) => i.suspicious && i.severity === 'Kritis')) {
        const r = await trojanAudit.removeStartupItem(su);
        if (r.ok) {
          summary.startupRemoved += 1;
          summary.cleanedItems.push({ kind: 'startup', name: su.name });
        } else {
          if (r.needsAdmin) summary.needsAdminForSome = true;
          summary.warnings.push(`Startup ${su.name}: ${r.error}`);
        }
      }

      for (const tk of tasks.filter((i) => i.suspicious && i.severity === 'Kritis')) {
        const r = await trojanAudit.manageScheduledTask(tk.taskPath, tk.taskName, 'delete');
        if (r.ok) {
          summary.tasksCleaned += 1;
          summary.cleanedItems.push({ kind: 'task', name: tk.taskName });
        } else {
          if (r.needsAdmin) summary.needsAdminForSome = true;
          summary.warnings.push(`Tugas ${tk.taskName}: ${r.error}`);
        }
      }

      // Tahap 5: Mengamankan proteksi inti sistem (nyalakan kembali real-time Defender jika mati)
      emit({
        step: 5,
        totalSteps,
        label: 'Mengamankan proteksi real-time sistem...',
        detail: 'Memverifikasi status Windows Defender & keamanan inti.'
      });

      const sys = await systemStatus.getSystemStatus();
      if (sys.defender.isActive && !sys.defender.realTimeProtectionEnabled && sys.isAdmin) {
        const enableRes = await runPowerShell(
          'try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop; Write-Output "RESTORED" } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }',
          { timeoutMs: 12000 }
        );
        if (enableRes.ok && enableRes.stdout.includes('RESTORED')) {
          summary.realtimeRestored = true;
        }
      } else if (sys.defender.isActive && !sys.defender.realTimeProtectionEnabled && !sys.isAdmin) {
        summary.needsAdminForSome = true;
      }

      const elapsedMs = Date.now() - startedAt;
      summary.elapsedMs = elapsedMs;
      summary.completedAt = new Date().toISOString();

      const totalFixed =
        summary.filesDeleted +
        summary.foldersDeleted +
        summary.quarantined +
        summary.processesKilled +
        summary.exclusionsRemoved +
        summary.startupRemoved +
        summary.tasksCleaned +
        (summary.defenderRemediated ? 1 : 0);

      storage.updateConfig({ lastAutoSecure: summary });
      storage.addHistory({
        type: 'autoclean',
        severity: totalFixed > 0 ? 'Aman' : 'Info',
        title: trigger === 'scheduled' ? 'Auto-Clean Terjadwal selesai' : 'Pengamanan Otomatis selesai',
        detail: `${summary.scannedCount.toLocaleString('id-ID')} file dipindai • ${summary.filesDeleted} file dihapus, ${summary.foldersDeleted} folder dihapus, ${summary.quarantined} dikarantina, ${summary.processesKilled} proses dihentikan, ${summary.exclusionsRemoved + summary.startupRemoved + summary.tasksCleaned} persistensi dibersihkan.`
      });

      if (trigger === 'manual' || totalFixed > 0) {
        this.onNotification({
          title: totalFixed > 0
            ? `Laptop Diamankan (${totalFixed} dibersihkan)`
            : 'Laptop Aman — Tidak Ada Ancaman',
          body: totalFixed > 0
            ? `${summary.filesDeleted} file, ${summary.foldersDeleted} folder, ${summary.processesKilled} proses, dan ${summary.exclusionsRemoved + summary.startupRemoved + summary.tasksCleaned} persistensi berbahaya telah dibersihkan.`
            : `${summary.scannedCount.toLocaleString('id-ID')} file telah diperiksa dan sistem dalam kondisi bersih.`
        });
      }

      this.onComplete(summary);
      return summary;
    } catch (err) {
      const failSummary = {
        ...summary,
        ok: false,
        error: `Gagal menjalankan pengamanan otomatis: ${err.message}`,
        elapsedMs: Date.now() - startedAt,
        completedAt: new Date().toISOString()
      };
      this.onComplete(failSummary);
      return failSummary;
    } finally {
      this.isRunning = false;
    }
  }

  startScheduler() {
    this.stopScheduler();
    const cfg = storage.getConfig();
    const minutes = Number(cfg.scheduledAutoCleanMinutes) || 0;
    if (minutes <= 0 || !cfg.autoCleanEnabled) return;

    const intervalMs = minutes * 60 * 1000;
    this.schedulerTimer = setInterval(() => {
      const current = storage.getConfig();
      if (!current.autoCleanEnabled) return;
      this.runAutoSecure({ trigger: 'scheduled' }).catch(() => {});
    }, intervalMs);
  }

  stopScheduler() {
    if (this.schedulerTimer) {
      clearInterval(this.schedulerTimer);
      this.schedulerTimer = null;
    }
  }

  restartScheduler() {
    this.startScheduler();
  }
}

module.exports = {
  isProtectedPath,
  findRemovableMaliciousFolder,
  cleanThreatAutomatically,
  AutoProtect
};
