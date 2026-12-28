'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const signatures = require('../data/signatures.json');
const storage = require('./storage');
const { getVaultDir } = require('./quarantine');
const { runPowerShellJson, toArray } = require('./psRunner');
const defenderEngine = require('./defenderEngine');

const APP_ROOT = path.resolve(__dirname, '..', '..', '..').toLowerCase();
const MAX_HASH_SIZE = 50 * 1024 * 1024; // 50 MB
const MAX_SCRIPT_SIZE = 512 * 1024; // 512 KB
const MAX_SAFE_TEST_SIZE = 2 * 1024 * 1024; // 2 MB

const RISKY_EXTS = new Set(signatures.riskyExtensions.map((e) => e.toLowerCase()));
const DOC_EXTS = new Set(signatures.doubleExtensionDocTypes.map((e) => e.toLowerCase()));
const SCRIPT_EXTS = new Set(signatures.scriptExtensions.map((e) => e.toLowerCase()));

const HACKTOOL_RULES = signatures.hacktoolNamePatterns.map((item) => ({
  ...item,
  regex: new RegExp(item.pattern, 'i')
}));

const SCRIPT_RULES = signatures.scriptRules.map((item) => ({
  ...item,
  regex: new RegExp(item.regex, item.flags || 'i')
}));

const SKIP_DIR_NAMES = new Set([
  '$recycle.bin',
  'system volume information',
  'winsxs',
  'node_modules',
  'windowsapps',
  'recovery',
  'msocache',
  'perflogs'
]);

function isInRiskyLocation(filePath) {
  const lower = filePath.toLowerCase();
  const tempDir = os.tmpdir().toLowerCase();
  const home = os.homedir().toLowerCase();
  const publicDir = 'c:\\users\\public';
  return (
    lower.startsWith(tempDir) ||
    lower.startsWith(publicDir) ||
    lower.startsWith(path.join(home, 'downloads')) ||
    lower.includes('\\appdata\\local\\temp\\') ||
    lower.includes('\\appdata\\roaming\\') && !lower.includes('\\minipuldefender\\')
  );
}

function shouldSkipDirectory(dirPath) {
  const lower = path.resolve(dirPath).toLowerCase();
  const vaultLower = path.resolve(getVaultDir()).toLowerCase();
  if (lower.startsWith(vaultLower)) return true;
  if (lower.startsWith(APP_ROOT) && (lower.includes('\\src\\main\\data') || lower.includes('\\tests\\'))) {
    return true;
  }
  const base = path.basename(lower);
  if (SKIP_DIR_NAMES.has(base)) return true;
  if (lower.startsWith('c:\\windows\\winsxs')) return true;
  return false;
}

function computeFileSha256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

function readSliceUtf8(filePath, maxBytes) {
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(maxBytes);
    const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
    return buf.subarray(0, bytesRead).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function checkDoubleExtension(fileName) {
  const lower = fileName.toLowerCase();
  const parts = lower.split('.');
  if (parts.length < 3) return null;
  const lastExt = '.' + parts[parts.length - 1];
  const prevExt = '.' + parts[parts.length - 2];
  const execExts = new Set(['.exe', '.scr', '.bat', '.cmd', '.vbs', '.js', '.ps1', '.hta', '.pif', '.com', '.jar']);
  if (execExts.has(lastExt) && DOC_EXTS.has(prevExt)) {
    return {
      threatName: 'Trojan:Win32/Double-Extension-Disguise',
      severity: 'Kritis',
      category: 'Penyamaran Ekstensi Ganda',
      reason: `File menyamar sebagai dokumen (${prevExt}) namun sebenarnya adalah program eksekusi (${lastExt}).`
    };
  }
  return null;
}

function checkLnkSuspicious(filePath) {
  try {
    const fd = fs.openSync(filePath, 'r');
    let buf;
    try {
      const size = Math.min(fs.fstatSync(fd).size, 16384);
      buf = Buffer.allocUnsafe(size);
      const read = fs.readSync(fd, buf, 0, size, 0);
      buf = buf.subarray(0, read);
    } finally {
      fs.closeSync(fd);
    }
    // Ekstrak teks ASCII dan UTF-16LE dari shortcut .lnk
    const combined = `${buf.toString('latin1')}\n${buf.toString('utf16le')}`;
    if (/(powershell|pwsh)(\.exe)?[\s\S]{0,80}(-(enc|encodedcommand|w\s+hidden|windowstyle\s+hidden)|frombase64string|downloadstring)/i.test(combined)) {
      return {
        threatName: 'Trojan:LNK/PowerShell-Shortcut',
        severity: 'Kritis',
        category: 'Shortcut Berbahaya',
        reason: 'Shortcut (.lnk) menjalankan perintah PowerShell tersembunyi atau terenkode.'
      };
    }
    if (/(mshta(\.exe)?[\s\S]{0,60}https?:\/\/|cmd(\.exe)?[\s\S]{0,40}\/c[\s\S]{0,80}(certutil|bitsadmin|powershell|wscript))/i.test(combined)) {
      return {
        threatName: 'Trojan:LNK/Suspicious-Launcher',
        severity: 'Tinggi',
        category: 'Shortcut Berbahaya',
        reason: 'Shortcut (.lnk) mengarah ke perintah launcher mencurigakan (mshta/certutil/bitsadmin).'
      };
    }
  } catch {
    // Abaikan jika shortcut tidak bisa dibaca
  }
  return null;
}

async function checkAuthenticodeValid(filePath) {
  const res = await runPowerShellJson(
    `try {
      $sig = Get-AuthenticodeSignature -LiteralPath $env:MP_SIG_FILE -ErrorAction Stop
      [pscustomobject]@{
        status = [string]$sig.Status
        subject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
      } | ConvertTo-Json -Compress
    } catch {
      [pscustomobject]@{ status = 'Unknown'; subject = '' } | ConvertTo-Json -Compress
    }`,
    { env: { MP_SIG_FILE: filePath }, timeoutMs: 8000 }
  );
  if (res.data && res.data.status === 'Valid') {
    return { valid: true, subject: res.data.subject || '' };
  }
  return { valid: false, subject: '' };
}

async function scanSingleFile(filePath, options = {}) {
  const { skipWhitelist = false, verifySignature = true } = options;
  const resolved = path.resolve(filePath);
  const lower = resolved.toLowerCase();

  // Jangan scan file dalam ruang karantina sendiri
  if (lower.startsWith(path.resolve(getVaultDir()).toLowerCase())) return null;
  // Jangan scan file database signature sendiri
  if (lower === path.resolve(__dirname, '..', 'data', 'signatures.json').toLowerCase()) return null;

  let stat;
  try {
    stat = fs.statSync(resolved);
    if (!stat.isFile()) return null;
  } catch {
    return null;
  }

  if (!skipWhitelist && storage.isWhitelisted(resolved, null)) return null;

  const fileName = path.basename(resolved);
  const ext = path.extname(fileName).toLowerCase();
  const riskyLoc = isInRiskyLocation(resolved);

  let finding = null;

  // 1. Cek ekstensi ganda (mis. invoice.pdf.exe)
  const doubleExtHit = checkDoubleExtension(fileName);
  if (doubleExtHit) {
    finding = doubleExtHit;
  }

  // 2. Cek pola nama HackTool / Trojan pada file berisiko
  if (!finding && RISKY_EXTS.has(ext)) {
    for (const rule of HACKTOOL_RULES) {
      if (rule.regex.test(fileName)) {
        finding = {
          threatName: rule.name,
          severity: riskyLoc && rule.severity === 'Tinggi' ? 'Tinggi' : rule.severity,
          category: 'Pola Nama Berbahaya',
          reason: rule.description
        };
        break;
      }
    }
  }

  // 3. Hitung SHA-256 dan cocokkan dengan database hash (EICAR & hash dikenal)
  let sha256 = null;
  if (stat.size <= MAX_HASH_SIZE) {
    try {
      sha256 = await computeFileSha256(resolved);
      if (!skipWhitelist && storage.isWhitelisted(resolved, sha256)) return null;

      const sigHit = signatures.hashes[sha256];
      if (sigHit) {
        finding = {
          threatName: sigHit.name,
          severity: sigHit.severity,
          category: sigHit.category || 'Signature Hash',
          reason: sigHit.description
        };
      }
    } catch {
      // Abaikan jika file sedang terkunci sistem
    }
  }

  // 4. Cek marker uji aman Minipul Defender (untuk demo / verifikasi)
  if (!finding && stat.size > 0 && stat.size <= MAX_SAFE_TEST_SIZE) {
    const canBeText = SCRIPT_EXTS.has(ext) || ext === '.log' || ext === '' || fileName.toLowerCase().includes('minipul-test');
    if (canBeText) {
      try {
        const snippet = readSliceUtf8(resolved, Math.min(stat.size, MAX_SAFE_TEST_SIZE));
        if (snippet.includes(signatures.safeTestMarker)) {
          finding = {
            threatName: 'Test:Minipul/Safe-Detection-Check',
            severity: 'Tinggi',
            category: 'File Uji Aman',
            reason: 'File uji aman Minipul Defender terdeteksi. Anda dapat mengkarantina atau menghapusnya dengan aman.'
          };
        }
      } catch {
        // Abaikan error baca
      }
    }
  }

  // 5. Analisis heuristik isi skrip & autorun.inf
  if (!finding && stat.size > 0 && stat.size <= MAX_SCRIPT_SIZE && (SCRIPT_EXTS.has(ext) || fileName.toLowerCase() === 'autorun.inf')) {
    // Untuk .txt, hanya scan jika ada indikasi autorun atau ukuran kecil di folder berisiko
    const shouldInspectContent = ext !== '.txt' || riskyLoc;
    if (shouldInspectContent) {
      try {
        const content = readSliceUtf8(resolved, Math.min(stat.size, MAX_SCRIPT_SIZE));
        for (const rule of SCRIPT_RULES) {
          if (rule.regex.test(content)) {
            // Hindari false positive skrip uji milik repo sendiri jika file berada di luar Downloads/Temp
            finding = {
              threatName: rule.name,
              severity: rule.severity,
              category: 'Heuristik Skrip',
              reason: rule.description
            };
            break;
          }
        }
      } catch {
        // Abaikan error baca
      }
    }
  }

  // 6. Analisis shortcut .lnk mencurigakan
  if (!finding && ext === '.lnk' && riskyLoc) {
    finding = checkLnkSuspicious(resolved);
  }

  if (!finding) return null;

  // Untuk file .exe/.dll/.msi yang hanya terdeteksi berdasarkan pola nama, cek digital signature
  // agar installer resmi bertanda tangan valid tidak jadi false positive.
  if (
    verifySignature &&
    finding.category === 'Pola Nama Berbahaya' &&
    finding.severity !== 'Kritis' &&
    ['.exe', '.dll', '.msi'].includes(ext)
  ) {
    const auth = await checkAuthenticodeValid(resolved);
    if (auth.valid) {
      return null;
    }
  }

  return {
    id: crypto.randomUUID(),
    filePath: resolved,
    fileName,
    size: stat.size,
    sha256,
    threatName: finding.threatName,
    severity: finding.severity,
    category: finding.category,
    reason: finding.reason,
    source: 'Minipul Engine',
    detectedAt: new Date().toISOString()
  };
}

async function getQuickScanTargets() {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const programData = process.env.ProgramData || 'C:\\ProgramData';

  const targets = [
    { dir: path.join(home, 'Downloads'), maxDepth: 4 },
    { dir: path.join(home, 'Desktop'), maxDepth: 3 },
    { dir: os.tmpdir(), maxDepth: 3 },
    { dir: path.join(localAppData, 'Temp'), maxDepth: 3 },
    { dir: path.join(appData), maxDepth: 2 },
    { dir: 'C:\\Users\\Public', maxDepth: 3 },
    { dir: path.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'), maxDepth: 2 },
    { dir: path.join(programData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'), maxDepth: 2 }
  ];

  // Deduplikasi direktori
  const seen = new Set();
  const unique = [];
  for (const t of targets) {
    const resolved = path.resolve(t.dir);
    const key = resolved.toLowerCase();
    if (!seen.has(key) && fs.existsSync(resolved)) {
      seen.add(key);
      unique.push({ dir: resolved, maxDepth: t.maxDepth });
    }
  }

  return unique;
}

async function getActiveProcessFiles() {
  const res = await runPowerShellJson(
    'Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | Select-Object -ExpandProperty ExecutablePath -Unique | ConvertTo-Json -Compress',
    { timeoutMs: 10000 }
  );
  return toArray(res.data).filter((p) => typeof p === 'string' && fs.existsSync(p));
}

async function getLocalDrives() {
  const res = await runPowerShellJson(
    'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2 OR DriveType=3" | Select-Object -ExpandProperty DeviceID | ConvertTo-Json -Compress',
    { timeoutMs: 10000 }
  );
  const drives = toArray(res.data)
    .filter((d) => typeof d === 'string' && d.length >= 2)
    .map((d) => `${d}\\`);
  return drives.length > 0 ? drives : ['C:\\'];
}

class MinipulScanner {
  constructor() {
    this.isScanning = false;
    this.cancelled = false;
  }

  cancelScan() {
    this.cancelled = true;
    return { ok: true };
  }

  async walkDirectory(rootDir, maxDepth, onFile, state, depth = 0) {
    if (this.cancelled || depth > maxDepth) return;
    if (shouldSkipDirectory(rootDir)) return;

    let entries;
    try {
      entries = fs.readdirSync(rootDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (this.cancelled) return;
      const fullPath = path.join(rootDir, entry.name);
      if (entry.isDirectory()) {
        if (depth < maxDepth) {
          await this.walkDirectory(fullPath, maxDepth, onFile, state, depth + 1);
        }
      } else if (entry.isFile()) {
        await onFile(fullPath);
        state.tick += 1;
        if (state.tick % 25 === 0) {
          await new Promise((r) => setImmediate(r));
        }
      }
    }
  }

  async startScan({ type = 'quick', targetPath = null, onProgress, onThreat }) {
    if (this.isScanning) {
      return { ok: false, error: 'Pemindaian sedang berjalan.' };
    }

    this.isScanning = true;
    this.cancelled = false;
    const startedAt = Date.now();
    const threats = [];
    const seenPaths = new Set();
    let scannedCount = 0;
    let lastEmit = 0;

    const emitProgress = (currentFile, phase, force = false) => {
      const now = Date.now();
      if (!force && now - lastEmit < 120) return;
      lastEmit = now;
      if (typeof onProgress === 'function') {
        onProgress({
          type,
          phase,
          scannedCount,
          threatsFound: threats.length,
          currentFile,
          elapsedMs: now - startedAt
        });
      }
    };

    const handleFile = async (filePath) => {
      const norm = path.resolve(filePath).toLowerCase();
      if (seenPaths.has(norm)) return;
      seenPaths.add(norm);

      scannedCount += 1;
      emitProgress(filePath, 'Memindai dengan Minipul Engine...');

      const hit = await scanSingleFile(filePath);
      if (hit) {
        threats.push(hit);
        if (typeof onThreat === 'function') {
          onThreat(hit);
        }
      }
    };

    try {
      const walkState = { tick: 0 };

      if (type === 'custom' && targetPath) {
        const resolved = path.resolve(targetPath);
        if (!fs.existsSync(resolved)) {
          return { ok: false, error: 'Folder atau file target tidak ditemukan.' };
        }
        const stat = fs.statSync(resolved);
        if (stat.isFile()) {
          await handleFile(resolved);
        } else {
          await this.walkDirectory(resolved, 16, handleFile, walkState);
        }
      } else if (type === 'full') {
        const drives = await getLocalDrives();
        for (const drive of drives) {
          if (this.cancelled) break;
          await this.walkDirectory(drive, 12, handleFile, walkState);
        }
      } else {
        // Quick scan
        const targets = await getQuickScanTargets();
        for (const t of targets) {
          if (this.cancelled) break;
          await this.walkDirectory(t.dir, t.maxDepth, handleFile, walkState);
        }

        if (!this.cancelled) {
          emitProgress('Memeriksa file proses aktif...', 'Memindai proses aktif...', true);
          const procFiles = await getActiveProcessFiles();
          for (const pf of procFiles) {
            if (this.cancelled) break;
            if (isInRiskyLocation(pf)) {
              await handleFile(pf);
            }
          }
        }
      }

      // Integrasi Dual-Engine dengan Windows Defender jika aktif
      let defenderResult = { skipped: true, reason: 'Dibatalkan' };
      if (!this.cancelled) {
        emitProgress('Memeriksa status ancaman Windows Defender...', 'Sinkronisasi Windows Defender...', true);
        if (type === 'full') {
          // Pada full scan, cek ancaman aktif Defender terlebih dahulu agar tidak memblokir UI terlalu lama
          defenderResult = await defenderEngine.getDefenderThreats();
        } else {
          defenderResult = await defenderEngine.runDefenderScan(type, targetPath);
        }

        const defThreats = defenderResult.threats || [];
        for (const dt of defThreats) {
          // Lewati riwayat lama Windows Defender yang sudah dibersihkan dan filenya tidak ada di disk
          if (!dt.stillActive) continue;
          const cleanFilePath = (dt.existingFiles && dt.existingFiles[0]) || (dt.filePaths && dt.filePaths[0]) || '';
          const primaryPath = cleanFilePath || (dt.resources && dt.resources[0]) || '';
          threats.push({
            id: `def-${dt.threatId}-${crypto.randomBytes(3).toString('hex')}`,
            threatId: dt.threatId,
            filePath: primaryPath || 'Terdeteksi oleh Windows Defender',
            fileName: primaryPath ? path.basename(primaryPath.replace(/^file:_\s*/i, '')) : dt.threatName,
            threatName: dt.threatName,
            severity: dt.severity || 'Tinggi',
            category: 'Ancaman Aktif Defender',
            reason: dt.fileExistsOnDisk
              ? 'File ancaman masih ada di disk dan terdeteksi Windows Defender.'
              : 'Ancaman aktif terdeteksi oleh Windows Defender. Segera jalankan tindakan pembersihan.',
            source: 'Windows Defender',
            isActive: true,
            stillActive: true,
            fileExistsOnDisk: Boolean(dt.fileExistsOnDisk),
            detectedAt: dt.initialDetectionTime || new Date().toISOString()
          });
        }
      }

      const elapsedMs = Date.now() - startedAt;
      const summary = {
        ok: true,
        cancelled: this.cancelled,
        type,
        targetPath,
        scannedCount,
        threatsFound: threats.length,
        threats,
        defenderNote: defenderResult.reason || null,
        defenderAvailable: !defenderResult.skipped,
        elapsedMs,
        completedAt: new Date().toISOString()
      };

      storage.updateConfig({
        lastScan: {
          type,
          scannedCount,
          threatsFound: threats.length,
          elapsedMs,
          completedAt: summary.completedAt,
          cancelled: summary.cancelled
        }
      });

      storage.addHistory({
        type: threats.length > 0 ? 'threat' : 'scan',
        severity: threats.length > 0 ? 'Tinggi' : 'Aman',
        title: summary.cancelled
          ? `Pemindaian ${type === 'full' ? 'Penuh' : type === 'custom' ? 'Kustom' : 'Cepat'} dihentikan`
          : `Pemindaian ${type === 'full' ? 'Penuh' : type === 'custom' ? 'Kustom' : 'Cepat'} selesai`,
        detail: `${scannedCount.toLocaleString('id-ID')} file dipindai, ${threats.length} ancaman ditemukan (${Math.round(elapsedMs / 1000)} dtk).`
      });

      emitProgress('Selesai', 'Selesai', true);
      return summary;
    } catch (err) {
      return { ok: false, error: `Terjadi kesalahan saat memindai: ${err.message}` };
    } finally {
      this.isScanning = false;
      this.cancelled = false;
    }
  }
}

module.exports = {
  MinipulScanner,
  scanSingleFile
};
