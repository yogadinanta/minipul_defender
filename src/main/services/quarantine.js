'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { APP_DATA_DIR } = require('./storage');

const VAULT_DIR = path.join(APP_DATA_DIR, 'Quarantine');
const MANIFEST_FILE = path.join(VAULT_DIR, 'vault.json');
const KEY_FILE = path.join(APP_DATA_DIR, '.vault.key');

function ensureVault() {
  fs.mkdirSync(VAULT_DIR, { recursive: true });
}

function getVaultKey() {
  fs.mkdirSync(APP_DATA_DIR, { recursive: true });
  if (fs.existsSync(KEY_FILE)) {
    const raw = fs.readFileSync(KEY_FILE);
    if (raw.length === 32) return raw;
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(KEY_FILE, key);
  return key;
}

function readManifest() {
  ensureVault();
  if (!fs.existsSync(MANIFEST_FILE)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(MANIFEST_FILE, 'utf8'));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeManifest(items) {
  ensureVault();
  const tmp = `${MANIFEST_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(items, null, 2), 'utf8');
  fs.renameSync(tmp, MANIFEST_FILE);
}

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function getVaultDir() {
  return VAULT_DIR;
}

function listQuarantine() {
  return readManifest().sort((a, b) => (b.quarantinedAt || '').localeCompare(a.quarantinedAt || ''));
}

function quarantineFile(filePath, metadata = {}) {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    return { ok: false, error: 'File tidak ditemukan atau sudah dihapus.' };
  }

  let stat;
  try {
    stat = fs.statSync(resolved);
    if (!stat.isFile()) {
      return { ok: false, error: 'Hanya file biasa yang dapat dikarantina.' };
    }
  } catch (err) {
    return { ok: false, error: `Tidak dapat membaca informasi file: ${err.message}` };
  }

  try {
    ensureVault();
    const key = getVaultKey();
    const plaintext = fs.readFileSync(resolved);
    const sha256 = sha256Buffer(plaintext);

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const id = crypto.randomUUID();
    const vaultFile = path.join(VAULT_DIR, `${id}.mquar`);
    // Format: [4B magic 'MQR1'][12B IV][16B AuthTag][ciphertext]
    const header = Buffer.from('MQR1', 'ascii');
    fs.writeFileSync(vaultFile, Buffer.concat([header, iv, authTag, encrypted]));

    // Hapus file asli
    try {
      fs.unlinkSync(resolved);
    } catch (unlinkErr) {
      // Hapus salinan vault agar tidak duplikat jika file asli terkunci
      try { fs.unlinkSync(vaultFile); } catch {}
      if (unlinkErr.code === 'EBUSY' || unlinkErr.code === 'EPERM' || unlinkErr.code === 'EACCES') {
        return {
          ok: false,
          error: 'File sedang digunakan proses lain atau butuh hak Administrator. Hentikan prosesnya terlebih dahulu atau klik "Jalankan sebagai Admin".'
        };
      }
      return { ok: false, error: `Gagal menghapus file asli: ${unlinkErr.message}` };
    }

    const entry = {
      id,
      originalPath: resolved,
      fileName: path.basename(resolved),
      sha256,
      size: stat.size,
      threatName: metadata.threatName || 'File Mencurigakan',
      severity: metadata.severity || 'Tinggi',
      reason: metadata.reason || 'Dikarantina oleh Minipul Defender',
      quarantinedAt: new Date().toISOString()
    };

    const manifest = readManifest();
    manifest.unshift(entry);
    writeManifest(manifest);

    return { ok: true, entry };
  } catch (err) {
    return { ok: false, error: `Gagal mengkarantina file: ${err.message}` };
  }
}

function restoreFile(id) {
  const manifest = readManifest();
  const idx = manifest.findIndex((item) => item.id === id);
  if (idx === -1) {
    return { ok: false, error: 'Item karantina tidak ditemukan.' };
  }

  const entry = manifest[idx];
  const vaultFile = path.join(VAULT_DIR, `${id}.mquar`);
  if (!fs.existsSync(vaultFile)) {
    return { ok: false, error: 'File terenkripsi di ruang karantina hilang.' };
  }

  try {
    const raw = fs.readFileSync(vaultFile);
    if (raw.length < 32 || raw.subarray(0, 4).toString('ascii') !== 'MQR1') {
      return { ok: false, error: 'Format file karantina tidak valid.' };
    }
    const iv = raw.subarray(4, 16);
    const authTag = raw.subarray(16, 32);
    const ciphertext = raw.subarray(32);

    const key = getVaultKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

    const actualHash = sha256Buffer(plaintext);
    if (entry.sha256 && actualHash !== entry.sha256) {
      return { ok: false, error: 'Verifikasi integritas SHA-256 gagal saat pemulihan.' };
    }

    fs.mkdirSync(path.dirname(entry.originalPath), { recursive: true });
    fs.writeFileSync(entry.originalPath, plaintext);

    try { fs.unlinkSync(vaultFile); } catch {}
    manifest.splice(idx, 1);
    writeManifest(manifest);

    return { ok: true, restoredPath: entry.originalPath, entry };
  } catch (err) {
    return { ok: false, error: `Gagal memulihkan file: ${err.message}` };
  }
}

function deleteQuarantined(id) {
  const manifest = readManifest();
  const idx = manifest.findIndex((item) => item.id === id);
  if (idx === -1) {
    return { ok: false, error: 'Item karantina tidak ditemukan.' };
  }
  const entry = manifest[idx];
  const vaultFile = path.join(VAULT_DIR, `${id}.mquar`);
  try {
    if (fs.existsSync(vaultFile)) fs.unlinkSync(vaultFile);
  } catch (err) {
    return { ok: false, error: `Gagal menghapus file karantina: ${err.message}` };
  }
  manifest.splice(idx, 1);
  writeManifest(manifest);
  return { ok: true, entry };
}

module.exports = {
  getVaultDir,
  listQuarantine,
  quarantineFile,
  restoreFile,
  deleteQuarantined
};
