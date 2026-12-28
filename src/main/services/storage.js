'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const APP_DATA_DIR = path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'MinipulDefender');
const CONFIG_FILE = path.join(APP_DATA_DIR, 'config.json');
const HISTORY_FILE = path.join(APP_DATA_DIR, 'history.json');
const MAX_HISTORY = 500;

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function getDefaultWatchedFolders() {
  const home = os.homedir();
  const candidates = [
    path.join(home, 'Downloads'),
    path.join(home, 'Desktop'),
    os.tmpdir()
  ];
  const unique = [];
  for (const dir of candidates) {
    const resolved = path.resolve(dir);
    if (!unique.includes(resolved) && fs.existsSync(resolved)) {
      unique.push(resolved);
    }
  }
  return unique;
}

function getDefaultConfig() {
  return {
    folderGuardEnabled: true,
    autoCleanEnabled: true,
    autoCleanAction: 'delete', // 'delete' | 'quarantine'
    autoCleanFolders: true,
    scheduledAutoCleanMinutes: 60, // 0 = Mati, 30, 60, 360
    autoQuarantineCritical: true,
    usbAutoScan: true,
    totalAutoCleaned: 0,
    lastAutoSecure: null,
    watchedFolders: getDefaultWatchedFolders(),
    whitelistPaths: [],
    whitelistHashes: [],
    whitelistEntries: [],
    lastScan: null
  };
}

function readJson(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function writeJson(filePath, data) {
  ensureDir(path.dirname(filePath));
  const tmp = `${filePath}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, filePath);
}

function normalizePath(p) {
  return path.resolve(String(p || '')).toLowerCase();
}

function getConfig() {
  const defaults = getDefaultConfig();
  const saved = readJson(CONFIG_FILE, {});
  const merged = { ...defaults, ...saved };
  if (!Array.isArray(merged.watchedFolders)) merged.watchedFolders = defaults.watchedFolders;
  if (!Array.isArray(merged.whitelistPaths)) merged.whitelistPaths = [];
  if (!Array.isArray(merged.whitelistHashes)) merged.whitelistHashes = [];
  if (!Array.isArray(merged.whitelistEntries)) merged.whitelistEntries = [];
  if (!['delete', 'quarantine'].includes(merged.autoCleanAction)) merged.autoCleanAction = 'delete';
  if (typeof merged.scheduledAutoCleanMinutes !== 'number') merged.scheduledAutoCleanMinutes = 60;
  if (typeof merged.totalAutoCleaned !== 'number') merged.totalAutoCleaned = 0;
  return merged;
}

function updateConfig(patch) {
  const current = getConfig();
  const next = { ...current, ...patch };
  writeJson(CONFIG_FILE, next);
  return next;
}

function incrementAutoCleaned(count = 1) {
  const cfg = getConfig();
  const add = Number(count) || 0;
  const total = Math.max(0, (cfg.totalAutoCleaned || 0) + add);
  return updateConfig({ totalAutoCleaned: total });
}

function getHistory() {
  const data = readJson(HISTORY_FILE, []);
  return Array.isArray(data) ? data : [];
}

function addHistory(entry) {
  const list = getHistory();
  const item = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    type: entry.type || 'info', // scan | threat | quarantine | audit | guard | update | system | autoclean
    severity: entry.severity || 'Info', // Kritis | Tinggi | Sedang | Rendah | Aman | Info
    title: entry.title || '',
    detail: entry.detail || '',
    targetPath: entry.targetPath || null
  };
  list.unshift(item);
  if (list.length > MAX_HISTORY) {
    list.length = MAX_HISTORY;
  }
  writeJson(HISTORY_FILE, list);
  return item;
}

function clearHistory() {
  writeJson(HISTORY_FILE, []);
  return [];
}

function addWhitelist({ targetPath, hash, reason }) {
  const cfg = getConfig();
  const entry = {
    id: crypto.randomUUID(),
    path: targetPath ? path.resolve(targetPath) : null,
    hash: hash ? String(hash).toLowerCase() : null,
    reason: reason || 'Diabaikan oleh pengguna',
    addedAt: new Date().toISOString()
  };

  if (entry.path) {
    const norm = normalizePath(entry.path);
    if (!cfg.whitelistPaths.some((p) => normalizePath(p) === norm)) {
      cfg.whitelistPaths.push(entry.path);
    }
  }
  if (entry.hash && !cfg.whitelistHashes.includes(entry.hash)) {
    cfg.whitelistHashes.push(entry.hash);
  }
  cfg.whitelistEntries.unshift(entry);
  writeJson(CONFIG_FILE, cfg);
  return { config: cfg, entry };
}

function removeWhitelist(id) {
  const cfg = getConfig();
  const target = cfg.whitelistEntries.find((e) => e.id === id);
  cfg.whitelistEntries = cfg.whitelistEntries.filter((e) => e.id !== id);
  if (target) {
    if (target.path) {
      const norm = normalizePath(target.path);
      const stillUsed = cfg.whitelistEntries.some((e) => e.path && normalizePath(e.path) === norm);
      if (!stillUsed) {
        cfg.whitelistPaths = cfg.whitelistPaths.filter((p) => normalizePath(p) !== norm);
      }
    }
    if (target.hash) {
      const stillUsed = cfg.whitelistEntries.some((e) => e.hash === target.hash);
      if (!stillUsed) {
        cfg.whitelistHashes = cfg.whitelistHashes.filter((h) => h !== target.hash);
      }
    }
  }
  writeJson(CONFIG_FILE, cfg);
  return cfg;
}

function isWhitelisted(filePath, sha256) {
  const cfg = getConfig();
  if (filePath) {
    const norm = normalizePath(filePath);
    if (cfg.whitelistPaths.some((p) => normalizePath(p) === norm)) return true;
  }
  if (sha256 && cfg.whitelistHashes.includes(String(sha256).toLowerCase())) {
    return true;
  }
  return false;
}

module.exports = {
  APP_DATA_DIR,
  getConfig,
  updateConfig,
  incrementAutoCleaned,
  getHistory,
  addHistory,
  clearHistory,
  addWhitelist,
  removeWhitelist,
  isWhitelisted
};
