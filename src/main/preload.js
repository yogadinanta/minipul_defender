'use strict';

const { contextBridge, ipcRenderer } = require('electron');

function subscribe(channel, callback) {
  const listener = (_event, payload) => callback(payload);
  ipcRenderer.on(channel, listener);
  return () => ipcRenderer.removeListener(channel, listener);
}

contextBridge.exposeInMainWorld('minipul', {
  // Sistem
  getSystemStatus: () => ipcRenderer.invoke('system:status'),
  openWindowsSecurity: () => ipcRenderer.invoke('system:openSecurity'),
  relaunchAsAdmin: () => ipcRenderer.invoke('system:relaunchAdmin'),

  // Proteksi & Pembersihan Otomatis
  runAutoSecure: () => ipcRenderer.invoke('autoprotect:run'),
  getAutoProtectStatus: () => ipcRenderer.invoke('autoprotect:status'),

  // Pemindaian
  startScan: (options) => ipcRenderer.invoke('scan:start', options),
  cancelScan: () => ipcRenderer.invoke('scan:cancel'),
  pickFolder: () => ipcRenderer.invoke('scan:pickFolder'),
  pickFile: () => ipcRenderer.invoke('scan:pickFile'),
  createSafeTestFile: () => ipcRenderer.invoke('scan:createSafeTest'),

  // Windows Defender Engine
  getDefenderThreats: () => ipcRenderer.invoke('defender:threats'),
  updateDefenderSignatures: () => ipcRenderer.invoke('defender:update'),
  remediateDefenderThreats: () => ipcRenderer.invoke('defender:remediate'),

  // Aksi Ancaman
  quarantineThreat: (payload) => ipcRenderer.invoke('threat:quarantine', payload),
  deleteThreatFile: (filePath) => ipcRenderer.invoke('threat:delete', filePath),
  whitelistThreat: (payload) => ipcRenderer.invoke('threat:whitelist', payload),

  // Audit Trojan
  runAudit: () => ipcRenderer.invoke('audit:run'),
  removeExclusion: (category, value) => ipcRenderer.invoke('audit:removeExclusion', { category, value }),
  removeStartupItem: (item) => ipcRenderer.invoke('audit:removeStartup', item),
  manageTask: (taskPath, taskName, action) => ipcRenderer.invoke('audit:manageTask', { taskPath, taskName, action }),
  killProcess: (pid) => ipcRenderer.invoke('audit:killProcess', pid),

  // Karantina
  listQuarantine: () => ipcRenderer.invoke('quarantine:list'),
  restoreQuarantine: (id) => ipcRenderer.invoke('quarantine:restore', id),
  deleteQuarantine: (id) => ipcRenderer.invoke('quarantine:delete', id),

  // Folder Guard / Proteksi Otomatis
  getGuardStatus: () => ipcRenderer.invoke('guard:status'),
  toggleGuard: (patch) => ipcRenderer.invoke('guard:toggle', patch),
  addGuardFolder: () => ipcRenderer.invoke('guard:addFolder'),
  removeGuardFolder: (folderPath) => ipcRenderer.invoke('guard:removeFolder', folderPath),

  // Pengaturan & Riwayat
  getSettings: () => ipcRenderer.invoke('settings:get'),
  updateSettings: (patch) => ipcRenderer.invoke('settings:update', patch),
  setAutoStart: (enabled) => ipcRenderer.invoke('settings:setAutoStart', enabled),
  removeWhitelist: (id) => ipcRenderer.invoke('settings:removeWhitelist', id),
  getHistory: () => ipcRenderer.invoke('history:get'),
  clearHistory: () => ipcRenderer.invoke('history:clear'),

  // Event Subscriptions
  onScanProgress: (cb) => subscribe('scan:progress', cb),
  onScanThreat: (cb) => subscribe('scan:threat', cb),
  onScanComplete: (cb) => subscribe('scan:complete', cb),
  onGuardEvent: (cb) => subscribe('guard:event', cb),
  onQuickAction: (cb) => subscribe('app:quickAction', cb),
  onAutoProtectProgress: (cb) => subscribe('autoprotect:progress', cb),
  onAutoProtectComplete: (cb) => subscribe('autoprotect:complete', cb)
});
