'use strict';

const { execFile } = require('child_process');

/**
 * Menjalankan perintah PowerShell secara aman tanpa interpolasi path langsung ke string perintah.
 * Semua input dinamis harus dikirim lewat `options.env`.
 */
function runPowerShell(command, options = {}) {
  const { env = {}, timeoutMs = 30000 } = options;
  const fullCommand = `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'SilentlyContinue'; ${command}`;

  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', fullCommand],
      {
        windowsHide: true,
        maxBuffer: 12 * 1024 * 1024,
        timeout: timeoutMs,
        encoding: 'utf8',
        env: { ...process.env, ...env }
      },
      (error, stdout, stderr) => {
        if (error) {
          resolve({
            ok: false,
            stdout: (stdout || '').trim(),
            stderr: (stderr || error.message || '').trim(),
            code: typeof error.code === 'number' ? error.code : 1,
            timedOut: Boolean(error.killed)
          });
          return;
        }
        resolve({
          ok: true,
          stdout: (stdout || '').trim(),
          stderr: (stderr || '').trim(),
          code: 0,
          timedOut: false
        });
      }
    );
  });
}

/**
 * Menjalankan perintah PowerShell yang mengembalikan JSON.
 * Menangani output kosong, objek tunggal, atau array secara konsisten.
 */
async function runPowerShellJson(command, options = {}) {
  const res = await runPowerShell(command, options);
  const raw = res.stdout;
  if (!raw) {
    return { ok: res.ok, data: null, error: res.ok ? null : res.stderr };
  }
  try {
    const parsed = JSON.parse(raw);
    return { ok: true, data: parsed, error: null };
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: res.stderr || `Gagal mem-parsing output JSON: ${err.message}`,
      raw
    };
  }
}

function toArray(value) {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

module.exports = {
  runPowerShell,
  runPowerShellJson,
  toArray
};
