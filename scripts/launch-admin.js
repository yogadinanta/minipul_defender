'use strict';

const path = require('path');
const { execFile } = require('child_process');
const electronPath = require('electron');

const appDir = path.resolve(__dirname, '..');

function quoteWindowsArg(arg) {
  const s = String(arg ?? '');
  if (!s) return '""';
  if (!/[\s"&|<>^()]/.test(s)) return s;
  return `"${s.replace(/"/g, '\\"')}"`;
}

const argLine = [appDir, '--elevated-relaunch'].map(quoteWindowsArg).join(' ');

const script = `
  Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue
  try {
    Start-Process -FilePath $env:MP_ELEVATE_EXE -ArgumentList $env:MP_ELEVATE_ARGS -WorkingDirectory $env:MP_ELEVATE_CWD -Verb RunAs -ErrorAction Stop | Out-Null
    Write-Output 'OK'
  } catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
  }
`;

console.log('Meminta izin Administrator (UAC) untuk membuka Minipul Defender...');

execFile(
  'powershell.exe',
  ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
  {
    windowsHide: true,
    timeout: 60000,
    env: {
      ...process.env,
      MP_ELEVATE_EXE: electronPath,
      MP_ELEVATE_ARGS: argLine,
      MP_ELEVATE_CWD: appDir
    }
  },
  (error, stdout, stderr) => {
    if (error || !(stdout || '').includes('OK')) {
      console.error('Gagal menjalankan sebagai Administrator:', (stderr || (error && error.message) || 'Dibatalkan.').trim());
      process.exit(1);
    }
    console.log('Minipul Defender berhasil dibuka sebagai Administrator.');
  }
);
