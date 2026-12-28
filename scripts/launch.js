'use strict';

const { spawn } = require('child_process');
const electronPath = require('electron');

const env = { ...process.env };
// Pastikan Electron berjalan sebagai aplikasi GUI meskipun diluncurkan dari terminal IDE
delete env.ELECTRON_RUN_AS_NODE;

const child = spawn(electronPath, ['.'], {
  stdio: 'inherit',
  env,
  windowsHide: false
});

child.on('error', (err) => {
  console.error('Gagal menjalankan Minipul Defender:', err.message);
  process.exit(1);
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.exit(1);
  }
  process.exit(code ?? 0);
});
