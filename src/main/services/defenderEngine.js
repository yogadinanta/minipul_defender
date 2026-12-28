'use strict';

const { execFile } = require('child_process');
const { runPowerShell, runPowerShellJson, toArray } = require('./psRunner');
const { findMpCmdRun, getSystemStatus } = require('./systemStatus');

function mapSeverity(sevId) {
  switch (Number(sevId)) {
    case 5: return 'Kritis';
    case 4: return 'Tinggi';
    case 2: return 'Sedang';
    case 1: return 'Rendah';
    default: return 'Sedang';
  }
}

async function isDefenderAvailable() {
  const status = await getSystemStatus();
  return {
    available: status.defender.isActive,
    isPassive: status.defender.isPassive,
    otherActiveAv: status.otherActiveAv,
    mpCmdRunPath: status.defender.mpCmdRunPath,
    isAdmin: status.isAdmin
  };
}

async function getDefenderThreats() {
  const avail = await isDefenderAvailable();
  if (!avail.available) {
    return {
      ok: true,
      available: false,
      reason: avail.otherActiveAv
        ? `Windows Defender dalam mode pasif karena ${avail.otherActiveAv} sedang aktif.`
        : 'Layanan Windows Defender sedang tidak aktif.',
      threats: []
    };
  }

  const script = `
    $result = @()
    try {
      $threatMap = @{}
      foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) {
        $threatMap[[string]$t.ThreatID] = $t
      }
      foreach ($d in @(Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
        $t = $threatMap[[string]$d.ThreatID]
        $result += [pscustomobject]@{
          threatId = [string]$d.ThreatID
          threatName = if ($t -and $t.ThreatName) { [string]$t.ThreatName } else { "Threat #$($d.ThreatID)" }
          severityId = if ($t) { [int]$t.SeverityID } else { 2 }
          isActive = if ($t) { [bool]$t.IsActive } else { -not [bool]$d.ActionSuccess }
          actionSuccess = [bool]$d.ActionSuccess
          initialDetectionTime = if ($d.InitialDetectionTime) { $d.InitialDetectionTime.ToString('o') } else { $null }
          resources = @($d.Resources)
          processName = [string]$d.ProcessName
        }
      }
    } catch {}
    $result | ConvertTo-Json -Depth 4 -Compress
  `;

  const res = await runPowerShellJson(script, { timeoutMs: 20000 });
  const threats = toArray(res.data).map((item) => ({
    ...item,
    severity: mapSeverity(item.severityId),
    source: 'Windows Defender'
  }));

  return { ok: true, available: true, threats };
}

function runMpCmd(mpPath, args, timeoutMs = 120000) {
  return new Promise((resolve) => {
    execFile(
      mpPath,
      args,
      { windowsHide: true, maxBuffer: 8 * 1024 * 1024, timeout: timeoutMs, encoding: 'utf8' },
      (error, stdout, stderr) => {
        resolve({
          ok: !error,
          code: error ? (typeof error.code === 'number' ? error.code : 1) : 0,
          stdout: (stdout || '').trim(),
          stderr: (stderr || (error ? error.message : '')).trim()
        });
      }
    );
  });
}

async function updateSignatures() {
  const avail = await isDefenderAvailable();
  if (!avail.available) {
    return {
      ok: true,
      skipped: true,
      message: avail.otherActiveAv
        ? `Windows Defender dalam mode pasif karena ${avail.otherActiveAv} aktif. Definisi virus dikelola oleh ${avail.otherActiveAv}, sementara signature Minipul Engine selalu aktif.`
        : 'Layanan Windows Defender tidak aktif. Pastikan proteksi Windows Defender dinyalakan di Windows Security.'
    };
  }

  const res = await runPowerShell(
    'try { Update-MpSignature -ErrorAction Stop; Write-Output "UPDATED" } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }',
    { timeoutMs: 120000 }
  );

  if (res.ok && res.stdout.includes('UPDATED')) {
    return { ok: true, skipped: false, message: 'Definisi virus Windows Defender berhasil diperbarui.' };
  }

  const mpPath = avail.mpCmdRunPath || findMpCmdRun();
  if (mpPath) {
    const cmdRes = await runMpCmd(mpPath, ['-SignatureUpdate'], 120000);
    if (cmdRes.ok) {
      return { ok: true, skipped: false, message: 'Definisi virus Windows Defender berhasil diperbarui.' };
    }
    return { ok: false, skipped: false, message: `Gagal memperbarui definisi: ${cmdRes.stdout || cmdRes.stderr}` };
  }

  return { ok: false, skipped: false, message: `Gagal memperbarui definisi: ${res.stderr || 'Tidak diketahui'}` };
}

async function runDefenderScan(type, targetPath) {
  const avail = await isDefenderAvailable();
  if (!avail.available) {
    return {
      ok: true,
      skipped: true,
      reason: avail.otherActiveAv
        ? `Windows Defender dalam mode pasif (${avail.otherActiveAv} aktif). Pemindaian dijalankan oleh Minipul Engine.`
        : 'Windows Defender tidak aktif. Pemindaian dijalankan oleh Minipul Engine.',
      threats: []
    };
  }

  const mpPath = avail.mpCmdRunPath || findMpCmdRun();
  if (!mpPath) {
    return { ok: true, skipped: true, reason: 'MpCmdRun.exe tidak ditemukan.', threats: [] };
  }

  let args;
  let timeoutMs = 180000;
  if (type === 'full') {
    args = ['-Scan', '-ScanType', '2'];
    timeoutMs = 900000;
  } else if (type === 'custom' && targetPath) {
    args = ['-Scan', '-ScanType', '3', '-File', targetPath];
    timeoutMs = 300000;
  } else {
    args = ['-Scan', '-ScanType', '1'];
  }

  // Exit code 2 pada MpCmdRun artinya ancaman ditemukan (bukan crash)
  const scanRes = await runMpCmd(mpPath, args, timeoutMs);
  const threatsRes = await getDefenderThreats();
  return {
    ok: scanRes.code === 0 || scanRes.code === 2,
    skipped: false,
    foundByExitCode: scanRes.code === 2,
    output: scanRes.stdout,
    threats: threatsRes.threats || []
  };
}

async function remediateDefenderThreats() {
  const avail = await isDefenderAvailable();
  if (!avail.available) {
    return {
      ok: false,
      message: avail.otherActiveAv
        ? `Windows Defender sedang pasif (${avail.otherActiveAv} aktif). Gunakan ${avail.otherActiveAv} atau Minipul Quarantine.`
        : 'Layanan Windows Defender tidak aktif.'
    };
  }
  if (!avail.isAdmin) {
    return {
      ok: false,
      needsAdmin: true,
      message: 'Dibutuhkan hak Administrator untuk menghapus ancaman aktif Windows Defender. Klik "Jalankan sebagai Admin".'
    };
  }

  const res = await runPowerShell(
    'try { Remove-MpThreat -ErrorAction Stop; Write-Output "REMOVED" } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }',
    { timeoutMs: 60000 }
  );

  if (res.ok && res.stdout.includes('REMOVED')) {
    return { ok: true, message: 'Perintah pembersihan ancaman aktif Windows Defender telah dijalankan.' };
  }
  return { ok: false, message: `Gagal mengatasi ancaman Defender: ${res.stderr || 'Periksa Windows Security.'}` };
}

module.exports = {
  isDefenderAvailable,
  getDefenderThreats,
  updateSignatures,
  runDefenderScan,
  remediateDefenderThreats
};
