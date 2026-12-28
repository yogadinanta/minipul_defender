'use strict';

const os = require('os');
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const { runPowerShellJson, runPowerShell, toArray } = require('./psRunner');

function findMpCmdRun() {
  const platformRoot = path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows Defender', 'Platform');
  const candidates = [];
  if (fs.existsSync(platformRoot)) {
    try {
      const dirs = fs.readdirSync(platformRoot, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => {
          const full = path.join(platformRoot, d.name);
          const stat = fs.statSync(full);
          return { full, mtime: stat.mtimeMs };
        })
        .sort((a, b) => b.mtime - a.mtime);

      for (const dir of dirs) {
        const x64Path = path.join(dir.full, 'MpCmdRun.exe');
        const x86Path = path.join(dir.full, 'X86', 'MpCmdRun.exe');
        if (fs.existsSync(x64Path)) candidates.push(x64Path);
        else if (fs.existsSync(x86Path)) candidates.push(x86Path);
      }
    } catch {
      // Abaikan jika folder tidak bisa dibaca
    }
  }
  const defaultPath = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Windows Defender', 'MpCmdRun.exe');
  if (fs.existsSync(defaultPath)) candidates.push(defaultPath);
  return candidates[0] || null;
}

function decodeProductState(state) {
  const num = Number(state) || 0;
  // Byte tengah (0x00F000) menandakan status real-time protection di Windows Security Center
  const enabledHex = (num >> 12) & 0x0f;
  const isEnabled = enabledHex === 1 || (num & 0x1000) === 0x1000;
  // Byte rendah (0x0000F0): 0x00 = up to date, 0x10 = out of date
  const isUpToDate = (num & 0xff) === 0;
  return { isEnabled, isUpToDate, rawState: num };
}

async function getSystemStatus() {
  const script = `
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $avList = @()
    try {
      $avRaw = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop
      foreach ($av in @($avRaw)) {
        $avList += [pscustomobject]@{
          displayName = [string]$av.displayName
          productState = [int]$av.productState
          path = [string]$av.pathToSignedProductExe
        }
      }
    } catch {}

    $svcStatus = 'NotFound'
    $svcStartType = 'Unknown'
    try {
      $svc = Get-Service -Name WinDefend -ErrorAction Stop
      $svcStatus = [string]$svc.Status
      $svcStartType = [string]$svc.StartType
    } catch {}

    $def = $null
    try {
      $mp = Get-MpComputerStatus -ErrorAction Stop
      $def = [pscustomobject]@{
        amServiceEnabled = [bool]$mp.AMServiceEnabled
        antivirusEnabled = [bool]$mp.AntivirusEnabled
        realTimeProtectionEnabled = [bool]$mp.RealTimeProtectionEnabled
        behaviorMonitorEnabled = [bool]$mp.BehaviorMonitorEnabled
        signatureVersion = [string]$mp.AntivirusSignatureVersion
        signatureLastUpdated = if ($mp.AntivirusSignatureLastUpdated) { $mp.AntivirusSignatureLastUpdated.ToString('o') } else { $null }
        quickScanAge = [int64]$mp.QuickScanAge
        fullScanAge = [int64]$mp.FullScanAge
      }
    } catch {}

    $fw = @{ domain = $false; private = $false; public = $false }
    try {
      $profiles = Get-NetFirewallProfile -ErrorAction Stop
      foreach ($p in $profiles) {
        if ($p.Name -eq 'Domain') { $fw.domain = [bool]$p.Enabled }
        if ($p.Name -eq 'Private') { $fw.private = [bool]$p.Enabled }
        if ($p.Name -eq 'Public') { $fw.public = [bool]$p.Enabled }
      }
    } catch {}

    $uacEnabled = $false
    try {
      $uacVal = (Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -ErrorAction Stop).EnableLUA
      $uacEnabled = ($uacVal -eq 1)
    } catch {}

    [pscustomobject]@{
      isAdmin = $isAdmin
      antivirusProducts = $avList
      serviceStatus = $svcStatus
      serviceStartType = $svcStartType
      defender = $def
      firewall = $fw
      uacEnabled = $uacEnabled
    } | ConvertTo-Json -Depth 5 -Compress
  `;

  const res = await runPowerShellJson(script, { timeoutMs: 15000 });
  const data = res.data || {};
  const mpCmdRunPath = findMpCmdRun();

  const avProducts = toArray(data.antivirusProducts).map((av) => {
    const decoded = decodeProductState(av.productState);
    return {
      displayName: av.displayName || 'Tidak diketahui',
      path: av.path || '',
      isEnabled: decoded.isEnabled,
      isUpToDate: decoded.isUpToDate,
      rawState: decoded.rawState
    };
  });

  const otherActiveAv = avProducts.find(
    (av) => av.isEnabled && !/windows defender|microsoft defender/i.test(av.displayName)
  );

  const defRaw = data.defender || {};
  const isDefenderRunning = data.serviceStatus === 'Running' && Boolean(defRaw.amServiceEnabled);

  return {
    checkedAt: new Date().toISOString(),
    isAdmin: Boolean(data.isAdmin),
    osInfo: {
      hostname: os.hostname(),
      platform: os.platform(),
      release: os.release(),
      arch: os.arch()
    },
    antivirusProducts: avProducts,
    otherActiveAv: otherActiveAv ? otherActiveAv.displayName : null,
    defender: {
      serviceStatus: data.serviceStatus || 'Unknown',
      startType: data.serviceStartType || 'Unknown',
      isActive: isDefenderRunning,
      isPassive: !isDefenderRunning && Boolean(otherActiveAv),
      amServiceEnabled: Boolean(defRaw.amServiceEnabled),
      antivirusEnabled: Boolean(defRaw.antivirusEnabled),
      realTimeProtectionEnabled: Boolean(defRaw.realTimeProtectionEnabled),
      behaviorMonitorEnabled: Boolean(defRaw.behaviorMonitorEnabled),
      signatureVersion: defRaw.signatureVersion || null,
      signatureLastUpdated: defRaw.signatureLastUpdated || null,
      mpCmdRunPath
    },
    firewall: {
      domain: Boolean(data.firewall && data.firewall.domain),
      private: Boolean(data.firewall && data.firewall.private),
      public: Boolean(data.firewall && data.firewall.public)
    },
    uacEnabled: Boolean(data.uacEnabled)
  };
}

function openWindowsSecurity() {
  return new Promise((resolve) => {
    execFile('explorer.exe', ['windowsdefender://'], { windowsHide: true }, (err) => {
      if (err) {
        resolve({ ok: false, error: err.message });
      } else {
        resolve({ ok: true });
      }
    });
  });
}

function quoteWindowsArg(arg) {
  const s = String(arg ?? '');
  if (!s) return '""';
  if (!/[\s"&|<>^()]/.test(s)) return s;
  return `"${s.replace(/"/g, '\\"')}"`;
}

async function relaunchAsAdmin(app) {
  const exePath = process.execPath;
  const appPath = app.getAppPath();
  // Jika masih dalam mode dev (electron .), teruskan appPath secara ter-quote
  const rawArgs = app.isPackaged ? ['--elevated-relaunch'] : [appPath, '--elevated-relaunch'];
  const argLine = rawArgs.map(quoteWindowsArg).join(' ');
  const workDir = app.isPackaged ? path.dirname(exePath) : appPath;

  const env = {
    MP_ELEVATE_EXE: exePath,
    MP_ELEVATE_ARGS: argLine,
    MP_ELEVATE_CWD: workDir
  };

  const script = `
    Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue
    $exe = $env:MP_ELEVATE_EXE
    $argLine = $env:MP_ELEVATE_ARGS
    $cwd = $env:MP_ELEVATE_CWD
    try {
      Start-Process -FilePath $exe -ArgumentList $argLine -WorkingDirectory $cwd -Verb RunAs -ErrorAction Stop | Out-Null
      Write-Output 'OK'
    } catch {
      [Console]::Error.WriteLine($_.Exception.Message)
      exit 1
    }
  `;

  const res = await runPowerShell(script, { env, timeoutMs: 60000 });
  if (res.ok && res.stdout.includes('OK')) {
    return { ok: true };
  }
  const errLower = (res.stderr || '').toLowerCase();
  if (errLower.includes('canceled by the user') || errLower.includes('dibatalkan')) {
    return { ok: false, error: 'Permintaan hak Administrator dibatalkan pada dialog UAC.' };
  }
  return {
    ok: false,
    error: res.stderr || 'Gagal meminta hak Administrator. Coba klik kanan ikon aplikasi lalu pilih "Run as administrator" atau jalankan "npm run start:admin".'
  };
}

module.exports = {
  findMpCmdRun,
  getSystemStatus,
  openWindowsSecurity,
  relaunchAsAdmin
};
