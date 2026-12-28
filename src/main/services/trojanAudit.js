'use strict';

const { runPowerShell, runPowerShellJson, toArray } = require('./psRunner');

const SUSPICIOUS_CMD_REGEX = /(-enc\b|-encodedcommand\b|frombase64string|downloadstring|invoke-expression|\biex\b|mshta(\.exe)?\s+https?:|certutil(\.exe)?.*-urlcache|bitsadmin(\.exe)?.*\/transfer|-w\s+hidden|-windowstyle\s+hidden)/i;
const HACKTOOL_NAME_REGEX = /(keygen|crack|patcher|activator|kmspico|kmsauto|ravartar|posilod|stealer|njrat|asyncrat)/i;
const RISKY_PATH_REGEX = /(\\temp\\|\\users\\public\\|\\appdata\\local\\temp\\|\\downloads\\|\\appdata\\roaming\\[^\\]+\.(exe|bat|cmd|vbs|ps1|js|hta))/i;
const SYSTEM_IMPERSONATION_NAMES = new Set(['svchost.exe', 'lsass.exe', 'csrss.exe', 'services.exe', 'smss.exe', 'wininit.exe', 'explorer.exe']);

function scoreExclusion(category, value) {
  const val = String(value || '').trim().toLowerCase();
  const reasons = [];
  let severity = 'Rendah';

  if (category === 'Paths') {
    if (/^[a-z]:\\?$/.test(val)) {
      severity = 'Kritis';
      reasons.push('Seluruh drive dikecualikan dari pemindaian antivirus!');
    } else if (/^[a-z]:\\users\\?$/.test(val) || /\\appdata(\\(local|roaming))?\\?$/.test(val) || /\\temp\\?$/.test(val) || /\\downloads\\?$/.test(val) || /\\users\\public\\?$/.test(val)) {
      severity = 'Kritis';
      reasons.push('Folder rawan malware dikecualikan dari antivirus (teknik umum trojan).');
    } else if (val.startsWith('c:\\windows') || val.startsWith('c:\\programdata')) {
      severity = 'Tinggi';
      reasons.push('Folder sistem Windows dikecualikan dari pemindaian.');
    }
  } else if (category === 'Extensions') {
    const clean = val.startsWith('.') ? val : `.${val}`;
    if (['.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.scr', '.hta', '.msi'].includes(clean)) {
      severity = 'Kritis';
      reasons.push(`Ekstensi file eksekusi (${clean}) dikecualikan dari antivirus!`);
    }
  } else if (category === 'Processes') {
    if (['powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe'].some((p) => val.includes(p))) {
      severity = 'Kritis';
      reasons.push('Proses scripting sistem dikecualikan — sangat sering dimanfaatkan trojan.');
    }
  }

  return {
    suspicious: reasons.length > 0,
    severity,
    reason: reasons.join(' ') || 'Pengecualian kustom — pastikan Anda yang menambahkannya.'
  };
}

function scoreCommandOrPath(name, command, exePath) {
  const combined = `${name || ''} ${command || ''} ${exePath || ''}`;
  const reasons = [];
  let severity = 'Rendah';

  if (SUSPICIOUS_CMD_REGEX.test(combined)) {
    severity = 'Kritis';
    reasons.push('Menjalankan perintah tersembunyi/terenkode atau pengunduh jarak jauh.');
  }
  if (HACKTOOL_NAME_REGEX.test(combined)) {
    if (severity !== 'Kritis') severity = 'Tinggi';
    reasons.push('Nama menyerupai hacktool/keygen/trojan.');
  }
  if (RISKY_PATH_REGEX.test(combined)) {
    if (severity === 'Rendah') severity = 'Sedang';
    reasons.push('Berjalan dari lokasi berisiko tinggi (Temp/Public/Downloads/AppData).');
  }
  const baseName = (name || '').toLowerCase();
  const exeLower = (exePath || '').toLowerCase();
  if (SYSTEM_IMPERSONATION_NAMES.has(baseName) && exeLower && !exeLower.startsWith('c:\\windows\\')) {
    severity = 'Kritis';
    reasons.push('Menyamar sebagai proses inti Windows di luar folder C:\\Windows!');
  }

  return {
    suspicious: reasons.length > 0,
    severity,
    reason: reasons.join(' ') || 'Terlihat normal.'
  };
}

function isAdminPlaceholderExclusion(value) {
  const s = String(value || '').trim();
  return /^n\/a:/i.test(s) || /must be an administrator to view/i.test(s);
}

async function auditDefenderExclusionsDetailed() {
  const script = `
    $items = @()
    $seen = @{}
    function Add-ExItem($cat, $val, $src) {
      if (-not $val) { return }
      $key = "$cat|$($val.ToLower())"
      if ($seen.ContainsKey($key)) { return }
      $seen[$key] = $true
      $script:items += [pscustomobject]@{
        category = $cat
        value = [string]$val
        source = $src
      }
    }

    try {
      $pref = Get-MpPreference -ErrorAction Stop
      foreach ($v in @($pref.ExclusionPath)) { Add-ExItem 'Paths' $v 'Defender Preference' }
      foreach ($v in @($pref.ExclusionExtension)) { Add-ExItem 'Extensions' $v 'Defender Preference' }
      foreach ($v in @($pref.ExclusionProcess)) { Add-ExItem 'Processes' $v 'Defender Preference' }
    } catch {}

    foreach ($cat in @('Paths', 'Extensions', 'Processes', 'TemporaryPaths')) {
      $regPath = "HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\$cat"
      if (Test-Path $regPath) {
        try {
          $props = Get-ItemProperty -Path $regPath -ErrorAction Stop
          foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -notlike 'PS*') {
              Add-ExItem $cat $p.Name 'Registry'
            }
          }
        } catch {}
      }
    }

    $items | ConvertTo-Json -Depth 3 -Compress
  `;

  const res = await runPowerShellJson(script, { timeoutMs: 12000 });
  let requiresAdmin = false;
  const items = [];
  for (const item of toArray(res.data)) {
    if (isAdminPlaceholderExclusion(item.value)) {
      requiresAdmin = true;
      continue;
    }
    const score = scoreExclusion(item.category, item.value);
    items.push({
      category: item.category,
      value: item.value,
      source: item.source,
      suspicious: score.suspicious,
      severity: score.severity,
      reason: score.reason
    });
  }
  return { items, requiresAdmin };
}

async function auditDefenderExclusions() {
  const { items } = await auditDefenderExclusionsDetailed();
  return items;
}

async function removeDefenderExclusion(category, value) {
  if (!category || !value) {
    return { ok: false, error: 'Parameter exclusion tidak lengkap.' };
  }
  const script = `
    $cat = $env:MP_EX_CAT
    $val = $env:MP_EX_VAL
    $removed = $false
    $errMsg = ''

    try {
      if ($cat -eq 'Paths') { Remove-MpPreference -ExclusionPath $val -ErrorAction Stop; $removed = $true }
      elseif ($cat -eq 'Extensions') { Remove-MpPreference -ExclusionExtension $val -ErrorAction Stop; $removed = $true }
      elseif ($cat -eq 'Processes') { Remove-MpPreference -ExclusionProcess $val -ErrorAction Stop; $removed = $true }
    } catch {
      $errMsg = $_.Exception.Message
    }

    $regPath = "HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\$cat"
    if (Test-Path $regPath) {
      try {
        Remove-ItemProperty -Path $regPath -Name $val -ErrorAction Stop
        $removed = $true
      } catch {
        if (-not $errMsg) { $errMsg = $_.Exception.Message }
      }
    }

    if ($removed) { Write-Output 'REMOVED' } else { if (-not $errMsg) { $errMsg = 'Gagal menghapus exclusion. Jalankan sebagai Administrator.' }; [Console]::Error.WriteLine($errMsg); exit 1 }
  `;

  const res = await runPowerShell(script, {
    env: { MP_EX_CAT: category, MP_EX_VAL: value },
    timeoutMs: 12000
  });

  if (res.ok && res.stdout.includes('REMOVED')) {
    return { ok: true, message: `Exclusion "${value}" berhasil dihapus.` };
  }
  return {
    ok: false,
    needsAdmin: /access|denied|unauthorized|privilege/i.test(res.stderr || ''),
    error: res.stderr || 'Gagal menghapus exclusion. Pastikan aplikasi berjalan sebagai Administrator.'
  };
}

async function auditStartupItems() {
  const script = `
    $items = @()
    $regKeys = @(
      'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
      'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
      'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
      'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
      'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run'
    )

    foreach ($rk in $regKeys) {
      if (Test-Path $rk) {
        try {
          $props = Get-ItemProperty -Path $rk -ErrorAction Stop
          foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -notlike 'PS*') {
              $items += [pscustomobject]@{
                kind = 'registry'
                name = [string]$p.Name
                command = [string]$p.Value
                location = $rk
              }
            }
          }
        } catch {}
      }
    }

    $startupDirs = @(
      [Environment]::GetFolderPath('Startup'),
      [Environment]::GetFolderPath('CommonStartup')
    )
    $wsh = $null
    try { $wsh = New-Object -ComObject WScript.Shell } catch {}

    foreach ($dir in $startupDirs) {
      if ($dir -and (Test-Path $dir)) {
        Get-ChildItem -Path $dir -File -ErrorAction SilentlyContinue | ForEach-Object {
          $cmd = $_.FullName
          if ($_.Extension -eq '.lnk' -and $wsh) {
            try {
              $sc = $wsh.CreateShortcut($_.FullName)
              $cmd = "$($sc.TargetPath) $($sc.Arguments)".Trim()
            } catch {}
          }
          $items += [pscustomobject]@{
            kind = 'file'
            name = $_.Name
            command = [string]$cmd
            location = $_.FullName
          }
        }
      }
    }

    $items | ConvertTo-Json -Depth 3 -Compress
  `;

  const res = await runPowerShellJson(script, { timeoutMs: 15000 });
  return toArray(res.data).map((item) => {
    const score = scoreCommandOrPath(item.name, item.command, item.kind === 'file' ? item.location : '');
    return {
      ...item,
      suspicious: score.suspicious,
      severity: score.severity,
      reason: score.reason
    };
  });
}

async function removeStartupItem(item) {
  if (!item || !item.location) {
    return { ok: false, error: 'Item startup tidak valid.' };
  }
  const script = `
    $kind = $env:MP_SU_KIND
    $loc = $env:MP_SU_LOC
    $name = $env:MP_SU_NAME
    try {
      if ($kind -eq 'registry') {
        Remove-ItemProperty -Path $loc -Name $name -ErrorAction Stop
      } elseif ($kind -eq 'file') {
        Remove-Item -LiteralPath $loc -Force -ErrorAction Stop
      } else {
        throw 'Jenis startup tidak dikenal.'
      }
      Write-Output 'REMOVED'
    } catch {
      [Console]::Error.WriteLine($_.Exception.Message)
      exit 1
    }
  `;

  const res = await runPowerShell(script, {
    env: { MP_SU_KIND: item.kind, MP_SU_LOC: item.location, MP_SU_NAME: item.name || '' },
    timeoutMs: 12000
  });

  if (res.ok && res.stdout.includes('REMOVED')) {
    return { ok: true, message: `Entri startup "${item.name}" berhasil dihapus.` };
  }
  return {
    ok: false,
    needsAdmin: /access|denied|unauthorized/i.test(res.stderr || ''),
    error: res.stderr || 'Gagal menghapus item startup.'
  };
}

async function auditScheduledTasks() {
  const script = `
    $items = @()
    try {
      $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\\Microsoft\\Windows\\*' }
      foreach ($t in $tasks) {
        $actStr = @()
        foreach ($a in @($t.Actions)) {
          if ($a.Execute) {
            $actStr += ("$($a.Execute) $($a.Arguments)").Trim()
          }
        }
        $items += [pscustomobject]@{
          taskName = [string]$t.TaskName
          taskPath = [string]$t.TaskPath
          state = [string]$t.State
          author = [string]$t.Author
          command = ($actStr -join ' | ')
        }
      }
    } catch {}
    $items | ConvertTo-Json -Depth 3 -Compress
  `;

  const res = await runPowerShellJson(script, { timeoutMs: 20000 });
  return toArray(res.data).map((item) => {
    const score = scoreCommandOrPath(item.taskName, item.command, '');
    return {
      ...item,
      suspicious: score.suspicious,
      severity: score.severity,
      reason: score.reason
    };
  });
}

async function manageScheduledTask(taskPath, taskName, action) {
  if (!taskName || !['disable', 'delete'].includes(action)) {
    return { ok: false, error: 'Parameter tugas terjadwal tidak valid.' };
  }

  const script = `
    $tp = $env:MP_TASK_PATH
    $tn = $env:MP_TASK_NAME
    $act = $env:MP_TASK_ACTION
    try {
      if ($act -eq 'disable') {
        Disable-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop | Out-Null
      } else {
        Unregister-ScheduledTask -TaskPath $tp -TaskName $tn -Confirm:$false -ErrorAction Stop
      }
      Write-Output 'OK'
    } catch {
      [Console]::Error.WriteLine($_.Exception.Message)
      exit 1
    }
  `;

  const res = await runPowerShell(script, {
    env: { MP_TASK_PATH: taskPath || '\\', MP_TASK_NAME: taskName, MP_TASK_ACTION: action },
    timeoutMs: 15000
  });

  if (res.ok && res.stdout.includes('OK')) {
    return {
      ok: true,
      message: action === 'disable'
        ? `Tugas "${taskName}" berhasil dinonaktifkan.`
        : `Tugas "${taskName}" berhasil dihapus.`
    };
  }
  return {
    ok: false,
    needsAdmin: /access|denied|unauthorized/i.test(res.stderr || ''),
    error: res.stderr || 'Gagal mengelola tugas terjadwal.'
  };
}

async function auditSuspiciousProcesses() {
  const script = `
    $items = @()
    try {
      $procs = Get-CimInstance Win32_Process -ErrorAction Stop
      foreach ($p in $procs) {
        $items += [pscustomobject]@{
          pid = [int]$p.ProcessId
          name = [string]$p.Name
          executablePath = [string]$p.ExecutablePath
          commandLine = [string]$p.CommandLine
        }
      }
    } catch {}
    $items | ConvertTo-Json -Depth 3 -Compress
  `;

  const res = await runPowerShellJson(script, { timeoutMs: 15000 });
  return toArray(res.data).map((item) => {
    // Abaikan proses Minipul Defender / Electron sendiri agar tidak self-flag
    const lowerCmd = (item.commandLine || '').toLowerCase();
    const isSelf = item.pid === process.pid || lowerCmd.includes('minipul_defender') || lowerCmd.includes('minipul defender');
    if (isSelf) {
      return {
        ...item,
        suspicious: false,
        severity: 'Rendah',
        reason: 'Proses Minipul Defender.'
      };
    }

    const score = scoreCommandOrPath(item.name, item.commandLine, item.executablePath);
    return {
      ...item,
      suspicious: score.suspicious,
      severity: score.severity,
      reason: score.reason
    };
  });
}

async function terminateProcess(pid) {
  const numericPid = Number(pid);
  if (!Number.isInteger(numericPid) || numericPid <= 4) {
    return { ok: false, error: 'PID proses tidak valid atau proses sistem dilindungi.' };
  }
  const res = await runPowerShell(
    'try { Stop-Process -Id ([int]$env:MP_KILL_PID) -Force -ErrorAction Stop; Write-Output "KILLED" } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }',
    { env: { MP_KILL_PID: String(numericPid) }, timeoutMs: 10000 }
  );

  if (res.ok && res.stdout.includes('KILLED')) {
    return { ok: true, message: `Proses PID ${numericPid} berhasil dihentikan.` };
  }
  return {
    ok: false,
    needsAdmin: /access|denied|unauthorized/i.test(res.stderr || ''),
    error: res.stderr || `Gagal menghentikan proses PID ${numericPid}.`
  };
}

async function runFullAudit() {
  const [exResult, startup, tasks, processes] = await Promise.all([
    auditDefenderExclusionsDetailed(),
    auditStartupItems(),
    auditScheduledTasks(),
    auditSuspiciousProcesses()
  ]);
  const exclusions = exResult.items;
  const exclusionsRequireAdmin = exResult.requiresAdmin;

  const sortSuspiciousFirst = (a, b) => {
    if (a.suspicious !== b.suspicious) return a.suspicious ? -1 : 1;
    const rank = { Kritis: 3, Tinggi: 2, Sedang: 1, Rendah: 0 };
    return (rank[b.severity] || 0) - (rank[a.severity] || 0);
  };

  exclusions.sort(sortSuspiciousFirst);
  startup.sort(sortSuspiciousFirst);
  tasks.sort(sortSuspiciousFirst);
  processes.sort(sortSuspiciousFirst);

  const summary = {
    exclusionsTotal: exclusions.length,
    exclusionsSuspicious: exclusions.filter((i) => i.suspicious).length,
    startupTotal: startup.length,
    startupSuspicious: startup.filter((i) => i.suspicious).length,
    tasksTotal: tasks.length,
    tasksSuspicious: tasks.filter((i) => i.suspicious).length,
    processesTotal: processes.length,
    processesSuspicious: processes.filter((i) => i.suspicious).length
  };
  summary.totalSuspicious =
    summary.exclusionsSuspicious +
    summary.startupSuspicious +
    summary.tasksSuspicious +
    summary.processesSuspicious;

  return {
    auditedAt: new Date().toISOString(),
    exclusionsRequireAdmin,
    summary,
    exclusions,
    startup,
    tasks,
    processes
  };
}

module.exports = {
  auditDefenderExclusions,
  auditDefenderExclusionsDetailed,
  removeDefenderExclusion,
  auditStartupItems,
  removeStartupItem,
  auditScheduledTasks,
  manageScheduledTask,
  auditSuspiciousProcesses,
  terminateProcess,
  runFullAudit
};
