'use strict';

const state = {
  view: 'dashboard',
  systemStatus: null,
  isScanning: false,
  scanResults: [],
  defenderThreats: [],
  auditData: null,
  auditTab: 'exclusions',
  guardStatus: null,
  quarantineItems: [],
  settings: null,
  history: []
};

const VIEW_META = {
  dashboard: {
    title: 'Beranda Keamanan',
    subtitle: 'Ringkasan status antivirus, Windows Defender, dan proteksi sistem laptop Anda.'
  },
  scan: {
    title: 'Pemindaian Virus & Trojan',
    subtitle: 'Pindai file, folder, flashdisk/USB, atau seluruh sistem dengan Dual-Engine Minipul + Windows Defender.'
  },
  audit: {
    title: 'Audit Persistensi Trojan',
    subtitle: 'Periksa celah yang sering dimanfaatkan trojan untuk bersembunyi dan aktif kembali setelah restart.'
  },
  guard: {
    title: 'Proteksi Otomatis',
    subtitle: 'Pengamanan real-time, auto-hapus file/folder malware, auto-scan USB, dan jadwal pembersihan.'
  },
  quarantine: {
    title: 'Ruang Karantina Aman',
    subtitle: 'Kelola file mencurigakan yang telah diisolasi dan dienkripsi menggunakan AES-256-GCM.'
  },
  settings: {
    title: 'Riwayat & Pengaturan',
    subtitle: 'Konfigurasi auto-start, daftar pengecualian (whitelist), uji deteksi aman, dan log aktivitas.'
  }
};

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDate(iso) {
  if (!iso) return '-';
  try {
    return new Date(iso).toLocaleString('id-ID', {
      day: '2-digit', month: 'short', year: 'numeric',
      hour: '2-digit', minute: '2-digit'
    });
  } catch {
    return String(iso);
  }
}

function severityClass(sev) {
  const s = String(sev || '').toLowerCase();
  if (s.includes('kritis')) return 'kritis';
  if (s.includes('tinggi')) return 'tinggi';
  if (s.includes('sedang')) return 'sedang';
  if (s.includes('aman')) return 'aman';
  if (s.includes('rendah')) return 'rendah';
  return 'info';
}

function showToast(message, type = 'success') {
  const wrap = document.getElementById('toastContainer');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function confirmDialog(title, message, confirmLabel = 'Ya, Lanjutkan') {
  return new Promise((resolve) => {
    const backdrop = document.getElementById('confirmModal');
    const titleEl = document.getElementById('modalTitle');
    const msgEl = document.getElementById('modalMessage');
    const btnOk = document.getElementById('modalConfirm');
    const btnCancel = document.getElementById('modalCancel');

    titleEl.textContent = title;
    msgEl.textContent = message;
    btnOk.textContent = confirmLabel;
    backdrop.classList.remove('hidden');

    const cleanup = (result) => {
      backdrop.classList.add('hidden');
      btnOk.onclick = null;
      btnCancel.onclick = null;
      resolve(result);
    };

    btnOk.onclick = () => cleanup(true);
    btnCancel.onclick = () => cleanup(false);
  });
}

function switchView(viewName) {
  if (!VIEW_META[viewName]) return;
  state.view = viewName;

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === viewName);
  });
  document.querySelectorAll('.view').forEach((sec) => {
    sec.classList.toggle('active', sec.id === `view-${viewName}`);
  });

  document.getElementById('pageTitle').textContent = VIEW_META[viewName].title;
  document.getElementById('pageSubtitle').textContent = VIEW_META[viewName].subtitle;

  if (viewName === 'quarantine') loadQuarantine();
  if (viewName === 'settings') { loadSettings(); loadHistory(); }
  if (viewName === 'guard') loadGuardStatus();
  if (viewName === 'scan') loadDefenderThreats();
}

function updateNavBadges() {
  const activeDefCount = state.defenderThreats.filter((t) => (t.stillActive !== undefined ? t.stillActive : t.isActive)).length;
  const threatCount = state.scanResults.length + activeDefCount;
  const scanBadge = document.getElementById('navScanBadge');
  scanBadge.textContent = threatCount;
  scanBadge.classList.toggle('hidden', threatCount === 0);

  const auditCount = state.auditData ? state.auditData.summary.totalSuspicious : 0;
  const auditBadge = document.getElementById('navAuditBadge');
  auditBadge.textContent = auditCount;
  auditBadge.classList.toggle('hidden', auditCount === 0);

  const qCount = state.quarantineItems.length;
  const qBadge = document.getElementById('navQuarantineBadge');
  qBadge.textContent = qCount;
  qBadge.classList.toggle('hidden', qCount === 0);

  const dot = document.getElementById('navGuardDot');
  dot.classList.toggle('active', Boolean(state.guardStatus && state.guardStatus.isActive));

  document.getElementById('metricThreats').textContent = threatCount;
  const qMetric = document.getElementById('metricQuarantine');
  if (qMetric) qMetric.textContent = qCount;
  const autoMetric = document.getElementById('metricAutoCleaned');
  if (autoMetric && state.guardStatus) {
    autoMetric.textContent = Number(state.guardStatus.totalAutoCleaned || 0).toLocaleString('id-ID');
  }
}

function renderHeroAndStatus() {
  const sys = state.systemStatus;
  if (!sys) return;

  const privVal = document.getElementById('privilegeValue');
  const btnElev = document.getElementById('btnElevateAdmin');
  if (sys.isAdmin) {
    privVal.textContent = 'Administrator (Penuh)';
    privVal.style.color = '#10b981';
    btnElev.classList.add('hidden');
  } else {
    privVal.textContent = 'User Standar';
    privVal.style.color = '#f59e0b';
    btnElev.classList.remove('hidden');
  }

  document.getElementById('osBadge').textContent = `Windows ${sys.osInfo.release} (${sys.osInfo.arch})`;

  // Hero Banner
  const activeDefThreats = state.defenderThreats.filter((t) => (t.stillActive !== undefined ? t.stillActive : t.isActive)).length;
  const totalActiveThreats = state.scanResults.length + activeDefThreats;
  const banner = document.getElementById('heroBanner');
  const heroTitle = document.getElementById('heroTitle');
  const heroDesc = document.getElementById('heroDesc');
  banner.className = 'hero-banner';

  if (totalActiveThreats > 0) {
    banner.classList.add('danger');
    heroTitle.textContent = `Peringatan! Ditemukan ${totalActiveThreats} ancaman yang perlu ditangani`;
    heroDesc.textContent = 'Buka tab Pemindaian untuk mengkarantina atau menghapus ancaman aktif dari sistem Anda.';
  } else if (!sys.defender.isActive && !sys.otherActiveAv) {
    banner.classList.add('warn');
    heroTitle.textContent = 'Proteksi Antivirus Sistem Perlu Diperhatikan';
    heroDesc.textContent = 'Windows Defender sedang tidak aktif dan tidak ada antivirus pihak ketiga aktif yang terdeteksi.';
  } else if (sys.defender.isPassive && sys.otherActiveAv) {
    banner.classList.add('safe');
    heroTitle.textContent = 'Laptop Dilindungi Proteksi Ganda';
    heroDesc.textContent = `${sys.otherActiveAv} aktif sebagai antivirus utama. Minipul Defender aktif mendampingi dengan Folder Guard, Scan, dan Audit Trojan.`;
  } else {
    banner.classList.add('safe');
    heroTitle.textContent = 'Sistem Laptop Anda Terlindungi';
    heroDesc.textContent = 'Windows Defender dan Minipul Engine siap memantau dan membersihkan ancaman.';
  }

  // System Status List
  const rows = [];
  if (sys.antivirusProducts && sys.antivirusProducts.length > 0) {
    for (const av of sys.antivirusProducts) {
      rows.push({
        title: av.displayName,
        sub: av.isEnabled
          ? (av.isUpToDate ? 'Aktif & definisi mutakhir' : 'Aktif — definisi perlu diperbarui')
          : 'Tidak aktif / mode pasif',
        badge: av.isEnabled ? 'Aktif' : 'Pasif',
        badgeClass: av.isEnabled ? 'safe' : 'info'
      });
    }
  } else {
    rows.push({
      title: 'Windows Security Center',
      sub: 'Tidak ada produk antivirus terdaftar yang terbaca',
      badge: 'Perlu Cek',
      badgeClass: 'warn'
    });
  }

  const defSub = sys.defender.isActive
    ? `Real-time: ${sys.defender.realTimeProtectionEnabled ? 'Aktif' : 'Mati'} • Versi: ${sys.defender.signatureVersion || '-'}`
    : (sys.defender.isPassive
        ? `Mode pasif otomatis (karena ${sys.otherActiveAv} sedang aktif)`
        : `Layanan WinDefend: ${sys.defender.serviceStatus}`);
  rows.push({
    title: 'Windows Defender Engine',
    sub: defSub,
    badge: sys.defender.isActive ? 'Aktif' : (sys.defender.isPassive ? 'Pasif' : 'Nonaktif'),
    badgeClass: sys.defender.isActive ? 'safe' : (sys.defender.isPassive ? 'info' : 'warn')
  });

  const fwOn = sys.firewall.domain || sys.firewall.private || sys.firewall.public;
  rows.push({
    title: 'Windows Firewall',
    sub: `Domain: ${sys.firewall.domain ? 'On' : 'Off'} • Private: ${sys.firewall.private ? 'On' : 'Off'} • Public: ${sys.firewall.public ? 'On' : 'Off'}`,
    badge: fwOn ? 'Aktif' : 'Nonaktif',
    badgeClass: fwOn ? 'safe' : 'danger'
  });

  rows.push({
    title: 'User Account Control (UAC)',
    sub: 'Mencegah aplikasi diam-diam mengubah pengaturan sistem',
    badge: sys.uacEnabled ? 'Aktif' : 'Nonaktif',
    badgeClass: sys.uacEnabled ? 'safe' : 'warn'
  });

  document.getElementById('systemStatusList').innerHTML = rows.map((r) => `
    <div class="status-row">
      <div>
        <div class="status-row-title">${esc(r.title)}</div>
        <div class="status-row-sub">${esc(r.sub)}</div>
      </div>
      <span class="badge ${r.badgeClass}">${esc(r.badge)}</span>
    </div>
  `).join('');
}

function renderRecentHistory(containerId, limit = 8) {
  const el = document.getElementById(containerId);
  const items = state.history.slice(0, limit);
  if (!items.length) {
    el.innerHTML = '<div class="empty-inline">Belum ada aktivitas tercatat.</div>';
    return;
  }
  el.innerHTML = items.map((item) => `
    <div class="activity-item">
      <div>
        <div class="activity-title">
          <span class="badge ${severityClass(item.severity)}" style="margin-right:6px;">${esc(item.severity)}</span>
          ${esc(item.title)}
        </div>
        <div class="activity-detail">${esc(item.detail)}</div>
      </div>
      <div class="activity-time">${esc(formatDate(item.timestamp))}</div>
    </div>
  `).join('');
}

function renderScanResults() {
  const container = document.getElementById('scanResultsList');
  const btnAll = document.getElementById('btnQuarantineAll');
  const localFileThreats = state.scanResults.filter((t) => t.source === 'Minipul Engine');
  btnAll.classList.toggle('hidden', localFileThreats.length === 0);

  if (!state.scanResults.length) {
    container.innerHTML = '<div class="empty-state">Tidak ada ancaman ditemukan pada daftar hasil pemindaian saat ini.</div>';
    updateNavBadges();
    renderHeroAndStatus();
    return;
  }

  container.innerHTML = state.scanResults.map((t, idx) => {
    const isDefender = t.source === 'Windows Defender';
    return `
      <div class="threat-item ${severityClass(t.severity)}">
        <div class="threat-info">
          <div class="threat-head">
            <span class="badge ${severityClass(t.severity)}">${esc(t.severity)}</span>
            <span class="threat-name">${esc(t.threatName)}</span>
            <span class="badge info">${esc(t.source)}</span>
          </div>
          <div class="threat-path">${esc(t.filePath)}</div>
          <div class="threat-reason">${esc(t.reason)}</div>
        </div>
        <div class="threat-actions">
          ${isDefender
            ? `<button class="btn btn-amber btn-sm" data-def-remediate="1">Atasi di Defender</button>`
            : `
              <button class="btn btn-primary btn-sm" data-threat-action="quarantine" data-idx="${idx}">Karantina</button>
              <button class="btn btn-danger btn-sm" data-threat-action="delete" data-idx="${idx}">Hapus</button>
              <button class="btn btn-ghost btn-sm" data-threat-action="whitelist" data-idx="${idx}">Abaikan</button>
            `}
        </div>
      </div>
    `;
  }).join('');

  container.querySelectorAll('[data-threat-action]').forEach((btn) => {
    btn.addEventListener('click', () => handleThreatAction(btn.dataset.threatAction, Number(btn.dataset.idx)));
  });
  container.querySelectorAll('[data-def-remediate]').forEach((btn) => {
    btn.addEventListener('click', remediateDefender);
  });

  updateNavBadges();
  renderHeroAndStatus();
}

async function handleThreatAction(action, idx) {
  const threat = state.scanResults[idx];
  if (!threat) return;

  if (action === 'quarantine') {
    const res = await window.minipul.quarantineThreat(threat);
    if (res.ok) {
      state.scanResults.splice(idx, 1);
      showToast(`Berhasil dikarantina: ${threat.fileName}`, 'success');
      await loadQuarantine();
      await loadHistory();
      renderScanResults();
    } else {
      showToast(res.error || 'Gagal mengkarantina file.', 'error');
    }
  } else if (action === 'delete') {
    const ok = await confirmDialog(
      'Hapus File Permanen',
      `File "${threat.fileName}" akan dihapus permanen dan tidak bisa dipulihkan. Lanjutkan?`,
      'Hapus Permanen'
    );
    if (!ok) return;
    const res = await window.minipul.deleteThreatFile(threat.filePath);
    if (res.ok) {
      state.scanResults.splice(idx, 1);
      showToast(`File dihapus: ${threat.fileName}`, 'success');
      await loadHistory();
      renderScanResults();
    } else {
      showToast(res.error || 'Gagal menghapus file.', 'error');
    }
  } else if (action === 'whitelist') {
    const res = await window.minipul.whitelistThreat(threat);
    if (res.ok) {
      state.scanResults.splice(idx, 1);
      showToast(`Ditambahkan ke pengecualian: ${threat.fileName}`, 'warn');
      await loadSettings();
      await loadHistory();
      renderScanResults();
    }
  }
}

async function quarantineAllThreats() {
  const targets = state.scanResults.filter((t) => t.source === 'Minipul Engine');
  if (!targets.length) return;
  const ok = await confirmDialog(
    'Karantina Semua Ancaman',
    `Sebanyak ${targets.length} file akan dienkripsi dan dipindahkan ke Ruang Karantina. Lanjutkan?`,
    'Karantina Semua'
  );
  if (!ok) return;

  let success = 0;
  let failed = 0;
  const remaining = [];
  for (const t of state.scanResults) {
    if (t.source !== 'Minipul Engine') {
      remaining.push(t);
      continue;
    }
    const res = await window.minipul.quarantineThreat(t);
    if (res.ok) success += 1;
    else {
      failed += 1;
      remaining.push(t);
    }
  }
  state.scanResults = remaining;
  renderScanResults();
  await loadQuarantine();
  await loadHistory();
  showToast(`${success} file dikarantina${failed ? `, ${failed} gagal` : ''}.`, failed ? 'warn' : 'success');
}

function renderDefenderThreats(payload) {
  const listEl = document.getElementById('defenderThreatsList');
  const subEl = document.getElementById('defenderThreatsSub');
  const btnRem = document.getElementById('btnRemediateDefender');

  if (!payload || !payload.available) {
    state.defenderThreats = [];
    subEl.textContent = (payload && payload.reason) || 'Windows Defender sedang tidak aktif.';
    btnRem.classList.add('hidden');
    listEl.innerHTML = `<div class="empty-inline">${esc(subEl.textContent)}</div>`;
    updateNavBadges();
    renderHeroAndStatus();
    return;
  }

  state.defenderThreats = payload.threats || [];
  const activeItems = state.defenderThreats.filter((t) => (t.stillActive !== undefined ? t.stillActive : t.isActive));
  const historicalItems = state.defenderThreats.filter((t) => !(t.stillActive !== undefined ? t.stillActive : t.isActive));
  const activeCount = activeItems.length;
  btnRem.classList.toggle('hidden', activeCount === 0);

  if (activeCount > 0) {
    subEl.textContent = `${activeCount} ancaman aktif perlu tindakan pembersihan Windows Defender.`;
  } else if (historicalItems.length > 0) {
    subEl.textContent = `Tidak ada ancaman aktif. ${historicalItems.length} catatan di bawah adalah riwayat lama yang filenya sudah terhapus/dikarantina.`;
  } else {
    subEl.textContent = 'Tidak ada ancaman aktif yang dilaporkan Windows Defender.';
  }

  if (!state.defenderThreats.length) {
    listEl.innerHTML = '<div class="empty-inline">Bersih — tidak ada ancaman aktif tercatat di Windows Defender.</div>';
  } else {
    listEl.innerHTML = state.defenderThreats.map((t) => {
      const isReallyActive = t.stillActive !== undefined ? Boolean(t.stillActive) : Boolean(t.isActive);
      const sevBadgeClass = isReallyActive ? severityClass(t.severity) : 'rendah';
      const statusBadgeClass = isReallyActive ? 'kritis' : 'aman';
      const statusLabel = isReallyActive ? 'Aktif' : 'Sudah Dibersihkan';
      const pathText = (t.existingFiles && t.existingFiles[0]) || (t.filePaths && t.filePaths[0]) || (t.resources || []).join(' | ') || '-';
      const noteText = isReallyActive
        ? `Terdeteksi: ${formatDate(t.initialDetectionTime)}${t.fileExistsOnDisk ? ' • File masih ada di disk' : ''}`
        : `Riwayat lama Windows Defender (${formatDate(t.initialDetectionTime)}) — file sudah tidak ada di disk.`;
      return `
        <div class="threat-item">
          <div class="threat-info">
            <div class="threat-head">
              <span class="badge ${sevBadgeClass}">${esc(t.severity)}</span>
              <span class="threat-name">${esc(t.threatName)}</span>
              <span class="badge ${statusBadgeClass}">${statusLabel}</span>
            </div>
            <div class="threat-path">${esc(pathText)}</div>
            <div class="threat-reason">${esc(noteText)}</div>
          </div>
        </div>
      `;
    }).join('');
  }

  updateNavBadges();
  renderHeroAndStatus();
}

async function loadDefenderThreats() {
  try {
    const res = await window.minipul.getDefenderThreats();
    renderDefenderThreats(res);
  } catch (err) {
    showToast(`Gagal membaca ancaman Defender: ${err.message}`, 'error');
  }
}

async function remediateDefender() {
  const res = await window.minipul.remediateDefenderThreats();
  showToast(res.message, res.ok ? 'success' : 'error');
  await loadDefenderThreats();
  await loadHistory();
}

async function startScan(mode) {
  if (state.isScanning) {
    showToast('Pemindaian sedang berlangsung.', 'warn');
    return;
  }

  let targetPath = null;
  if (mode === 'folder') {
    targetPath = await window.minipul.pickFolder();
    if (!targetPath) return;
    mode = 'custom';
  } else if (mode === 'file') {
    targetPath = await window.minipul.pickFile();
    if (!targetPath) return;
    mode = 'custom';
  }

  switchView('scan');
  state.isScanning = true;
  state.scanResults = [];
  renderScanResults();

  document.getElementById('scanProgressCard').classList.remove('hidden');
  document.getElementById('scanNoteBar').classList.add('hidden');
  document.getElementById('scanProgressTitle').textContent =
    mode === 'full' ? 'Memindai seluruh drive...' :
    mode === 'custom' ? `Memindai target: ${targetPath}` :
    'Menjalankan Scan Cepat...';
  document.getElementById('scanCount').textContent = '0';
  document.getElementById('scanThreatCount').textContent = '0';
  document.getElementById('scanElapsed').textContent = '0 dtk';
  document.getElementById('scanCurrentFile').textContent = 'Menyiapkan daftar file...';
  document.getElementById('scanResultsSubtitle').textContent = 'Pemindaian sedang berjalan...';

  const result = await window.minipul.startScan({ type: mode, targetPath });
  if (!result.ok) {
    state.isScanning = false;
    document.getElementById('scanProgressCard').classList.add('hidden');
    showToast(result.error || 'Pemindaian gagal dijalankan.', 'error');
  }
}

function renderAudit() {
  const data = state.auditData;
  const container = document.getElementById('auditTableContainer');
  if (!data) {
    container.innerHTML = '<div class="empty-state">Klik <strong>Mulai Audit Sistem</strong> untuk memeriksa celah persistensi trojan di laptop Anda.</div>';
    return;
  }

  const s = data.summary;
  document.getElementById('sumExclusions').textContent = `${s.exclusionsSuspicious} / ${s.exclusionsTotal}`;
  document.getElementById('sumStartup').textContent = `${s.startupSuspicious} / ${s.startupTotal}`;
  document.getElementById('sumTasks').textContent = `${s.tasksSuspicious} / ${s.tasksTotal}`;
  document.getElementById('sumProcesses').textContent = `${s.processesSuspicious} / ${s.processesTotal}`;

  document.getElementById('cntExclusions').textContent = s.exclusionsSuspicious || s.exclusionsTotal;
  document.getElementById('cntStartup').textContent = s.startupSuspicious || s.startupTotal;
  document.getElementById('cntTasks').textContent = s.tasksSuspicious || s.tasksTotal;
  document.getElementById('cntProcesses').textContent = s.processesSuspicious || s.processesTotal;

  const onlySuspicious = document.getElementById('chkSuspiciousOnly').checked;
  const rawList = data[state.auditTab] || [];
  const items = onlySuspicious ? rawList.filter((i) => i.suspicious) : rawList;

  if (!items.length) {
    if (state.auditTab === 'exclusions' && data.exclusionsRequireAdmin) {
      container.innerHTML = '<div class="empty-state">Hak Administrator diperlukan untuk melihat dan mengelola daftar Exclusion Windows Defender. Klik <strong>Jalankan sebagai Admin</strong> di pojok kiri bawah.</div>';
    } else {
      container.innerHTML = `<div class="empty-state">${onlySuspicious ? 'Bagus! Tidak ada item mencurigakan pada kategori ini.' : 'Tidak ada item ditemukan.'}</div>`;
    }
    updateNavBadges();
    return;
  }

  if (state.auditTab === 'exclusions') {
    container.innerHTML = `
      <table class="audit-table">
        <thead><tr><th>Risiko</th><th>Kategori</th><th>Nilai Exclusion</th><th>Catatan</th><th>Aksi</th></tr></thead>
        <tbody>
          ${items.map((item, i) => `
            <tr>
              <td><span class="badge ${item.suspicious ? severityClass(item.severity) : 'aman'}">${item.suspicious ? esc(item.severity) : 'Normal'}</span></td>
              <td>${esc(item.category)}</td>
              <td class="mono">${esc(item.value)}</td>
              <td>${esc(item.reason)}</td>
              <td><button class="btn btn-danger btn-xs" data-ex-idx="${i}">Hapus</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
    container.querySelectorAll('[data-ex-idx]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const target = items[Number(btn.dataset.exIdx)];
        const ok = await confirmDialog('Hapus Exclusion Defender', `Hapus pengecualian "${target.value}" (${target.category})?`, 'Hapus');
        if (!ok) return;
        const res = await window.minipul.removeExclusion(target.category, target.value);
        showToast(res.ok ? res.message : res.error, res.ok ? 'success' : 'error');
        if (res.ok) runAudit();
      });
    });
  } else if (state.auditTab === 'startup') {
    container.innerHTML = `
      <table class="audit-table">
        <thead><tr><th>Risiko</th><th>Nama</th><th>Perintah</th><th>Lokasi</th><th>Aksi</th></tr></thead>
        <tbody>
          ${items.map((item, i) => `
            <tr>
              <td><span class="badge ${item.suspicious ? severityClass(item.severity) : 'aman'}">${item.suspicious ? esc(item.severity) : 'Normal'}</span></td>
              <td><strong>${esc(item.name)}</strong><div class="status-row-sub">${esc(item.reason)}</div></td>
              <td class="mono">${esc(item.command)}</td>
              <td class="mono">${esc(item.location)}</td>
              <td><button class="btn btn-danger btn-xs" data-su-idx="${i}">Hapus</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
    container.querySelectorAll('[data-su-idx]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const target = items[Number(btn.dataset.suIdx)];
        const ok = await confirmDialog('Hapus Startup Item', `Hapus "${target.name}" dari daftar startup otomatis Windows?`, 'Hapus');
        if (!ok) return;
        const res = await window.minipul.removeStartupItem(target);
        showToast(res.ok ? res.message : res.error, res.ok ? 'success' : 'error');
        if (res.ok) runAudit();
      });
    });
  } else if (state.auditTab === 'tasks') {
    container.innerHTML = `
      <table class="audit-table">
        <thead><tr><th>Risiko</th><th>Nama Tugas</th><th>Status</th><th>Perintah</th><th>Aksi</th></tr></thead>
        <tbody>
          ${items.map((item, i) => `
            <tr>
              <td><span class="badge ${item.suspicious ? severityClass(item.severity) : 'aman'}">${item.suspicious ? esc(item.severity) : 'Normal'}</span></td>
              <td><strong>${esc(item.taskName)}</strong><div class="status-row-sub">${esc(item.taskPath)} • ${esc(item.reason)}</div></td>
              <td>${esc(item.state)}</td>
              <td class="mono">${esc(item.command || '-')}</td>
              <td style="white-space:nowrap;">
                <button class="btn btn-amber btn-xs" data-tk-action="disable" data-tk-idx="${i}">Nonaktifkan</button>
                <button class="btn btn-danger btn-xs" data-tk-action="delete" data-tk-idx="${i}">Hapus</button>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
    container.querySelectorAll('[data-tk-action]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const target = items[Number(btn.dataset.tkIdx)];
        const act = btn.dataset.tkAction;
        const ok = await confirmDialog(
          act === 'disable' ? 'Nonaktifkan Tugas Terjadwal' : 'Hapus Tugas Terjadwal',
          `${act === 'disable' ? 'Nonaktifkan' : 'Hapus'} tugas "${target.taskName}"?`,
          act === 'disable' ? 'Nonaktifkan' : 'Hapus'
        );
        if (!ok) return;
        const res = await window.minipul.manageTask(target.taskPath, target.taskName, act);
        showToast(res.ok ? res.message : res.error, res.ok ? 'success' : 'error');
        if (res.ok) runAudit();
      });
    });
  } else {
    container.innerHTML = `
      <table class="audit-table">
        <thead><tr><th>Risiko</th><th>Proses (PID)</th><th>Path / Command Line</th><th>Catatan</th><th>Aksi</th></tr></thead>
        <tbody>
          ${items.map((item, i) => `
            <tr>
              <td><span class="badge ${item.suspicious ? severityClass(item.severity) : 'aman'}">${item.suspicious ? esc(item.severity) : 'Normal'}</span></td>
              <td><strong>${esc(item.name)}</strong><div class="status-row-sub">PID ${esc(item.pid)}</div></td>
              <td class="mono">${esc(item.executablePath || '-')}${item.commandLine ? `<div class="status-row-sub">${esc(item.commandLine.slice(0, 180))}</div>` : ''}</td>
              <td>${esc(item.reason)}</td>
              <td><button class="btn btn-danger btn-xs" data-pr-idx="${i}">Hentikan</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
    container.querySelectorAll('[data-pr-idx]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const target = items[Number(btn.dataset.prIdx)];
        const ok = await confirmDialog('Hentikan Proses', `Paksa hentikan proses "${target.name}" (PID ${target.pid})?`, 'Hentikan');
        if (!ok) return;
        const res = await window.minipul.killProcess(target.pid);
        showToast(res.ok ? res.message : res.error, res.ok ? 'success' : 'error');
        if (res.ok) runAudit();
      });
    });
  }

  updateNavBadges();
}

async function runAudit() {
  const btn = document.getElementById('btnRunAudit');
  btn.disabled = true;
  btn.textContent = 'Mengaudit sistem...';
  try {
    state.auditData = await window.minipul.runAudit();
    renderAudit();
    await loadHistory();
    const total = state.auditData.summary.totalSuspicious;
    showToast(
      total > 0 ? `Audit selesai: ditemukan ${total} temuan mencurigakan.` : 'Audit selesai: sistem terlihat bersih.',
      total > 0 ? 'warn' : 'success'
    );
  } catch (err) {
    showToast(`Gagal menjalankan audit: ${err.message}`, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Mulai Audit Sistem';
  }
}

function renderGuardStatus() {
  const g = state.guardStatus;
  if (!g) return;

  document.getElementById('tglGuardEnabled').checked = Boolean(g.folderGuardEnabled);
  const tglAutoClean = document.getElementById('tglAutoCleanEnabled');
  if (tglAutoClean) tglAutoClean.checked = Boolean(g.autoCleanEnabled);
  const tglAutoFolders = document.getElementById('tglAutoCleanFolders');
  if (tglAutoFolders) tglAutoFolders.checked = Boolean(g.autoCleanFolders);
  document.getElementById('tglUsbAutoScan').checked = Boolean(g.usbAutoScan);

  const selSchedule = document.getElementById('selScheduledAutoClean');
  if (selSchedule) selSchedule.value = String(g.scheduledAutoCleanMinutes || 0);

  document.querySelectorAll('#autoActionGroup [data-auto-action]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.autoAction === (g.autoCleanAction || 'delete'));
  });

  const badge = document.getElementById('guardStateBadge');
  badge.textContent = g.isActive ? 'Aktif' : 'Nonaktif';
  badge.className = `badge ${g.isActive ? 'safe' : 'warn'}`;

  const modeText = !g.isActive
    ? 'Nonaktif'
    : !g.autoCleanEnabled
      ? 'Pantau Manual'
      : g.autoCleanAction === 'quarantine'
        ? 'Aktif (Karantina)'
        : 'Aktif (Hapus)';
  document.getElementById('metricGuard').textContent = modeText;
  document.getElementById('metricGuardNote').textContent = g.isActive
    ? `Memantau ${g.activeWatchCount} folder • Auto-USB ${g.usbAutoScan ? 'On' : 'Off'}`
    : 'Aktifkan di menu Proteksi Otomatis';

  const autoMetric = document.getElementById('metricAutoCleaned');
  if (autoMetric) {
    autoMetric.textContent = Number(g.totalAutoCleaned || 0).toLocaleString('id-ID');
  }

  const folderList = document.getElementById('watchedFoldersList');
  if (!g.watchedFolders || !g.watchedFolders.length) {
    folderList.innerHTML = '<div class="empty-inline">Belum ada folder yang dipantau.</div>';
  } else {
    folderList.innerHTML = g.watchedFolders.map((fp) => `
      <div class="folder-item">
        <span>${esc(fp)}</span>
        <button class="btn btn-ghost btn-xs" data-rm-folder="${esc(fp)}">Hapus</button>
      </div>
    `).join('');
    folderList.querySelectorAll('[data-rm-folder]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        state.guardStatus = await window.minipul.removeGuardFolder(btn.dataset.rmFolder);
        renderGuardStatus();
      });
    });
  }

  const eventsEl = document.getElementById('guardEventsList');
  if (!g.events || !g.events.length) {
    eventsEl.innerHTML = '<div class="empty-inline">Belum ada aktivitas real-time.</div>';
  } else {
    eventsEl.innerHTML = g.events.map((ev) => `
      <div class="activity-item">
        <div>
          <div class="activity-title">
            <span class="badge ${ev.kind === 'threat' ? 'kritis' : ev.kind === 'warning' ? 'warn' : 'info'}" style="margin-right:6px;">
              ${ev.kind === 'threat' ? 'Ancaman' : ev.kind === 'usb' ? 'USB' : 'Info'}
            </span>
            ${esc(ev.title)}
          </div>
          <div class="activity-detail">${esc(ev.detail)}</div>
        </div>
        <div class="activity-time">${esc(formatDate(ev.timestamp))}</div>
      </div>
    `).join('');
  }

  updateNavBadges();
}

async function loadGuardStatus() {
  state.guardStatus = await window.minipul.getGuardStatus();
  renderGuardStatus();
}

async function loadQuarantine() {
  state.quarantineItems = await window.minipul.listQuarantine();
  const listEl = document.getElementById('quarantineList');
  if (!state.quarantineItems.length) {
    listEl.innerHTML = '<div class="empty-state">Ruang karantina kosong. Tidak ada file yang diisolasi.</div>';
  } else {
    listEl.innerHTML = state.quarantineItems.map((item) => `
      <div class="threat-item ${severityClass(item.severity)}">
        <div class="threat-info">
          <div class="threat-head">
            <span class="badge ${severityClass(item.severity)}">${esc(item.severity)}</span>
            <span class="threat-name">${esc(item.fileName)}</span>
            <span class="badge info">${esc(item.threatName)}</span>
          </div>
          <div class="threat-path">Asal: ${esc(item.originalPath)}</div>
          <div class="threat-reason">Ukuran: ${esc(formatBytes(item.size))} • Dikarantina: ${esc(formatDate(item.quarantinedAt))}</div>
        </div>
        <div class="threat-actions">
          <button class="btn btn-secondary btn-sm" data-q-restore="${esc(item.id)}">Pulihkan</button>
          <button class="btn btn-danger btn-sm" data-q-delete="${esc(item.id)}">Hapus Permanen</button>
        </div>
      </div>
    `).join('');

    listEl.querySelectorAll('[data-q-restore]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const ok = await confirmDialog('Pulihkan File Karantina', 'File akan dikembalikan ke lokasi aslinya. Lanjutkan hanya jika Anda yakin file ini aman.', 'Pulihkan');
        if (!ok) return;
        const res = await window.minipul.restoreQuarantine(btn.dataset.qRestore);
        showToast(res.ok ? `File dipulihkan ke ${res.restoredPath}` : res.error, res.ok ? 'success' : 'error');
        await loadQuarantine();
        await loadHistory();
      });
    });

    listEl.querySelectorAll('[data-q-delete]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const ok = await confirmDialog('Hapus Permanen dari Karantina', 'File terenkripsi akan dihapus selamanya dari disk. Lanjutkan?', 'Hapus Permanen');
        if (!ok) return;
        const res = await window.minipul.deleteQuarantine(btn.dataset.qDelete);
        showToast(res.ok ? 'File berhasil dihapus permanen.' : res.error, res.ok ? 'success' : 'error');
        await loadQuarantine();
        await loadHistory();
      });
    });
  }
  updateNavBadges();
}

async function loadSettings() {
  const data = await window.minipul.getSettings();
  state.settings = data;
  document.getElementById('tglAutoStart').checked = Boolean(data.autoStart);

  const last = data.config && data.config.lastScan;
  if (last && last.completedAt) {
    document.getElementById('metricLastScan').textContent = formatDate(last.completedAt);
    document.getElementById('metricLastScanNote').textContent =
      `${last.scannedCount.toLocaleString('id-ID')} file • ${last.threatsFound} ancaman`;
  }

  const wlEl = document.getElementById('whitelistList');
  const entries = (data.config && data.config.whitelistEntries) || [];
  if (!entries.length) {
    wlEl.innerHTML = '<div class="empty-inline">Belum ada file yang dikecualikan.</div>';
  } else {
    wlEl.innerHTML = entries.map((e) => `
      <div class="folder-item">
        <div>
          <div>${esc(e.path || e.hash)}</div>
          <div class="status-row-sub">${esc(e.reason)}</div>
        </div>
        <button class="btn btn-ghost btn-xs" data-rm-wl="${esc(e.id)}">Hapus</button>
      </div>
    `).join('');
    wlEl.querySelectorAll('[data-rm-wl]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await window.minipul.removeWhitelist(btn.dataset.rmWl);
        showToast('Pengecualian dihapus.');
        loadSettings();
      });
    });
  }
}

async function loadHistory() {
  state.history = await window.minipul.getHistory();
  renderRecentHistory('recentActivityList', 6);
  renderRecentHistory('historyList', 150);
}

async function loadSystemStatus() {
  state.systemStatus = await window.minipul.getSystemStatus();
  renderHeroAndStatus();
}

async function startAutoSecure() {
  if (state.isScanning) {
    showToast('Proses pemindaian sedang berjalan.', 'warn');
    return;
  }
  switchView('dashboard');
  const btn = document.getElementById('btnHeroAutoSecure');
  const card = document.getElementById('autoSecureCard');
  const titleEl = document.getElementById('autoSecureTitle');
  const detailEl = document.getElementById('autoSecureDetail');
  const barWrap = document.getElementById('autoSecureProgressWrap');
  const bar = document.getElementById('autoSecureProgressBar');
  const summaryEl = document.getElementById('autoSecureSummary');
  const btnClose = document.getElementById('btnCloseAutoSecure');

  btn.disabled = true;
  btn.textContent = 'Mengamankan...';
  card.classList.remove('hidden');
  barWrap.classList.remove('hidden');
  summaryEl.classList.add('hidden');
  btnClose.classList.add('hidden');
  bar.style.width = '10%';
  titleEl.textContent = 'Mengamankan laptop secara otomatis...';
  detailEl.textContent = 'Tahap 1/5 — Menyiapkan pemindaian menyeluruh.';

  const res = await window.minipul.runAutoSecure();
  if (!res || !res.ok) {
    btn.disabled = false;
    btn.textContent = 'Amankan Otomatis';
    btnClose.classList.remove('hidden');
    barWrap.classList.add('hidden');
    titleEl.textContent = res && res.busy ? 'Sedang berjalan' : 'Pengamanan otomatis gagal';
    detailEl.textContent = (res && res.error) || 'Terjadi kendala.';
    showToast(detailEl.textContent, 'warn');
  }
}

function renderAutoSecureSummary(summary) {
  const btn = document.getElementById('btnHeroAutoSecure');
  const card = document.getElementById('autoSecureCard');
  const titleEl = document.getElementById('autoSecureTitle');
  const detailEl = document.getElementById('autoSecureDetail');
  const barWrap = document.getElementById('autoSecureProgressWrap');
  const summaryEl = document.getElementById('autoSecureSummary');
  const btnClose = document.getElementById('btnCloseAutoSecure');

  btn.disabled = false;
  btn.textContent = 'Amankan Otomatis';
  card.classList.remove('hidden');
  barWrap.classList.add('hidden');
  btnClose.classList.remove('hidden');
  summaryEl.classList.remove('hidden');

  const sec = Math.max(1, Math.round((summary.elapsedMs || 0) / 1000));
  const persistTotal = (summary.exclusionsRemoved || 0) + (summary.startupRemoved || 0) + (summary.tasksCleaned || 0);
  const totalFixed = (summary.filesDeleted || 0) + (summary.foldersDeleted || 0) + (summary.quarantined || 0) +
    (summary.processesKilled || 0) + persistTotal + (summary.defenderRemediated ? 1 : 0);

  titleEl.textContent = totalFixed > 0
    ? `Laptop berhasil diamankan (${totalFixed} ancaman dibersihkan)`
    : 'Laptop bersih — tidak ada ancaman berbahaya';
  detailEl.textContent = `Selesai dalam ${sec} dtk • ${Number(summary.scannedCount || 0).toLocaleString('id-ID')} file diperiksa.`;

  const parts = [];
  parts.push(`<strong>${summary.filesDeleted || 0}</strong> file dihapus`);
  parts.push(`<strong>${summary.foldersDeleted || 0}</strong> folder malware dihapus`);
  if (summary.quarantined) parts.push(`<strong>${summary.quarantined}</strong> dikarantina`);
  parts.push(`<strong>${summary.processesKilled || 0}</strong> proses kritis dihentikan`);
  parts.push(`<strong>${persistTotal}</strong> persistensi dibersihkan`);
  if (summary.realtimeRestored) parts.push('<strong>Real-Time Defender diaktifkan kembali</strong>');
  summaryEl.innerHTML = parts.join(' &nbsp;•&nbsp; ') +
    (summary.needsAdminForSome ? '<div style="margin-top:6px;color:#fbbf24;">Sebagian item sistem butuh hak Administrator. Klik "Jalankan sebagai Admin" di pojok kiri bawah lalu ulangi.</div>' : '');
}

async function createSafeTest() {
  const res = await window.minipul.createSafeTestFile();
  if (res.ok) {
    const autoOn = state.guardStatus && state.guardStatus.folderGuardEnabled && state.guardStatus.autoCleanEnabled;
    showToast(
      autoOn
        ? `File uji dibuat di Downloads — Proteksi Otomatis akan segera mendeteksi & membersihkannya!`
        : `File uji aman dibuat: ${res.filePath}. Jalankan Scan Cepat atau Amankan Otomatis.`,
      'success'
    );
    await loadHistory();
  } else {
    showToast(`Gagal membuat file uji: ${res.error}`, 'error');
  }
}

function wireEvents() {
  // Navigation
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  // Top & Hero Buttons
  document.getElementById('btnRefreshAll').addEventListener('click', async () => {
    await Promise.all([loadSystemStatus(), loadDefenderThreats(), loadGuardStatus(), loadQuarantine(), loadSettings(), loadHistory()]);
    showToast('Status sistem diperbarui.');
  });
  const btnTopQuickScan = document.getElementById('btnTopQuickScan');
  if (btnTopQuickScan) btnTopQuickScan.addEventListener('click', () => startScan('quick'));
  const btnHeroAutoSecure = document.getElementById('btnHeroAutoSecure');
  if (btnHeroAutoSecure) btnHeroAutoSecure.addEventListener('click', startAutoSecure);
  document.getElementById('btnHeroQuickScan').addEventListener('click', () => startScan('quick'));
  const btnHeroAudit = document.getElementById('btnHeroAudit');
  if (btnHeroAudit) btnHeroAudit.addEventListener('click', () => { switchView('audit'); runAudit(); });
  const btnCloseAuto = document.getElementById('btnCloseAutoSecure');
  if (btnCloseAuto) btnCloseAuto.addEventListener('click', () => document.getElementById('autoSecureCard').classList.add('hidden'));
  document.getElementById('btnViewAllHistory').addEventListener('click', () => switchView('settings'));

  document.getElementById('btnElevateAdmin').addEventListener('click', async () => {
    const res = await window.minipul.relaunchAsAdmin();
    if (!res.ok) showToast(res.error || 'Gagal meminta hak Administrator.', 'warn');
  });

  // Quick Actions
  document.getElementById('btnQuickUpdate').addEventListener('click', async () => {
    showToast('Memeriksa pembaruan definisi virus...', 'info');
    const res = await window.minipul.updateDefenderSignatures();
    showToast(res.message, res.ok ? 'success' : 'error');
    loadHistory();
  });
  document.getElementById('btnQuickSecurity').addEventListener('click', () => window.minipul.openWindowsSecurity());
  document.getElementById('btnQuickSafeTest').addEventListener('click', createSafeTest);
  document.getElementById('btnQuickUsb').addEventListener('click', () => startScan('folder'));

  // Scan Buttons
  document.querySelectorAll('[data-scan-mode]').forEach((btn) => {
    btn.addEventListener('click', () => startScan(btn.dataset.scanMode));
  });
  document.getElementById('btnCancelScan').addEventListener('click', async () => {
    await window.minipul.cancelScan();
    showToast('Menghentikan pemindaian...', 'warn');
  });
  document.getElementById('btnQuarantineAll').addEventListener('click', quarantineAllThreats);
  document.getElementById('btnRefreshDefenderThreats').addEventListener('click', loadDefenderThreats);
  document.getElementById('btnRemediateDefender').addEventListener('click', remediateDefender);

  // Audit Buttons
  document.getElementById('btnRunAudit').addEventListener('click', runAudit);
  document.getElementById('chkSuspiciousOnly').addEventListener('change', renderAudit);
  document.querySelectorAll('[data-audit-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.auditTab = btn.dataset.auditTab;
      document.querySelectorAll('[data-audit-tab]').forEach((t) => t.classList.toggle('active', t === btn));
      renderAudit();
    });
  });

  // Folder Guard / Proteksi Otomatis
  const toggleHandler = async (extraPatch = {}) => {
    const patch = {
      folderGuardEnabled: document.getElementById('tglGuardEnabled').checked,
      autoCleanEnabled: document.getElementById('tglAutoCleanEnabled').checked,
      autoCleanFolders: document.getElementById('tglAutoCleanFolders').checked,
      usbAutoScan: document.getElementById('tglUsbAutoScan').checked,
      scheduledAutoCleanMinutes: Number(document.getElementById('selScheduledAutoClean').value) || 0,
      ...extraPatch
    };
    state.guardStatus = await window.minipul.toggleGuard(patch);
    renderGuardStatus();
  };
  document.getElementById('tglGuardEnabled').addEventListener('change', () => toggleHandler());
  document.getElementById('tglAutoCleanEnabled').addEventListener('change', () => toggleHandler());
  document.getElementById('tglAutoCleanFolders').addEventListener('change', () => toggleHandler());
  document.getElementById('tglUsbAutoScan').addEventListener('change', () => toggleHandler());
  document.getElementById('selScheduledAutoClean').addEventListener('change', () => {
    toggleHandler();
    showToast('Jadwal pembersihan otomatis diperbarui.');
  });
  document.querySelectorAll('#autoActionGroup [data-auto-action]').forEach((btn) => {
    btn.addEventListener('click', () => toggleHandler({ autoCleanAction: btn.dataset.autoAction }));
  });
  document.getElementById('btnAddGuardFolder').addEventListener('click', async () => {
    const res = await window.minipul.addGuardFolder();
    if (!res.canceled && res.status) {
      state.guardStatus = res.status;
      renderGuardStatus();
      showToast('Folder berhasil ditambahkan ke pantauan real-time.');
    }
  });

  // Quarantine
  document.getElementById('btnRefreshQuarantine').addEventListener('click', loadQuarantine);

  // Settings
  document.getElementById('tglAutoStart').addEventListener('change', async (e) => {
    const res = await window.minipul.setAutoStart(e.target.checked);
    showToast(res.ok ? `Auto-start ${res.autoStart ? 'diaktifkan' : 'dinonaktifkan'}.` : res.error, res.ok ? 'success' : 'error');
  });
  document.getElementById('btnSettingsOpenSecurity').addEventListener('click', () => window.minipul.openWindowsSecurity());
  document.getElementById('btnSettingsSafeTest').addEventListener('click', createSafeTest);
  document.getElementById('btnClearHistory').addEventListener('click', async () => {
    const ok = await confirmDialog('Bersihkan Riwayat', 'Semua catatan riwayat aktivitas akan dihapus. Lanjutkan?', 'Bersihkan');
    if (!ok) return;
    await window.minipul.clearHistory();
    await loadHistory();
    showToast('Riwayat aktivitas dibersihkan.');
  });

  // Main Process Event Listeners
  window.minipul.onScanProgress((p) => {
    document.getElementById('scanCount').textContent = (p.scannedCount || 0).toLocaleString('id-ID');
    document.getElementById('scanThreatCount').textContent = p.threatsFound || 0;
    document.getElementById('scanElapsed').textContent = `${Math.floor((p.elapsedMs || 0) / 1000)} dtk`;
    document.getElementById('scanCurrentFile').textContent = p.currentFile || '';
    document.getElementById('scanProgressTitle').textContent = p.phase || 'Memindai...';
  });

  window.minipul.onScanThreat((threat) => {
    state.scanResults.push(threat);
    renderScanResults();
  });

  window.minipul.onScanComplete(async (summary) => {
    state.isScanning = false;
    document.getElementById('scanProgressCard').classList.add('hidden');
    if (summary && summary.ok) {
      state.scanResults = summary.threats || state.scanResults;
      renderScanResults();
      document.getElementById('scanResultsSubtitle').textContent = summary.cancelled
        ? `Dihentikan — ${summary.scannedCount.toLocaleString('id-ID')} file dipindai, ${summary.threatsFound} ancaman.`
        : `Selesai (${Math.round(summary.elapsedMs / 1000)} dtk) — ${summary.scannedCount.toLocaleString('id-ID')} file dipindai, ${summary.threatsFound} ancaman ditemukan.`;

      const noteBar = document.getElementById('scanNoteBar');
      if (summary.defenderNote) {
        noteBar.textContent = summary.defenderNote;
        noteBar.classList.remove('hidden');
      }

      showToast(
        summary.threatsFound > 0
          ? `Pemindaian selesai: ${summary.threatsFound} ancaman ditemukan!`
          : 'Pemindaian selesai: tidak ada ancaman ditemukan.',
        summary.threatsFound > 0 ? 'warn' : 'success'
      );
      await loadSettings();
      await loadHistory();
      await loadDefenderThreats();
    }
  });

  window.minipul.onGuardEvent((ev) => {
    if (state.guardStatus) {
      state.guardStatus.events = [ev, ...(state.guardStatus.events || [])].slice(0, 80);
      if (state.view === 'guard') renderGuardStatus();
    }
    if (ev.kind === 'threat') {
      showToast(`${ev.cleaned ? 'Dibersihkan otomatis' : 'Ancaman terdeteksi'}: ${ev.title}`, ev.cleaned ? 'success' : 'error');
      loadGuardStatus();
      loadQuarantine();
      loadHistory();
    }
  });

  window.minipul.onAutoProtectProgress((p) => {
    const pct = Math.min(95, Math.max(10, Math.round((p.step / p.totalSteps) * 100)));
    document.getElementById('autoSecureTitle').textContent = `Tahap ${p.step}/${p.totalSteps} — ${p.label}`;
    document.getElementById('autoSecureDetail').textContent = p.detail || '';
    document.getElementById('autoSecureProgressBar').style.width = `${pct}%`;
  });

  window.minipul.onAutoProtectComplete(async (summary) => {
    if (summary && summary.ok) {
      state.scanResults = [];
      renderScanResults();
      renderAutoSecureSummary(summary);
    }
    await Promise.all([loadSystemStatus(), loadDefenderThreats(), loadGuardStatus(), loadQuarantine(), loadSettings(), loadHistory()]);
  });

  window.minipul.onQuickAction((payload) => {
    if (payload && payload.action === 'quickScan') {
      startScan('quick');
    } else if (payload && payload.action === 'autoSecure') {
      startAutoSecure();
    }
  });
}

async function init() {
  wireEvents();
  await Promise.all([
    loadSystemStatus(),
    loadDefenderThreats(),
    loadGuardStatus(),
    loadQuarantine(),
    loadSettings(),
    loadHistory()
  ]);
}

init();
