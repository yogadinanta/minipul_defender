'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const signatures = require('../src/main/data/signatures.json');
const { scanSingleFile } = require('../src/main/services/minipulScanner');
const quarantine = require('../src/main/services/quarantine');
const systemStatus = require('../src/main/services/systemStatus');
const trojanAudit = require('../src/main/services/trojanAudit');
const autoProtect = require('../src/main/services/autoProtect');
const storage = require('../src/main/services/storage');
const { runPowerShell } = require('../src/main/services/psRunner');
const { extractResourceFilePaths } = require('../src/main/services/defenderEngine');

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

async function main() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'minipul-smoke-'));
  console.log('Running smoke tests in', tempDir);

  try {
    // 1. Safe test signature file
    const safeTestFile = path.join(tempDir, 'minipul-test-sample.txt');
    const safeContent = Buffer.from(`Hello safe test ${signatures.safeTestMarker}\r\n`, 'utf8');
    fs.writeFileSync(safeTestFile, safeContent);
    const hitSafe = await scanSingleFile(safeTestFile, { skipWhitelist: true, verifySignature: false });
    assert(hitSafe, 'Safe test signature file MUST be detected');
    assert.strictEqual(hitSafe.category, 'File Uji Aman');
    console.log('  [PASS] Safe test signature detected:', hitSafe.threatName);

    // 2. Double extension disguised file
    const doubleExtFile = path.join(tempDir, 'tagihan.pdf.exe');
    fs.writeFileSync(doubleExtFile, Buffer.from('MZ-dummy-not-executable', 'utf8'));
    const hitDouble = await scanSingleFile(doubleExtFile, { skipWhitelist: true, verifySignature: false });
    assert(hitDouble, 'Double extension file MUST be detected');
    assert.strictEqual(hitDouble.severity, 'Kritis');
    console.log('  [PASS] Double extension disguise detected:', hitDouble.threatName);

    // 3. Obfuscated script heuristic (constructed safely from fragments to avoid AV false positives on test source)
    const psFragA = 'power' + 'shell.exe ';
    const psFragB = '-Encoded' + 'Command ';
    const psFragC = 'SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIg==';
    const psFragD = '\r\nAdd-' + 'MpPreference ' + '-ExclusionPath C:\\Temp\r\n';
    const scriptFile = path.join(tempDir, 'update-check.ps1');
    fs.writeFileSync(scriptFile, psFragA + psFragB + psFragC + psFragD, 'utf8');
    const hitScript = await scanSingleFile(scriptFile, { skipWhitelist: true, verifySignature: false });
    assert(hitScript, 'Obfuscated script MUST be detected');
    assert.strictEqual(hitScript.severity, 'Kritis');
    console.log('  [PASS] Obfuscated script detected:', hitScript.threatName);

    // 4. Clean benign file -> must NOT trigger false positive
    const cleanFile = path.join(tempDir, 'catatan-belanja.txt');
    fs.writeFileSync(cleanFile, 'Beli kopi, susu, roti, dan telur.', 'utf8');
    const hitClean = await scanSingleFile(cleanFile, { skipWhitelist: true, verifySignature: false });
    assert.strictEqual(hitClean, null, 'Clean file must NOT be flagged');
    console.log('  [PASS] Clean benign file returned null');

    // 5. Quarantine encrypt -> remove original -> list -> restore -> verify SHA-256
    const originalHash = sha256(safeContent);
    const qRes = quarantine.quarantineFile(safeTestFile, {
      threatName: hitSafe.threatName,
      severity: hitSafe.severity,
      reason: 'Smoke test karantina'
    });
    assert(qRes.ok, `Quarantine failed: ${qRes.error}`);
    assert(!fs.existsSync(safeTestFile), 'Original file must be removed after quarantine');

    const listed = quarantine.listQuarantine();
    assert(listed.some((item) => item.id === qRes.entry.id), 'Quarantined item must appear in manifest');

    const rRes = quarantine.restoreFile(qRes.entry.id);
    assert(rRes.ok, `Restore failed: ${rRes.error}`);
    assert(fs.existsSync(safeTestFile), 'Original file must exist after restore');
    const restoredHash = sha256(fs.readFileSync(safeTestFile));
    assert.strictEqual(restoredHash, originalHash, 'Restored bytes SHA-256 must match original');
    console.log('  [PASS] Quarantine AES-256-GCM round-trip & SHA-256 integrity verified');

    // 6. Safety guards: protected system & user root paths MUST be blocked
    const mustBlock = [
      'C:\\',
      'C:\\Windows\\System32\\cmd.exe',
      'C:\\Program Files',
      'C:\\Program Files (x86)',
      os.homedir(),
      path.join(os.homedir(), 'Downloads'),
      path.join(os.homedir(), 'Desktop'),
      os.tmpdir()
    ];
    for (const p of mustBlock) {
      assert.strictEqual(autoProtect.isProtectedPath(p), true, `Path MUST be protected: ${p}`);
    }
    const blockedClean = await autoProtect.cleanThreatAutomatically({
      filePath: 'C:\\Windows\\System32\\cmd.exe',
      threatName: 'Test:Blocked'
    });
    assert.strictEqual(blockedClean.ok, false, 'Auto-clean MUST refuse protected path');
    assert.strictEqual(blockedClean.blocked, true, 'Auto-clean MUST set blocked=true');
    console.log('  [PASS] Protected path safety guards verified');

    // Simpan nilai totalAutoCleaned agar test tidak mengotori counter pengguna
    const beforeCount = storage.getConfig().totalAutoCleaned || 0;

    // 7. Auto-clean standalone file deletion
    const delFile = path.join(tempDir, 'dokumen.pdf.exe');
    fs.writeFileSync(delFile, 'dummy-double-ext', 'utf8');
    const delRes = await autoProtect.cleanThreatAutomatically(
      { filePath: delFile, threatName: 'Trojan:Win32/Double-Extension-Disguise', severity: 'Kritis' },
      { action: 'delete', cleanFolders: true, sourceLabel: 'SmokeTest' }
    );
    assert(delRes.ok && delRes.mode === 'deleted_file', `Expected deleted_file, got ${JSON.stringify(delRes)}`);
    assert(!fs.existsSync(delFile), 'Threat file must be auto-deleted');
    assert(fs.existsSync(tempDir), 'Parent temp root must NOT be deleted');
    console.log('  [PASS] Auto-clean deleted standalone threat file safely');

    // 8. Auto-clean dedicated malware subfolder (inside os.tmpdir())
    const malDir = path.join(os.tmpdir(), `minipul-test-folder-keygen-${Date.now()}`);
    fs.mkdirSync(malDir, { recursive: true });
    const malFile = path.join(malDir, 'keygen.exe');
    fs.writeFileSync(malFile, 'dummy-keygen', 'utf8');
    const foundDir = autoProtect.findRemovableMaliciousFolder(malFile);
    assert.strictEqual(path.resolve(foundDir), path.resolve(malDir), 'Expected malicious folder to be detected');
    const dirRes = await autoProtect.cleanThreatAutomatically(
      { filePath: malFile, threatName: 'HackTool:Win32/Keygen-Or-Activator', severity: 'Tinggi' },
      { action: 'delete', cleanFolders: true, sourceLabel: 'SmokeTest' }
    );
    assert(dirRes.ok && dirRes.mode === 'deleted_folder', `Expected deleted_folder, got ${JSON.stringify(dirRes)}`);
    assert(!fs.existsSync(malDir), 'Malicious folder must be removed completely');
    assert(fs.existsSync(os.tmpdir()), 'os.tmpdir() itself must NEVER be removed');
    console.log('  [PASS] Auto-clean deleted nested malware folder safely');

    // 9. Auto-clean quarantine mode
    const autoQFile = path.join(tempDir, 'auto-q-sample.txt');
    fs.writeFileSync(autoQFile, `safe ${signatures.safeTestMarker}`, 'utf8');
    const autoQRes = await autoProtect.cleanThreatAutomatically(
      { filePath: autoQFile, threatName: 'Test:Minipul/Safe-Detection-Check', severity: 'Tinggi' },
      { action: 'quarantine', cleanFolders: false, sourceLabel: 'SmokeTest' }
    );
    assert(autoQRes.ok && autoQRes.mode === 'quarantined', `Expected quarantined, got ${JSON.stringify(autoQRes)}`);
    assert(!fs.existsSync(autoQFile), 'File must be removed after auto-quarantine');
    const cleanVault = quarantine.deleteQuarantined(autoQRes.entry.id);
    assert(cleanVault.ok, 'Cleanup smoke quarantine entry failed');
    console.log('  [PASS] Auto-clean quarantine mode verified');

    // Kembalikan counter pengguna
    storage.updateConfig({ totalAutoCleaned: beforeCount });

    // 10. System status schema check
    const status = await systemStatus.getSystemStatus();
    assert(typeof status.isAdmin === 'boolean', 'status.isAdmin must be boolean');
    assert(status.defender && typeof status.defender.isActive === 'boolean', 'status.defender.isActive must be boolean');
    assert(Array.isArray(status.antivirusProducts), 'status.antivirusProducts must be array');
    console.log('  [PASS] systemStatus schema OK (AV:', status.antivirusProducts.map((a) => a.displayName).join(', ') || 'none', '| Defender active:', status.defender.isActive, ')');

    // 11. Trojan audit schema check
    const audit = await trojanAudit.runFullAudit();
    assert(audit && audit.summary && typeof audit.summary.totalSuspicious === 'number', 'audit.summary missing');
    assert(Array.isArray(audit.exclusions), 'audit.exclusions must be array');
    assert(Array.isArray(audit.startup), 'audit.startup must be array');
    assert(Array.isArray(audit.tasks), 'audit.tasks must be array');
    assert(Array.isArray(audit.processes), 'audit.processes must be array');
    const hasPlaceholderEx = audit.exclusions.some((ex) => /must be an administrator|^n\/a:/i.test(String(ex.value || '')));
    assert.strictEqual(hasPlaceholderEx, false, 'audit.exclusions must not contain N/A admin placeholder rows');
    console.log('  [PASS] trojanAudit schema & exclusion filter OK (total suspicious:', audit.summary.totalSuspicious, ')');

    // 12. PowerShell error sanitizer check (must never dump raw command line)
    const psFail = await runPowerShell('exit 1', { timeoutMs: 5000 });
    assert.strictEqual(psFail.ok, false, 'runPowerShell exit 1 must report ok=false');
    assert(!psFail.stderr.startsWith('Command failed: powershell.exe'), `Raw command dump leaked: ${psFail.stderr}`);
    console.log('  [PASS] psRunner error sanitization OK:', psFail.stderr);

    // 13. Defender resource path parser check
    const parsedPaths = extractResourceFilePaths([
      'file:_C:\\Users\\Test\\AppData\\Local\\Temp\\abc.zip',
      'containerfile:_C:\\Users\\Test\\Downloads\\pack.rar->inner/crack.exe',
      'behavior:_process: C:\\Windows\\System32\\msiexec.exe, pid:10644:12345'
    ]);
    assert.deepStrictEqual(parsedPaths, [
      'C:\\Users\\Test\\AppData\\Local\\Temp\\abc.zip',
      'C:\\Users\\Test\\Downloads\\pack.rar'
    ], `Unexpected parsed resource paths: ${JSON.stringify(parsedPaths)}`);
    console.log('  [PASS] defenderEngine resource parser OK');

    console.log('ALL SMOKE TESTS PASSED');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('SMOKE TEST FAILED:', err);
  process.exit(1);
});
