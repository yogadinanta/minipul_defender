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

    // 6. System status schema check
    const status = await systemStatus.getSystemStatus();
    assert(typeof status.isAdmin === 'boolean', 'status.isAdmin must be boolean');
    assert(status.defender && typeof status.defender.isActive === 'boolean', 'status.defender.isActive must be boolean');
    assert(Array.isArray(status.antivirusProducts), 'status.antivirusProducts must be array');
    console.log('  [PASS] systemStatus schema OK (AV:', status.antivirusProducts.map((a) => a.displayName).join(', ') || 'none', '| Defender active:', status.defender.isActive, ')');

    // 7. Trojan audit schema check
    const audit = await trojanAudit.runFullAudit();
    assert(audit && audit.summary && typeof audit.summary.totalSuspicious === 'number', 'audit.summary missing');
    assert(Array.isArray(audit.exclusions), 'audit.exclusions must be array');
    assert(Array.isArray(audit.startup), 'audit.startup must be array');
    assert(Array.isArray(audit.tasks), 'audit.tasks must be array');
    assert(Array.isArray(audit.processes), 'audit.processes must be array');
    console.log('  [PASS] trojanAudit schema OK (total suspicious:', audit.summary.totalSuspicious, ')');

    console.log('ALL SMOKE TESTS PASSED');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('SMOKE TEST FAILED:', err);
  process.exit(1);
});
