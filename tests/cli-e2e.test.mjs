import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN = path.join(REPO_ROOT, 'bin', 'ics-doctor.js');

function runBin(args, input) {
  return spawnSync(process.execPath, [BIN, ...args], {
    input,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
}

function mkTmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'ics-doctor-e2e-'));
}

test('CLI E2E: check (text, json, sarif, github), fix (--out & --in-place), and expand on disk', () => {
  const dir = mkTmp();
  const brokenPath = path.join(dir, 'invite.ics');
  const fixedPath = path.join(dir, 'fixed.ics');

  const brokenContent = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Acme//Invite//EN',
    'BEGIN:VEVENT',
    'UID:e2e-1@example.com',
    'DTSTART;TZID=UTC:20261221T090000',
    'DTEND;TZID=UTC:20261221T100000',
    'SUMMARY:Türkçe Çok Uzun E2E Toplantı Başlığı 🚀 ve Takvim Doğrulama Testi Devam Ediyor',
    'RRULE:FREQ=DAILY;COUNT=3',
    'END:VEVENT',
    'END:VCALENDAR',
  ].join('\n') + '\n';
  fs.writeFileSync(brokenPath, brokenContent, 'utf8');

  // check text -> exit 1
  const textRes = runBin(['check', brokenPath]);
  assert.equal(textRes.status, 1);
  assert.match(textRes.stdout, /FAIL/);
  assert.match(textRes.stdout, /Clients:/);

  // check json -> valid JSON
  const jsonRes = runBin(['check', brokenPath, '--format', 'json']);
  assert.equal(jsonRes.status, 1);
  const parsedJson = JSON.parse(jsonRes.stdout);
  assert.equal(parsedJson.ok, false);
  assert.ok(parsedJson.summary.errors >= 2);

  // check sarif -> valid SARIF 2.1.0
  const sarifRes = runBin(['check', brokenPath, '--format', 'sarif']);
  assert.equal(sarifRes.status, 1);
  const sarif = JSON.parse(sarifRes.stdout);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'ics-doctor');
  assert.ok(sarif.runs[0].results.length >= 2);

  // check github annotations
  const ghRes = runBin(['check', brokenPath, '--format', 'github']);
  assert.equal(ghRes.status, 1);
  assert.match(ghRes.stdout, /^::error file=.*,line=\d+,title=ICS-/m);

  // fix --out -> exit 0, then check --strict -> exit 0
  const fixOutRes = runBin(['fix', brokenPath, '--out', fixedPath, '--stamp', '20261217T000000Z']);
  assert.equal(fixOutRes.status, 0);
  const strictRes = runBin(['check', fixedPath, '--strict']);
  assert.equal(strictRes.status, 0, strictRes.stdout);

  // fix --in-place -> exit 0, then check --strict -> exit 0
  const inPlaceRes = runBin(['fix', brokenPath, '--in-place', '--stamp', '20261217T000000Z']);
  assert.equal(inPlaceRes.status, 0);
  assert.equal(runBin(['check', brokenPath, '--strict']).status, 0);

  // expand -> 3 occurrences
  const expRes = runBin(['expand', fixedPath, '--limit', '5', '--format', 'json']);
  assert.equal(expRes.status, 0);
  const expJson = JSON.parse(expRes.stdout);
  assert.equal(expJson.events[0].occurrences.length, 3);
});

test('CLI E2E: recursive directory scan, stdin (-), and --strict warning enforcement', () => {
  const dir = mkTmp();
  fs.mkdirSync(path.join(dir, 'sub'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'node_modules'), { recursive: true });

  const warnOnly = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Test//Dir//EN',
    'BEGIN:VEVENT',
    'UID:warn-1@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART;TZID=Europe/Istanbul:20261221T090000',
    'DTEND;TZID=Europe/Istanbul:20261221T100000',
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n');

  fs.writeFileSync(path.join(dir, 'sub', 'a.ics'), warnOnly, 'utf8');
  fs.writeFileSync(path.join(dir, 'node_modules', 'ignored.ics'), 'NOT_VALID', 'utf8');

  // Non-strict passes (warnings only), strict fails with exit 1
  const nonStrict = runBin(['check', dir, '--format', 'json']);
  assert.equal(nonStrict.status, 0);
  const nonStrictJson = JSON.parse(nonStrict.stdout);
  assert.equal(nonStrictJson.summary.warnings > 0, true);

  const strict = runBin(['check', dir, '--strict']);
  assert.equal(strict.status, 1);

  // Stdin (-) works seamlessly
  const stdinRes = runBin(['check', '-'], warnOnly);
  assert.equal(stdinRes.status, 0);
  assert.match(stdinRes.stdout, /PASS <stdin>/);
});

test('CLI E2E: handles empty file, binary garbage, missing path, and invalid CLI options cleanly', () => {
  const dir = mkTmp();
  const emptyPath = path.join(dir, 'empty.ics');
  const binPath = path.join(dir, 'garbage.ics');
  fs.writeFileSync(emptyPath, '');
  fs.writeFileSync(binPath, Buffer.from([0x00, 0xff, 0xfe, 0x80, 0x0a, 0x0d]));

  const emptyRes = runBin(['check', emptyPath]);
  assert.equal(emptyRes.status, 1);
  assert.match(emptyRes.stdout, /ICS-CAL-001/);

  const binRes = runBin(['check', binPath]);
  assert.equal(binRes.status, 1);
  assert.match(binRes.stdout, /ICS-PHYS-002/);

  const missingRes = runBin(['check', path.join(dir, 'does-not-exist.ics')]);
  assert.equal(missingRes.status, 2);
  assert.match(missingRes.stderr, /^Error: Path not found:/);
  assert.ok(!missingRes.stderr.includes('    at '), 'Must not leak stack trace');

  for (const badArgs of [
    ['unknowncmd', emptyPath],
    ['check', emptyPath, '--format', 'xml'],
    ['check', emptyPath, '--max-line-octets', 'abc'],
    ['check', emptyPath, '--unknown-flag'],
    ['expand', emptyPath, '--limit', '0'],
  ]) {
    const r = runBin(badArgs);
    assert.equal(r.status, 2, `Expected exit 2 for ${badArgs.join(' ')}`);
    assert.match(r.stderr, /^Error:/);
  }
});

test('CLI E2E: large calendar stress test (1,000 multilingual VEVENTs) completes fast without errors', () => {
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Stress//Bench//EN'];
  for (let i = 1; i <= 1000; i++) {
    lines.push(
      'BEGIN:VEVENT',
      `UID:stress-${i}@example.com`,
      'DTSTAMP:20261217T000000Z',
      'DTSTART:20261221T090000Z',
      'DTEND:20261221T100000Z',
      `SUMMARY:Etkinlik #${i} 日本語 العربية`,
      'END:VEVENT'
    );
  }
  lines.push('END:VCALENDAR', '');
  const payload = lines.join('\r\n');

  const t0 = Date.now();
  const res = runBin(['check', '-', '--format', 'json', '--strict'], payload);
  const elapsed = Date.now() - t0;
  assert.equal(res.status, 0, res.stderr || res.stdout);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.summary.events, 1000);
  assert.equal(parsed.summary.errors, 0);
  assert.ok(elapsed < 4000, `1,000-event check took too long: ${elapsed}ms`);
});

test('action.yml satisfies GitHub Marketplace description (< 125 chars), branding, and env-safe execution', () => {
  const yml = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
  const desc = /^description:\s*'([^']+)'/m.exec(yml);
  assert.ok(desc, 'action.yml must declare description');
  assert.ok(desc[1].length < 125, `description length ${desc[1].length} must be < 125`);
  assert.match(yml, /branding:\s*\r?\n\s+icon:\s*'[a-z-]+'\s*\r?\n\s+color:\s*'[a-z-]+'/);
  const runIdx = yml.indexOf('run: |');
  assert.ok(runIdx > 0);
  assert.ok(!yml.slice(runIdx).includes('${{'), 'action.yml run block must not interpolate ${{ inputs.* }}');
});
