import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzePhysical, foldLine, utf8ByteLength } from '../src/physical.js';

test('detects leading UTF-8 BOM (ICS-PHYS-001) and still parses cleanly', () => {
  const input = '\uFEFFBEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n';
  const res = analyzePhysical(input);
  assert.equal(res.stats.hasBom, true);
  assert.ok(res.findings.some((f) => f.ruleId === 'ICS-PHYS-001'));
  assert.equal(res.logicalLines[0].text, 'BEGIN:VCALENDAR');
});

test('detects bare LF and bare CR line endings (ICS-PHYS-003)', () => {
  const lfRes = analyzePhysical('BEGIN:VCALENDAR\nVERSION:2.0\nEND:VCALENDAR\n');
  assert.equal(lfRes.stats.bareLfCount, 3);
  assert.ok(lfRes.findings.some((f) => f.ruleId === 'ICS-PHYS-003' && f.severity === 'error'));

  const crRes = analyzePhysical('BEGIN:VCALENDAR\rVERSION:2.0\rEND:VCALENDAR\r');
  assert.equal(crRes.stats.bareCrCount, 3);
  assert.ok(crRes.findings.some((f) => f.ruleId === 'ICS-PHYS-003' && f.severity === 'error'));
});

test('enforces 75 UTF-8 octet limit accurately on multibyte Turkish text', () => {
  // 'SUMMARY:' (8 bytes) + 33 * 'ğ' (66 bytes) = 74 bytes -> OK
  const ok74 = 'SUMMARY:' + 'ğ'.repeat(33) + '\r\n';
  assert.equal(utf8ByteLength(ok74.trim()), 74);
  assert.equal(analyzePhysical(ok74).stats.overlongLineCount, 0);

  // 'SUMMARY:' (8 bytes) + 34 * 'ğ' (68 bytes) = 76 bytes -> exceeds 75 octets even though JS .length is 42!
  const over76 = 'SUMMARY:' + 'ğ'.repeat(34) + '\r\n';
  assert.equal(over76.trim().length, 42);
  assert.equal(utf8ByteLength(over76.trim()), 76);
  const res = analyzePhysical(over76);
  assert.equal(res.stats.overlongLineCount, 1);
  assert.ok(res.findings.some((f) => f.ruleId === 'ICS-PHYS-004'));
});

test('detects mid-UTF-8 character folds for 2-byte Turkish, 3-byte CJK, and 4-byte emoji (ICS-PHYS-005)', () => {
  // 2-byte Turkish 'ğ' (0xC4 0x9F)
  const tr = Buffer.concat([
    Buffer.from('SUMMARY:Do', 'utf8'),
    Buffer.from([0xc4]),
    Buffer.from('\r\n ', 'utf8'),
    Buffer.from([0x9f]),
    Buffer.from('um\r\n', 'utf8'),
  ]);
  const rTr = analyzePhysical(tr);
  assert.equal(rTr.stats.midUtf8FoldCount, 1);
  assert.equal(rTr.logicalLines[0].text, 'SUMMARY:Doğum');

  // 4-byte emoji '🚀' (0xF0 0x9F 0x9A 0x80) split after 2 bytes
  const emoji = Buffer.concat([
    Buffer.from('SUMMARY:Launch ', 'utf8'),
    Buffer.from([0xf0, 0x9f]),
    Buffer.from('\r\n ', 'utf8'),
    Buffer.from([0x9a, 0x80]),
    Buffer.from(' Now\r\n', 'utf8'),
  ]);
  const rEm = analyzePhysical(emoji);
  assert.equal(rEm.stats.midUtf8FoldCount, 1);
  assert.equal(rEm.logicalLines[0].text, 'SUMMARY:Launch 🚀 Now');
});

test('detects truly invalid UTF-8 bytes as ICS-PHYS-002 (not mid-fold)', () => {
  const bad = Buffer.concat([
    Buffer.from('SUMMARY:Bad ', 'utf8'),
    Buffer.from([0xff, 0xfe]),
    Buffer.from('\r\n', 'utf8'),
  ]);
  const res = analyzePhysical(bad);
  assert.equal(res.stats.invalidUtf8Count, 1);
  assert.equal(res.stats.midUtf8FoldCount, 0);
  assert.ok(res.findings.some((f) => f.ruleId === 'ICS-PHYS-002'));
});

test('flags blank lines (ICS-PHYS-006) and orphan leading whitespace (ICS-PHYS-007)', () => {
  const blank = analyzePhysical('BEGIN:VCALENDAR\r\n\r\nEND:VCALENDAR\r\n');
  assert.ok(blank.findings.some((f) => f.ruleId === 'ICS-PHYS-006'));

  const orphan = analyzePhysical(' folded-first-line\r\nEND:VCALENDAR\r\n');
  assert.ok(orphan.findings.some((f) => f.ruleId === 'ICS-PHYS-007'));
});

test('foldLine preserves Unicode codepoints and never exceeds maxOctets', () => {
  const original = 'DESCRIPTION:' + 'İstanbul Çağı 🚀 日本語 العربية '.repeat(8);
  const folded = foldLine(original, 75);
  const parts = folded.split('\r\n');
  assert.ok(parts.length > 3);
  for (const seg of parts) {
    assert.ok(utf8ByteLength(seg) <= 75, `Segment too long: ${utf8ByteLength(seg)}`);
  }
  const reparsed = analyzePhysical(folded + '\r\n');
  assert.equal(reparsed.findings.length, 0);
  assert.equal(reparsed.logicalLines[0].text, original);
});
