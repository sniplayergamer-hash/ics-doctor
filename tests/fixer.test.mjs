import test from 'node:test';
import assert from 'node:assert/strict';
import { fixIcs } from '../src/fixer.js';
import { utf8ByteLength } from '../src/physical.js';

test('fixIcs repairs BOM, bare LF, blank lines, mid-UTF-8 fold, overlong lines, TZID=UTC, and missing DTSTAMP', () => {
  const broken = Buffer.concat([
    Buffer.from([0xef, 0xbb, 0xbf]),
    Buffer.from('BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Acme//App//EN\n\nBEGIN:VEVENT\n', 'utf8'),
    Buffer.from('UID:tr-fix-1@example.com\n', 'utf8'),
    Buffer.from('DTSTART;TZID=UTC:20261221T090000\n', 'utf8'),
    Buffer.from('DTEND;TZID=Europe/Istanbul:20261221T100000Z\n', 'utf8'),
    Buffer.from('SUMMARY:Do', 'utf8'),
    Buffer.from([0xc4]),
    Buffer.from('\n ', 'utf8'),
    Buffer.from([0x9f]),
    Buffer.from('um Günü 🚀 日本語 العربية Uzun Başlık Planlama ve Mimari Değerlendirme Toplantısı\n', 'utf8'),
    Buffer.from('END:VEVENT\nEND:VCALENDAR\n', 'utf8'),
  ]);

  const res = fixIcs(broken, { stamp: '20261217T000000Z' });
  assert.ok(res.before.summary.errors >= 4);
  assert.equal(res.after.summary.errors, 0, JSON.stringify(res.after.findings));
  assert.equal(res.after.summary.warnings, 0, JSON.stringify(res.after.findings));
  assert.ok(res.fixed.includes('DTSTART:20261221T090000Z\r\n'));
  assert.ok(res.fixed.includes('DTEND:20261221T100000Z\r\n'));
  assert.ok(res.fixed.includes('DTSTAMP:20261217T000000Z\r\n'));
  for (const line of res.fixed.split('\r\n')) {
    assert.ok(utf8ByteLength(line) <= 75, `Line exceeded 75 octets: ${utf8ByteLength(line)}`);
  }

  // Idempotence: second pass makes zero changes
  const second = fixIcs(res.fixed, { stamp: '20261217T000000Z' });
  assert.equal(second.fixed, res.fixed);
  assert.equal(second.changes.length, 0);
  assert.equal(second.after.summary.errors, 0);
});

test('fixIcs rejects invalid --stamp format', () => {
  assert.throws(() => fixIcs('BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n', { stamp: '2026-12-17' }), /Invalid --stamp/);
});

test('fixIcs never fabricates or hides unfixable semantic/security errors', () => {
  const nasty = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Test//Test//EN',
    'BEGIN:VEVENT',
    'UID:bad-1@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T110000Z',
    'DTEND:20261221T100000Z',
    'URL:javascript:alert(1)',
    'END:VEVENT',
    'END:VCALENDAR',
  ].join('\n');

  const res = fixIcs(nasty);
  const ids = new Set(res.after.findings.map((f) => f.ruleId));
  assert.ok(ids.has('ICS-EV-005'), 'DTEND < DTSTART must remain reported');
  assert.ok(ids.has('ICS-SEC-001'), 'javascript: URI must remain reported');
  assert.ok(!ids.has('ICS-PHYS-003'), 'Bare LF should be fixed');
});
