import test from 'node:test';
import assert from 'node:assert/strict';
import { validateIcs } from '../src/rules.js';

function wrapCalendar(lines) {
  return ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Test//Suite//EN', ...lines, 'END:VCALENDAR', ''].join('\r\n');
}

test('valid minimal VEVENT passes with 0 errors and 0 warnings across all clients', () => {
  const ics = wrapCalendar([
    'BEGIN:VEVENT',
    'UID:clean-1@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'DTEND:20261221T100000Z',
    'SUMMARY:Clean Sync',
    'END:VEVENT',
  ]);
  const r = validateIcs(ics);
  assert.equal(r.ok, true);
  assert.equal(r.summary.errors, 0);
  assert.equal(r.summary.warnings, 0);
  for (const client of Object.values(r.clients)) {
    assert.equal(client.status, 'pass');
  }
});

test('catches duplicate UID unless distinct RECURRENCE-ID is present', () => {
  const dup = wrapCalendar([
    'BEGIN:VEVENT',
    'UID:same@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'END:VEVENT',
    'BEGIN:VEVENT',
    'UID:same@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261222T090000Z',
    'END:VEVENT',
  ]);
  assert.ok(validateIcs(dup).findings.some((f) => f.ruleId === 'ICS-EV-001'));

  const override = wrapCalendar([
    'BEGIN:VEVENT',
    'UID:same@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'RRULE:FREQ=DAILY;COUNT=3',
    'END:VEVENT',
    'BEGIN:VEVENT',
    'UID:same@example.com',
    'RECURRENCE-ID:20261222T090000Z',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261222T110000Z',
    'END:VEVENT',
  ]);
  assert.equal(validateIcs(override).summary.errors, 0);
});

test('catches timezone pitfalls: TZID=UTC, TZID+Z, missing VTIMEZONE, non-IANA Windows TZID', () => {
  const ics = wrapCalendar([
    'BEGIN:VEVENT',
    'UID:tz-1@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART;TZID=Eastern Standard Time:20261221T090000',
    'DTEND;TZID=UTC:20261221T100000Z',
    'END:VEVENT',
  ]);
  const ids = new Set(validateIcs(ics).findings.map((f) => f.ruleId));
  assert.ok(ids.has('ICS-TZ-002'));
  assert.ok(ids.has('ICS-TZ-003'));
  assert.ok(ids.has('ICS-TZ-004'));
  assert.ok(ids.has('ICS-TZ-005'));
});

test('catches iTIP RFC 5546 violations for REQUEST, CANCEL, and PUBLISH', () => {
  const reqMissing = wrapCalendar([
    'METHOD:REQUEST',
    'BEGIN:VEVENT',
    'UID:req-1@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'END:VEVENT',
  ]);
  assert.ok(validateIcs(reqMissing).findings.some((f) => f.ruleId === 'ICS-ITIP-001'));

  const cancelBad = wrapCalendar([
    'METHOD:CANCEL',
    'BEGIN:VEVENT',
    'UID:can-1@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'STATUS:CONFIRMED',
    'END:VEVENT',
  ]);
  assert.ok(validateIcs(cancelBad).findings.some((f) => f.ruleId === 'ICS-ITIP-003'));

  const pubAtt = wrapCalendar([
    'METHOD:PUBLISH',
    'BEGIN:VEVENT',
    'UID:pub-1@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'ATTENDEE:mailto:alice@example.com',
    'END:VEVENT',
  ]);
  assert.ok(validateIcs(pubAtt).findings.some((f) => f.ruleId === 'ICS-ITIP-004'));
});

test('catches VALARM errors and security hygiene threats (XSS, dangerous URI, BiDi/CTL)', () => {
  const ics = wrapCalendar([
    'BEGIN:VEVENT',
    'UID:sec-alarm@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'DTEND:20261221T100000Z',
    'SUMMARY:Invoice\u202Efdp.exe',
    'URL:javascript:alert(1)',
    'X-ALT-DESC;FMTTYPE=text/html:<img src=x onerror=alert(1)>',
    'BEGIN:VALARM',
    'ACTION:DISPLAY',
    'TRIGGER:-PT15M',
    'REPEAT:2',
    'END:VALARM',
    'END:VEVENT',
  ]);
  const r = validateIcs(ics);
  const ids = new Set(r.findings.map((f) => f.ruleId));
  assert.ok(ids.has('ICS-ALARM-002'));
  assert.ok(ids.has('ICS-ALARM-003'));
  assert.ok(ids.has('ICS-SEC-001'));
  assert.ok(ids.has('ICS-SEC-002'));
  assert.ok(ids.has('ICS-SEC-003'));
  assert.equal(r.clients.security.status, 'fail');
});
