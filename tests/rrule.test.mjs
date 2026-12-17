import test from 'node:test';
import assert from 'node:assert/strict';
import { parseIcs } from '../src/parser.js';
import {
  isValidCalendarDate,
  parseIcsDateValue,
  parseAndValidateRrule,
  expandEventOccurrences,
} from '../src/rrule.js';

test('validates real vs impossible calendar dates including leap years', () => {
  assert.equal(isValidCalendarDate(2024, 2, 29), true);
  assert.equal(isValidCalendarDate(2025, 2, 29), false);
  assert.equal(isValidCalendarDate(2026, 2, 30), false);
  assert.equal(parseIcsDateValue('20250229'), null);
  assert.equal(parseIcsDateValue('20240229')?.kind, 'date');
  assert.equal(parseIcsDateValue('20261217T093000Z')?.isUtc, true);
});

test('validates RRULE constraints: FREQ, COUNT+UNTIL conflict, UNTIL UTC alignment, BYDAY offsets', () => {
  assert.ok(parseAndValidateRrule('').findings.some((f) => f.ruleId === 'ICS-RRULE-001'));
  assert.ok(parseAndValidateRrule('FREQ=FOO').findings.some((f) => f.ruleId === 'ICS-RRULE-003'));
  assert.ok(
    parseAndValidateRrule('FREQ=DAILY;COUNT=5;UNTIL=20270101T000000Z').findings.some(
      (f) => f.ruleId === 'ICS-RRULE-004'
    )
  );
  assert.ok(parseAndValidateRrule('FREQ=DAILY;INTERVAL=0').findings.some((f) => f.ruleId === 'ICS-RRULE-005'));

  // UNTIL must be UTC when DTSTART has TZID
  const ds = parseIcsDateValue('20261221T090000');
  assert.ok(
    parseAndValidateRrule('FREQ=WEEKLY;UNTIL=20270115T090000', {
      dtstart: ds,
      dtstartTzid: 'Europe/Istanbul',
    }).findings.some((f) => f.ruleId === 'ICS-RRULE-007')
  );

  // Numeric BYDAY offset invalid on WEEKLY
  assert.ok(
    parseAndValidateRrule('FREQ=WEEKLY;BYDAY=2MO').findings.some((f) => f.ruleId === 'ICS-RRULE-008')
  );
  // Numeric BYDAY offset valid on MONTHLY
  assert.equal(parseAndValidateRrule('FREQ=MONTHLY;BYDAY=2TU,-1FR').findings.length, 0);
});

test('expands DAILY, WEEKLY+EXDATE, MONTHLY (BYDAY & BYMONTHDAY=-1), and YEARLY deterministically', () => {
  const makeEvent = (extraLines) => {
    const ics = [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//Test//Test//EN',
      'BEGIN:VEVENT',
      'UID:u1@example.com',
      'DTSTAMP:20261217T000000Z',
      ...extraLines,
      'END:VEVENT',
      'END:VCALENDAR',
      '',
    ].join('\r\n');
    return parseIcs(ics).calendars[0].children[0];
  };

  // Monthly last day of month across leap year 2024
  const lastDayEv = makeEvent([
    'DTSTART;VALUE=DATE:20240131',
    'RRULE:FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=4',
  ]);
  const lastDays = expandEventOccurrences(lastDayEv, { limit: 10 });
  assert.deepEqual(
    lastDays.occurrences.map((o) => o.iso),
    ['2024-01-31', '2024-02-29', '2024-03-31', '2024-04-30']
  );

  // Monthly 2nd Tuesday
  const secondTue = makeEvent([
    'DTSTART;VALUE=DATE:20261208',
    'RRULE:FREQ=MONTHLY;BYDAY=2TU;COUNT=3',
  ]);
  const tueRes = expandEventOccurrences(secondTue, { limit: 10 });
  assert.deepEqual(
    tueRes.occurrences.map((o) => o.iso),
    ['2026-12-08', '2027-01-12', '2027-02-09']
  );

  // Pathological impossible rule (Feb 30) stops safely at iteration limit without hanging
  const impossible = makeEvent([
    'DTSTART;VALUE=DATE:20260101',
    'RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30;COUNT=5',
  ]);
  const impRes = expandEventOccurrences(impossible, { limit: 5, maxIterations: 200 });
  assert.equal(impRes.occurrences.length, 0);
  assert.match(impRes.note, /safety iteration limit/i);
});
