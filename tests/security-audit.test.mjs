import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import { validateIcs } from '../src/rules.js';
import { fixIcs } from '../src/fixer.js';
import { parseIcs } from '../src/parser.js';
import { parseAndValidateRrule, expandEventOccurrences } from '../src/rrule.js';
import { runCli } from '../src/cli.js';

test('Audit #1: fixIcs preserves quoted parameters containing colons when normalizing TZID=UTC', () => {
  const ics = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Audit//Test//EN',
    'BEGIN:VEVENT',
    'UID:colon-param@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART;X-LABEL="Time: 09:00";TZID=UTC:20261221T090000',
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n');
  const res = fixIcs(ics);
  assert.ok(
    res.fixed.includes('DTSTART;X-LABEL="Time: 09:00":20261221T090000Z'),
    `Quoted colon parameter was corrupted:\n${res.fixed}`
  );
  assert.equal(res.after.summary.errors, 0);
});

test('Audit #2: ICS-SEC-001 catches control-char/tab obfuscated javascript: URIs', () => {
  const ics = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Audit//Test//EN',
    'BEGIN:VEVENT',
    'UID:obf-uri@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'URL:java\tscript:alert(1)',
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n');
  assert.ok(validateIcs(ics).findings.some((f) => f.ruleId === 'ICS-SEC-001'));
});

test('Audit #3: ICS-SEC-003 catches Unicode BiDi Trojan Source hidden inside CN parameter', () => {
  const ics = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Audit//Test//EN',
    'BEGIN:VEVENT',
    'UID:bidi-cn@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'ORGANIZER;CN="CEO\u202Efake":mailto:ceo@example.com',
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n');
  assert.ok(validateIcs(ics).findings.some((f) => f.ruleId === 'ICS-SEC-003'));
});

test('Audit #4: does not falsely compare UTC DTSTART against floating DTEND', () => {
  const ics = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Audit//Test//EN',
    'BEGIN:VEVENT',
    'UID:mixed-utc-float@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'DTEND:20261221T080000',
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n');
  const r = validateIcs(ics);
  assert.ok(!r.findings.some((f) => f.ruleId === 'ICS-EV-005'));
});

test('Audit #5: BYSETPOS validation and expansion (last business day of month)', () => {
  assert.ok(parseAndValidateRrule('FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=0').findings.some((f) => f.ruleId === 'ICS-RRULE-008'));
  assert.ok(parseAndValidateRrule('FREQ=MONTHLY;BYDAY=MO;BYSETPOS=999').findings.some((f) => f.ruleId === 'ICS-RRULE-008'));

  const ics = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Audit//Test//EN',
    'BEGIN:VEVENT',
    'UID:bysetpos-1@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART;VALUE=DATE:20261201',
    'RRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3',
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n');
  const ev = parseIcs(ics).calendars[0].children[0];
  const exp = expandEventOccurrences(ev, { limit: 10 });
  // Dec 2026 last weekday = Thu 31; Jan 2027 last weekday = Fri 29 (30=Sat, 31=Sun); Feb 2027 last weekday = Fri 26 (27=Sat, 28=Sun)
  assert.deepEqual(
    exp.occurrences.map((o) => o.iso),
    ['2026-12-31', '2027-01-29', '2027-02-26']
  );
});

test('Audit #6: CLI fix and expand reject directory target with clean 1-line error (exit 2)', () => {
  const dir = fs.mkdtempSync(os.tmpdir() + '/ics-dir-check-');
  const rFix = runCli(['fix', dir]);
  assert.equal(rFix.exitCode, 2);
  assert.match(rFix.stderr, /^Error: Path is a directory:/);

  const rExp = runCli(['expand', dir]);
  assert.equal(rExp.exitCode, 2);
  assert.match(rExp.stderr, /^Error: Path is a directory:/);
});

test('Audit #7: XSS detection catches slash-delimited <svg/onload=...> and data:text/html', () => {
  const ics = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Audit//Test//EN',
    'BEGIN:VEVENT',
    'UID:svg-xss@example.com',
    'DTSTAMP:20261217T000000Z',
    'DTSTART:20261221T090000Z',
    'X-ALT-DESC;FMTTYPE=text/html:<svg/onload=alert(1)>',
    'DESCRIPTION:Click data:text/html;base64,PHNjcmlwdD4=',
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n');
  const secFindings = validateIcs(ics).findings.filter((f) => f.ruleId === 'ICS-SEC-002');
  assert.equal(secFindings.length, 2);
});

test('Audit #8: parser params use null-prototype objects immune to prototype keys', () => {
  const ics = 'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//P//P//EN\r\nBEGIN:VEVENT\r\nUID:p@x.com\r\nDTSTAMP:20261217T000000Z\r\nDTSTART:20261221T090000Z\r\nATTENDEE;__proto__=polluted;constructor=x:mailto:a@b.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n';
  const parsed = parseIcs(ics);
  const att = parsed.calendars[0].children[0].properties.find((p) => p.name === 'ATTENDEE');
  assert.equal(Object.getPrototypeOf(att.params), null);
  assert.equal(({}).polluted, undefined);
});

test('Audit #9: CLI rejects mismatched subcommand flags cleanly instead of ignoring them', () => {
  assert.equal(runCli(['check', '-', '--in-place'], { stdin: '' }).exitCode, 2);
  assert.equal(runCli(['fix', '-', '--strict'], { stdin: '' }).exitCode, 2);
  assert.equal(runCli(['check', '-', '--limit', '5'], { stdin: '' }).exitCode, 2);
});

test('Audit #10: examples/clean-invite.ics passes --strict and examples/broken-outlook.ics auto-fixes cleanly', () => {
  const cleanRes = runCli(['check', 'examples/clean-invite.ics', '--strict']);
  assert.equal(cleanRes.exitCode, 0, cleanRes.stdout || cleanRes.stderr);

  const brokenRes = runCli(['check', 'examples/broken-outlook.ics']);
  assert.equal(brokenRes.exitCode, 1);

  const fixedRes = runCli(['fix', 'examples/broken-outlook.ics', '--stamp', '20261217T080000Z']);
  assert.equal(fixedRes.exitCode, 0);

  const recheck = runCli(['check', '-', '--strict'], { stdin: fixedRes.stdout });
  assert.equal(recheck.exitCode, 0, recheck.stdout);
});

test('Audit #11: repo hygiene — zero dependencies, synced versions, zero secrets or local paths', () => {
  const pkg = JSON.parse(fs.readFileSync('./package.json', 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);

  const verRes = runCli(['--version']);
  assert.equal(verRes.stdout.trim(), pkg.version);

  const scanFiles = [
    ...fs.readdirSync('./src').map((f) => `src/${f}`),
    'bin/ics-doctor.js',
    'action.yml',
  ];
  for (const f of scanFiles) {
    const content = fs.readFileSync(f, 'utf8');
    const secretRe = new RegExp(['gh' + 'p_', 'gh' + 'o_', 'sk-[A-Za-z0-9]{20}', 'C:' + '\\\\' + 'Users' + '\\\\'].join('|'), 'i');
    assert.ok(!secretRe.test(content), `Suspicious secret/path in ${f}`);
    assert.ok(!/\bnpx\s+ics-doctor\b/.test(content), `Unpublished npx command in ${f}`);
  }
});
