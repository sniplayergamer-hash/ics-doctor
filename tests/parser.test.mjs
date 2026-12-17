import test from 'node:test';
import assert from 'node:assert/strict';
import { parseIcs, parseContentLine } from '../src/parser.js';

test('parses quoted parameters containing colons, semicolons, and commas', () => {
  const line = 'ATTENDEE;CN="Yılmaz, Ahmet: Ekip; 1";MEMBER="mailto:a@x.com","mailto:b@x.com":mailto:ahmet@example.com';
  const { prop, findings } = parseContentLine(line, 10);
  assert.equal(findings.length, 0);
  assert.equal(prop.name, 'ATTENDEE');
  assert.equal(prop.params.CN[0], 'Yılmaz, Ahmet: Ekip; 1');
  assert.deepEqual(prop.params.MEMBER, ['mailto:a@x.com', 'mailto:b@x.com']);
  assert.equal(prop.value, 'mailto:ahmet@example.com');
});

test('reports syntax errors: unclosed quote, missing colon, invalid name, malformed param', () => {
  assert.ok(parseContentLine('ATTENDEE;CN="Unclosed:mailto:a@b.com', 1).findings.some((f) => f.ruleId === 'ICS-PARSE-001'));
  assert.ok(parseContentLine('NO_COLON_HERE', 2).findings.some((f) => f.ruleId === 'ICS-PARSE-002'));
  assert.ok(parseContentLine('BAD NAME:value', 3).findings.some((f) => f.ruleId === 'ICS-PARSE-003'));
  assert.ok(parseContentLine('SUMMARY;BADPARAM:Hello', 4).findings.some((f) => f.ruleId === 'ICS-PARSE-004'));
});

test('reports unclosed BEGIN, mismatched END, and content outside VCALENDAR', () => {
  const unclosed = parseIcs('BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Hi\r\nEND:VCALENDAR\r\n');
  assert.ok(unclosed.findings.some((f) => f.ruleId === 'ICS-PARSE-006'));

  const neverClosed = parseIcs('BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Hi\r\n');
  assert.ok(neverClosed.findings.some((f) => f.ruleId === 'ICS-PARSE-005'));

  const outside = parseIcs('SUMMARY:Loose\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\n');
  assert.ok(outside.findings.some((f) => f.ruleId === 'ICS-PARSE-007'));
});

test('blocks excessive nesting depth (> 16) with ICS-PARSE-008', () => {
  const lines = [];
  for (let i = 0; i < 20; i++) lines.push('BEGIN:VCALENDAR');
  for (let i = 0; i < 20; i++) lines.push('END:VCALENDAR');
  const res = parseIcs(lines.join('\r\n') + '\r\n');
  assert.ok(res.findings.some((f) => f.ruleId === 'ICS-PARSE-008'));
});
