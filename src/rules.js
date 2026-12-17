/**
 * RFC 5545, RFC 5546 (iTIP), cross-client compatibility (Google Calendar,
 * Microsoft Outlook/Exchange, Apple Calendar), and security hygiene rules.
 */

import { parseIcs } from './parser.js';
import { utf8ByteLength } from './physical.js';
import { parseIcsDateValue, parseAndValidateRrule } from './rrule.js';

const VALID_METHODS = new Set([
  'PUBLISH',
  'REQUEST',
  'REPLY',
  'ADD',
  'CANCEL',
  'REFRESH',
  'COUNTER',
  'DECLINECOUNTER',
]);

const CALENDAR_SINGLETONS = new Set(['VERSION', 'PRODID', 'CALSCALE', 'METHOD']);
const EVENT_SINGLETONS = new Set([
  'UID',
  'DTSTAMP',
  'DTSTART',
  'DTEND',
  'DURATION',
  'SUMMARY',
  'LOCATION',
  'DESCRIPTION',
  'STATUS',
  'SEQUENCE',
  'ORGANIZER',
  'RECURRENCE-ID',
  'CLASS',
  'TRANSP',
  'URL',
]);

const VALID_EVENT_STATUS = new Set(['TENTATIVE', 'CONFIRMED', 'CANCELLED']);
const VALID_TODO_STATUS = new Set(['NEEDS-ACTION', 'COMPLETED', 'IN-PROCESS', 'CANCELLED']);
const DURATION_RE = /^[+-]?P(?:\d+W|(?:(\d+D)?(?:T(?:(\d+H)?(\d+M)?(\d+S)?))?))$/;
const DANGEROUS_URI_RE = /^\s*(?:javascript|vbscript|data|file)\s*:/i;
const XSS_HTML_RE = /<script\b|<iframe\b|<object\b|<embed\b|[\s/]on[a-z]+\s*=|javascript\s*:|vbscript\s*:|data\s*:\s*text\/html/i;
const BIDI_OR_CTL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;

const ianaTzCache = new Map();

function isValidIanaTimeZone(tzid) {
  if (!tzid || typeof tzid !== 'string') return false;
  if (ianaTzCache.has(tzid)) return ianaTzCache.get(tzid);
  let ok = false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tzid });
    ok = true;
  } catch {
    ok = false;
  }
  ianaTzCache.set(tzid, ok);
  return ok;
}

function isValidDuration(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!DURATION_RE.test(trimmed)) return false;
  // Must have at least one numeric component (reject bare "P" or "PT")
  return /\d/.test(trimmed);
}

function checkTextEscaping(prop, findings) {
  const val = prop.value;
  for (let i = 0; i < val.length; i++) {
    const ch = val[i];
    if (ch === '\\') {
      const next = val[i + 1];
      if (next === undefined || !['\\', ';', ',', 'n', 'N'].includes(next)) {
        findings.push({
          ruleId: 'ICS-EV-014',
          severity: 'warning',
          category: 'rfc5545',
          clients: ['rfc5545', 'outlook', 'apple'],
          line: prop.line,
          message: `${prop.name} contains invalid backslash escape "\\${next ?? ''}" (RFC 5545 §3.3.11 allows \\\\, \\;, \\,, \\n, \\N).`,
          fixable: false,
        });
        return;
      }
      i++; // skip escaped char
    } else if (ch === ';' || ch === ',') {
      findings.push({
        ruleId: 'ICS-EV-014',
        severity: 'warning',
        category: 'rfc5545',
        clients: ['rfc5545', 'outlook', 'apple'],
        line: prop.line,
        message: `${prop.name} contains unescaped "${ch}" (RFC 5545 §3.3.11 requires escaping commas and semicolons in TEXT values).`,
        fixable: false,
      });
      return;
    }
  }
}

function checkDateProp(prop, definedTimezones, findings, { requiredUtc = false, allowMulti = false } = {}) {
  const tzid = prop.params?.TZID?.[0] ?? null;
  const valueType = prop.params?.VALUE?.[0]?.toUpperCase() ?? null;
  const rawValues = allowMulti ? prop.value.split(',') : [prop.value];
  const parsedValues = [];

  for (const raw of rawValues) {
    const parsed = parseIcsDateValue(raw);
    if (!parsed) {
      findings.push({
        ruleId: 'ICS-EV-004',
        severity: 'error',
        category: 'rfc5545',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: prop.line,
        message: `${prop.name} has an invalid date/time value "${raw.trim()}".`,
        fixable: false,
      });
      continue;
    }
    parsedValues.push(parsed);

    if (valueType === 'DATE' && parsed.kind !== 'date') {
      findings.push({
        ruleId: 'ICS-EV-004',
        severity: 'error',
        category: 'rfc5545',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: prop.line,
        message: `${prop.name} declares VALUE=DATE but value "${raw.trim()}" is a DATE-TIME.`,
        fixable: false,
      });
    } else if (valueType === 'DATE-TIME' && parsed.kind !== 'datetime') {
      findings.push({
        ruleId: 'ICS-EV-004',
        severity: 'error',
        category: 'rfc5545',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: prop.line,
        message: `${prop.name} declares VALUE=DATE-TIME but value "${raw.trim()}" is a DATE.`,
        fixable: false,
      });
    }

    if (requiredUtc && (parsed.kind !== 'datetime' || !parsed.isUtc)) {
      findings.push({
        ruleId: 'ICS-EV-002',
        severity: 'error',
        category: 'rfc5545',
        clients: ['rfc5545', 'google', 'outlook'],
        line: prop.line,
        message: `${prop.name} must be a UTC DATE-TIME ending with "Z" (RFC 5545 §3.8.7.2).`,
        fixable: false,
      });
    }

    if (tzid && parsed.kind === 'date') {
      findings.push({
        ruleId: 'ICS-TZ-003',
        severity: 'error',
        category: 'timezone',
        clients: ['rfc5545', 'outlook', 'apple'],
        line: prop.line,
        message: `${prop.name} specifies TZID=${tzid} on a DATE-only value (RFC 5545 §3.2.19 forbids TZID on VALUE=DATE).`,
        fixable: false,
      });
    }

    if (tzid && parsed.isUtc) {
      findings.push({
        ruleId: 'ICS-TZ-003',
        severity: 'error',
        category: 'timezone',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: prop.line,
        message: `${prop.name} specifies both TZID=${tzid} and trailing UTC "Z" (RFC 5545 §3.2.19 forbids combining TZID with UTC).`,
        fixable: true,
      });
    }
  }

  if (tzid) {
    const upperTz = tzid.toUpperCase();
    if (upperTz === 'UTC' || upperTz === 'GMT' || upperTz === 'ETC/UTC' || upperTz === 'ETC/GMT') {
      findings.push({
        ruleId: 'ICS-TZ-002',
        severity: 'error',
        category: 'timezone',
        clients: ['rfc5545', 'google', 'outlook'],
        line: prop.line,
        message: `${prop.name} uses TZID=${tzid}; RFC 5545 requires trailing "Z" instead of TZID=UTC/GMT.`,
        fixable: true,
      });
    } else {
      if (!definedTimezones.has(tzid)) {
        findings.push({
          ruleId: 'ICS-TZ-004',
          severity: 'warning',
          category: 'timezone',
          clients: ['outlook', 'rfc5545'],
          line: prop.line,
          message: `${prop.name} references TZID="${tzid}" with no matching VTIMEZONE component in this file (Microsoft Outlook/Exchange may shift event times by 1 hour across DST).`,
          fixable: false,
        });
      }
      if (!isValidIanaTimeZone(tzid)) {
        findings.push({
          ruleId: 'ICS-TZ-005',
          severity: 'warning',
          category: 'timezone',
          clients: ['google', 'apple', 'outlook'],
          line: prop.line,
          message: `TZID="${tzid}" is not a recognized IANA timezone identifier (Windows names like "Eastern Standard Time" fail on Google/Apple Calendar unless mapped).`,
          fixable: false,
        });
      }
    }
  }

  return { parsedValues, tzid, valueType };
}

function checkSecurityOnProp(prop, findings) {
  if (['URL', 'ATTACH', 'CONFERENCE', 'ORGANIZER', 'ATTENDEE'].includes(prop.name)) {
    const normalizedUri = prop.value.replace(/[\u0000-\u0020\t]+/g, '');
    if (DANGEROUS_URI_RE.test(normalizedUri)) {
      findings.push({
        ruleId: 'ICS-SEC-001',
        severity: 'error',
        category: 'security',
        clients: ['security', 'google', 'outlook', 'apple'],
        line: prop.line,
        message: `${prop.name} contains a dangerous URI scheme ("${prop.value.slice(0, 32)}...").`,
        fixable: false,
      });
    }
  }
  if (prop.name === 'DESCRIPTION' || prop.name === 'X-ALT-DESC') {
    if (XSS_HTML_RE.test(prop.value)) {
      findings.push({
        ruleId: 'ICS-SEC-002',
        severity: 'error',
        category: 'security',
        clients: ['security', 'outlook', 'google'],
        line: prop.line,
        message: `${prop.name} contains active script or HTML event handler content (XSS risk in rich calendar clients).`,
        fixable: false,
      });
    }
  }
  if (['SUMMARY', 'LOCATION', 'ORGANIZER', 'ATTENDEE', 'UID'].includes(prop.name)) {
    const paramHasBidi = Object.values(prop.params || {}).some(
      (vals) => Array.isArray(vals) && vals.some((v) => BIDI_OR_CTL_RE.test(v))
    );
    if (BIDI_OR_CTL_RE.test(prop.value) || paramHasBidi) {
      findings.push({
        ruleId: 'ICS-SEC-003',
        severity: 'error',
        category: 'security',
        clients: ['security', 'outlook', 'google', 'apple'],
        line: prop.line,
        message: `${prop.name} contains hidden Unicode BiDi override or ASCII control character(s) (spoofing/Trojan Source risk).`,
        fixable: false,
      });
    }
  }
}

function validateAlarm(alarm, findings) {
  const action = alarm.properties.find((p) => p.name === 'ACTION');
  const trigger = alarm.properties.find((p) => p.name === 'TRIGGER');
  const desc = alarm.properties.find((p) => p.name === 'DESCRIPTION');
  const summary = alarm.properties.find((p) => p.name === 'SUMMARY');
  const attendee = alarm.properties.find((p) => p.name === 'ATTENDEE');
  const duration = alarm.properties.find((p) => p.name === 'DURATION');
  const repeat = alarm.properties.find((p) => p.name === 'REPEAT');

  if (!action) {
    findings.push({
      ruleId: 'ICS-ALARM-001',
      severity: 'error',
      category: 'rfc5545',
      clients: ['rfc5545', 'apple', 'outlook'],
      line: alarm.startLine,
      message: 'VALARM is missing required ACTION property.',
      fixable: false,
    });
  }
  if (!trigger) {
    findings.push({
      ruleId: 'ICS-ALARM-001',
      severity: 'error',
      category: 'rfc5545',
      clients: ['rfc5545', 'apple', 'outlook'],
      line: alarm.startLine,
      message: 'VALARM is missing required TRIGGER property.',
      fixable: false,
    });
  } else {
    const valType = trigger.params?.VALUE?.[0]?.toUpperCase();
    if (valType === 'DATE-TIME') {
      const parsed = parseIcsDateValue(trigger.value);
      if (!parsed || !parsed.isUtc) {
        findings.push({
          ruleId: 'ICS-ALARM-001',
          severity: 'error',
          category: 'rfc5545',
          clients: ['rfc5545', 'apple', 'outlook'],
          line: trigger.line,
          message: 'VALARM TRIGGER with VALUE=DATE-TIME must be specified in UTC (trailing "Z").',
          fixable: false,
        });
      }
    } else if (!isValidDuration(trigger.value)) {
      findings.push({
        ruleId: 'ICS-ALARM-001',
        severity: 'error',
        category: 'rfc5545',
        clients: ['rfc5545', 'apple', 'outlook'],
        line: trigger.line,
        message: `VALARM TRIGGER has invalid duration "${trigger.value}".`,
        fixable: false,
      });
    }
  }

  const actionVal = action?.value?.trim().toUpperCase();
  if (actionVal === 'DISPLAY' && !desc) {
    findings.push({
      ruleId: 'ICS-ALARM-002',
      severity: 'error',
      category: 'rfc5545',
      clients: ['rfc5545', 'apple', 'outlook'],
      line: alarm.startLine,
      message: 'VALARM with ACTION:DISPLAY requires a DESCRIPTION property.',
      fixable: false,
    });
  } else if (actionVal === 'EMAIL' && (!desc || !summary || !attendee)) {
    findings.push({
      ruleId: 'ICS-ALARM-002',
      severity: 'error',
      category: 'rfc5545',
      clients: ['rfc5545'],
      line: alarm.startLine,
      message: 'VALARM with ACTION:EMAIL requires DESCRIPTION, SUMMARY, and at least one ATTENDEE.',
      fixable: false,
    });
  }

  if ((duration && !repeat) || (!duration && repeat)) {
    findings.push({
      ruleId: 'ICS-ALARM-003',
      severity: 'error',
      category: 'rfc5545',
      clients: ['rfc5545', 'apple', 'outlook'],
      line: alarm.startLine,
      message: 'VALARM DURATION and REPEAT must be specified together (RFC 5545 §3.6.6).',
      fixable: false,
    });
  }
  if (duration && !isValidDuration(duration.value)) {
    findings.push({
      ruleId: 'ICS-ALARM-003',
      severity: 'error',
      category: 'rfc5545',
      clients: ['rfc5545'],
      line: duration.line,
      message: `VALARM DURATION "${duration.value}" is not a valid RFC 5545 duration.`,
      fixable: false,
    });
  }
}

function buildClientMatrix(findings) {
  const keys = ['rfc5545', 'outlook', 'google', 'apple', 'security'];
  const matrix = {};
  for (const k of keys) {
    let errors = 0;
    let warnings = 0;
    for (const f of findings) {
      if (Array.isArray(f.clients) && f.clients.includes(k)) {
        if (f.severity === 'error') errors++;
        else if (f.severity === 'warning') warnings++;
      }
    }
    matrix[k] = {
      status: errors > 0 ? 'fail' : warnings > 0 ? 'warn' : 'pass',
      errors,
      warnings,
    };
  }
  return matrix;
}

/**
 * Validate raw .ics bytes or string against RFC 5545, RFC 5546 (iTIP),
 * Google/Outlook/Apple compatibility rules, and security hygiene checks.
 *
 * @param {string | Uint8Array} input
 * @param {{ maxLineOctets?: number, file?: string }} [options]
 */
export function validateIcs(input, options = {}) {
  const parsed = parseIcs(input, options);
  const findings = [...parsed.findings];

  const vcalendars = parsed.calendars.filter((c) => c.type === 'VCALENDAR');
  if (vcalendars.length === 0) {
    findings.push({
      ruleId: 'ICS-CAL-001',
      severity: 'error',
      category: 'rfc5545',
      clients: ['rfc5545', 'google', 'outlook', 'apple'],
      line: 1,
      message: 'No VCALENDAR component found in input.',
      fixable: false,
    });
  }

  let eventCount = 0;
  let todoCount = 0;
  let timezoneCount = 0;

  for (const cal of vcalendars) {
    // Check calendar properties & singletons
    const seenCalSingletons = new Set();
    let versionProp = null;
    let prodidProp = null;
    let methodProp = null;
    let xWrTzProp = null;

    for (const prop of cal.properties) {
      checkSecurityOnProp(prop, findings);
      if (CALENDAR_SINGLETONS.has(prop.name)) {
        if (seenCalSingletons.has(prop.name)) {
          findings.push({
            ruleId: 'ICS-CAL-004',
            severity: 'warning',
            category: 'rfc5545',
            clients: ['rfc5545', 'outlook'],
            line: prop.line,
            message: `Duplicate singleton property "${prop.name}" in VCALENDAR.`,
            fixable: false,
          });
        }
        seenCalSingletons.add(prop.name);
      }
      if (prop.name === 'VERSION') versionProp = prop;
      if (prop.name === 'PRODID') prodidProp = prop;
      if (prop.name === 'METHOD') methodProp = prop;
      if (prop.name === 'X-WR-TIMEZONE') xWrTzProp = prop;
    }

    if (!versionProp) {
      findings.push({
        ruleId: 'ICS-CAL-002',
        severity: 'error',
        category: 'rfc5545',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: cal.startLine,
        message: 'VCALENDAR is missing required VERSION:2.0 property.',
        fixable: false,
      });
    } else if (versionProp.value.trim() !== '2.0') {
      findings.push({
        ruleId: 'ICS-CAL-002',
        severity: 'error',
        category: 'rfc5545',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: versionProp.line,
        message: `Unsupported VERSION "${versionProp.value.trim()}" (RFC 5545 requires VERSION:2.0).`,
        fixable: false,
      });
    }

    if (!prodidProp || !prodidProp.value.trim()) {
      findings.push({
        ruleId: 'ICS-CAL-003',
        severity: 'error',
        category: 'rfc5545',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: cal.startLine,
        message: 'VCALENDAR is missing required PRODID property.',
        fixable: false,
      });
    }

    const method = methodProp ? methodProp.value.trim().toUpperCase() : null;
    if (method && !VALID_METHODS.has(method)) {
      findings.push({
        ruleId: 'ICS-CAL-005',
        severity: 'warning',
        category: 'itip',
        clients: ['rfc5545', 'outlook', 'google'],
        line: methodProp.line,
        message: `Unknown iTIP METHOD "${method}".`,
        fixable: false,
      });
    }

    // Collect defined VTIMEZONEs first
    const definedTimezones = new Set();
    for (const child of cal.children) {
      if (child.type === 'VTIMEZONE') {
        timezoneCount++;
        const tzidProp = child.properties.find((p) => p.name === 'TZID');
        if (!tzidProp || !tzidProp.value.trim()) {
          findings.push({
            ruleId: 'ICS-TZ-001',
            severity: 'error',
            category: 'timezone',
            clients: ['rfc5545', 'outlook'],
            line: child.startLine,
            message: 'VTIMEZONE component is missing required TZID property.',
            fixable: false,
          });
        } else {
          definedTimezones.add(tzidProp.value.trim());
        }
        const hasObs = child.children.some((c) => c.type === 'STANDARD' || c.type === 'DAYLIGHT');
        if (!hasObs) {
          findings.push({
            ruleId: 'ICS-TZ-001',
            severity: 'error',
            category: 'timezone',
            clients: ['rfc5545', 'outlook'],
            line: child.startLine,
            message: 'VTIMEZONE must contain at least one STANDARD or DAYLIGHT subcomponent.',
            fixable: false,
          });
        }
      }
    }

    if (xWrTzProp && xWrTzProp.value.trim() && !definedTimezones.has(xWrTzProp.value.trim())) {
      findings.push({
        ruleId: 'ICS-CAL-006',
        severity: 'warning',
        category: 'timezone',
        clients: ['outlook'],
        line: xWrTzProp.line,
        message: `X-WR-TIMEZONE="${xWrTzProp.value.trim()}" has no matching VTIMEZONE component; Outlook ignores X-WR-TIMEZONE.`,
        fixable: false,
      });
    }

    // Validate VEVENTs and VTODOs
    const seenEventKeys = new Map(); // uid::recurrenceId -> line
    const distinctRequestUids = new Set();

    for (const child of cal.children) {
      if (child.type !== 'VEVENT' && child.type !== 'VTODO') continue;
      if (child.type === 'VEVENT') eventCount++;
      if (child.type === 'VTODO') todoCount++;

      const seenSingletons = new Set();
      let uidProp = null;
      let dtstampProp = null;
      let dtstartProp = null;
      let dtendProp = null;
      let durationProp = null;
      let recIdProp = null;
      let organizerProp = null;
      let statusProp = null;
      let sequenceProp = null;
      const attendeeProps = [];
      const exdateProps = [];
      const rruleProps = [];

      for (const prop of child.properties) {
        checkSecurityOnProp(prop, findings);
        if (EVENT_SINGLETONS.has(prop.name)) {
          if (seenSingletons.has(prop.name)) {
            findings.push({
              ruleId: 'ICS-EV-010',
              severity: 'warning',
              category: 'rfc5545',
              clients: ['rfc5545', 'outlook', 'google'],
              line: prop.line,
              message: `Duplicate singleton property "${prop.name}" in ${child.type}.`,
              fixable: false,
            });
          }
          seenSingletons.add(prop.name);
        }

        if (prop.name === 'UID') uidProp = prop;
        else if (prop.name === 'DTSTAMP') dtstampProp = prop;
        else if (prop.name === 'DTSTART') dtstartProp = prop;
        else if (prop.name === 'DTEND') dtendProp = prop;
        else if (prop.name === 'DURATION') durationProp = prop;
        else if (prop.name === 'RECURRENCE-ID') recIdProp = prop;
        else if (prop.name === 'ORGANIZER') organizerProp = prop;
        else if (prop.name === 'STATUS') statusProp = prop;
        else if (prop.name === 'SEQUENCE') sequenceProp = prop;
        else if (prop.name === 'ATTENDEE') attendeeProps.push(prop);
        else if (prop.name === 'EXDATE') exdateProps.push(prop);
        else if (prop.name === 'RRULE') rruleProps.push(prop);
        else if (prop.name === 'SUMMARY' || prop.name === 'LOCATION') {
          checkTextEscaping(prop, findings);
        }
      }

      // UID checks
      if (!uidProp || !uidProp.value.trim()) {
        findings.push({
          ruleId: 'ICS-EV-001',
          severity: 'error',
          category: 'rfc5545',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line: child.startLine,
          message: `${child.type} is missing required UID property.`,
          fixable: false,
        });
      } else {
        const uidVal = uidProp.value;
        if (utf8ByteLength(uidVal) > 255 || /\s/.test(uidVal)) {
          findings.push({
            ruleId: 'ICS-EV-011',
            severity: 'warning',
            category: 'compatibility',
            clients: ['outlook', 'rfc5545'],
            line: uidProp.line,
            message: `UID exceeds 255 octets or contains whitespace (Microsoft Exchange/Outlook may reject or truncate this UID).`,
            fixable: false,
          });
        }
        const key = `${uidVal}::${recIdProp?.value ?? ''}`;
        if (seenEventKeys.has(key)) {
          findings.push({
            ruleId: 'ICS-EV-001',
            severity: 'error',
            category: 'rfc5545',
            clients: ['rfc5545', 'google', 'outlook', 'apple'],
            line: uidProp.line,
            message: `Duplicate UID "${uidVal}" (already defined at line ${seenEventKeys.get(key)}) without a distinct RECURRENCE-ID.`,
            fixable: false,
          });
        } else {
          seenEventKeys.set(key, uidProp.line);
        }
        if (child.type === 'VEVENT') distinctRequestUids.add(uidVal);
      }

      // DTSTAMP
      if (!dtstampProp) {
        findings.push({
          ruleId: 'ICS-EV-002',
          severity: 'error',
          category: 'rfc5545',
          clients: ['rfc5545', 'google', 'outlook'],
          line: child.startLine,
          message: `${child.type} is missing required DTSTAMP property (UTC).`,
          fixable: true,
        });
      } else {
        checkDateProp(dtstampProp, definedTimezones, findings, { requiredUtc: true });
      }

      // DTSTART
      let dtstartInfo = null;
      if (!dtstartProp) {
        if (child.type === 'VEVENT' && (!method || method === 'PUBLISH' || method === 'REQUEST')) {
          findings.push({
            ruleId: 'ICS-EV-003',
            severity: 'error',
            category: 'rfc5545',
            clients: ['rfc5545', 'google', 'outlook', 'apple'],
            line: child.startLine,
            message: 'VEVENT is missing required DTSTART property.',
            fixable: false,
          });
        }
      } else {
        dtstartInfo = checkDateProp(dtstartProp, definedTimezones, findings);
      }

      // DTEND & DURATION
      if (dtendProp && durationProp) {
        findings.push({
          ruleId: 'ICS-EV-006',
          severity: 'error',
          category: 'rfc5545',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line: durationProp.line,
          message: `${child.type} specifies both DTEND and DURATION (mutually exclusive per RFC 5545 §3.6.1).`,
          fixable: false,
        });
      }

      if (dtendProp) {
        const dtendInfo = checkDateProp(dtendProp, definedTimezones, findings);
        const ds = dtstartInfo?.parsedValues?.[0];
        const de = dtendInfo?.parsedValues?.[0];
        if (ds && de) {
          if (ds.kind !== de.kind) {
            findings.push({
              ruleId: 'ICS-EV-007',
              severity: 'error',
              category: 'rfc5545',
              clients: ['rfc5545', 'google', 'outlook', 'apple'],
              line: dtendProp.line,
              message: `DTEND type (${de.kind}) does not match DTSTART type (${ds.kind}).`,
              fixable: false,
            });
          } else if (de.utcMs < ds.utcMs && dtstartInfo.tzid === dtendInfo.tzid && ds.isUtc === de.isUtc) {
            findings.push({
              ruleId: 'ICS-EV-005',
              severity: 'error',
              category: 'rfc5545',
              clients: ['rfc5545', 'google', 'outlook', 'apple'],
              line: dtendProp.line,
              message: 'DTEND is earlier than DTSTART.',
              fixable: false,
            });
          } else if (ds.kind === 'date' && de.utcMs === ds.utcMs) {
            findings.push({
              ruleId: 'ICS-EV-005',
              severity: 'warning',
              category: 'compatibility',
              clients: ['rfc5545', 'outlook', 'apple'],
              line: dtendProp.line,
              message: 'All-day event has DTEND equal to DTSTART; RFC 5545 DTEND is non-inclusive (use the next day for a 1-day event).',
              fixable: false,
            });
          }
        }
      }

      if (durationProp && !isValidDuration(durationProp.value)) {
        findings.push({
          ruleId: 'ICS-EV-009',
          severity: 'error',
          category: 'rfc5545',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line: durationProp.line,
          message: `Invalid DURATION value "${durationProp.value}".`,
          fixable: false,
        });
      }

      // EXDATE & RECURRENCE-ID alignment with DTSTART
      const ds = dtstartInfo?.parsedValues?.[0] ?? null;
      const dsTzid = dtstartInfo?.tzid ?? null;

      for (const exProp of exdateProps) {
        const exInfo = checkDateProp(exProp, definedTimezones, findings, { allowMulti: true });
        if (ds && exInfo.parsedValues.length > 0) {
          if (exInfo.parsedValues.some((v) => v.kind !== ds.kind)) {
            findings.push({
              ruleId: 'ICS-EV-008',
              severity: 'warning',
              category: 'compatibility',
              clients: ['outlook', 'google', 'rfc5545'],
              line: exProp.line,
              message: `EXDATE value type does not match DTSTART (${ds.kind}); clients may silently ignore this excluded date.`,
              fixable: false,
            });
          } else if (dsTzid && exInfo.tzid !== dsTzid && !exInfo.parsedValues[0].isUtc) {
            findings.push({
              ruleId: 'ICS-EV-008',
              severity: 'warning',
              category: 'compatibility',
              clients: ['outlook', 'google'],
              line: exProp.line,
              message: `EXDATE TZID ("${exInfo.tzid ?? 'floating'}") does not match DTSTART TZID ("${dsTzid}"); Outlook/Google may fail to exclude this occurrence.`,
              fixable: false,
            });
          }
        }
      }

      if (recIdProp) {
        const recInfo = checkDateProp(recIdProp, definedTimezones, findings);
        if (ds && recInfo.parsedValues[0] && recInfo.parsedValues[0].kind !== ds.kind) {
          findings.push({
            ruleId: 'ICS-EV-008',
            severity: 'warning',
            category: 'compatibility',
            clients: ['outlook', 'google', 'rfc5545'],
            line: recIdProp.line,
            message: `RECURRENCE-ID value type does not match DTSTART (${ds.kind}).`,
            fixable: false,
          });
        }
      }

      // RRULE validation
      for (const rrProp of rruleProps) {
        const { findings: rrFindings } = parseAndValidateRrule(rrProp.value, {
          line: rrProp.line,
          dtstart: ds,
          dtstartTzid: dsTzid,
        });
        findings.push(...rrFindings);
      }

      // STATUS & SEQUENCE
      if (statusProp) {
        const st = statusProp.value.trim().toUpperCase();
        const allowed = child.type === 'VEVENT' ? VALID_EVENT_STATUS : VALID_TODO_STATUS;
        if (!allowed.has(st)) {
          findings.push({
            ruleId: 'ICS-EV-012',
            severity: 'warning',
            category: 'rfc5545',
            clients: ['rfc5545', 'outlook'],
            line: statusProp.line,
            message: `Invalid STATUS "${st}" for ${child.type}.`,
            fixable: false,
          });
        }
      }
      if (sequenceProp && !/^\d+$/.test(sequenceProp.value.trim())) {
        findings.push({
          ruleId: 'ICS-EV-012',
          severity: 'warning',
          category: 'rfc5545',
          clients: ['rfc5545', 'outlook'],
          line: sequenceProp.line,
          message: `SEQUENCE must be a non-negative integer; got "${sequenceProp.value.trim()}".`,
          fixable: false,
        });
      }

      // ORGANIZER & ATTENDEE mailto: checks
      for (const addrProp of [organizerProp, ...attendeeProps].filter(Boolean)) {
        const v = addrProp.value.trim();
        if (!DANGEROUS_URI_RE.test(v) && !/^mailto:[^\s@]+@[^\s@]+\.[^\s@]+$/i.test(v)) {
          findings.push({
            ruleId: 'ICS-EV-013',
            severity: 'warning',
            category: 'compatibility',
            clients: ['outlook', 'google', 'apple'],
            line: addrProp.line,
            message: `${addrProp.name} value "${v}" is not a standard mailto:user@domain URI.`,
            fixable: false,
          });
        }
      }

      // iTIP (RFC 5546) checks for VEVENT
      if (child.type === 'VEVENT' && method === 'REQUEST') {
        if (!organizerProp || attendeeProps.length === 0) {
          findings.push({
            ruleId: 'ICS-ITIP-001',
            severity: 'error',
            category: 'itip',
            clients: ['google', 'outlook', 'apple', 'rfc5545'],
            line: child.startLine,
            message: 'METHOD:REQUEST invite requires both ORGANIZER and at least one ATTENDEE (otherwise Google/Outlook hide RSVP buttons).',
            fixable: false,
          });
        }
      } else if (child.type === 'VEVENT' && method === 'CANCEL') {
        if (!organizerProp || statusProp?.value?.trim().toUpperCase() !== 'CANCELLED') {
          findings.push({
            ruleId: 'ICS-ITIP-003',
            severity: 'error',
            category: 'itip',
            clients: ['outlook', 'google', 'rfc5545'],
            line: child.startLine,
            message: 'METHOD:CANCEL requires ORGANIZER and STATUS:CANCELLED for Outlook/Google Calendar to remove the meeting.',
            fixable: false,
          });
        }
      } else if (child.type === 'VEVENT' && method === 'PUBLISH' && attendeeProps.length > 0) {
        findings.push({
          ruleId: 'ICS-ITIP-004',
          severity: 'warning',
          category: 'itip',
          clients: ['google', 'outlook'],
          line: child.startLine,
          message: 'METHOD:PUBLISH contains ATTENDEE properties; use METHOD:REQUEST if you want Google Calendar/Outlook to show Accept/Decline RSVP actions.',
          fixable: false,
        });
      }

      // Validate nested VALARMs
      for (const sub of child.children) {
        if (sub.type === 'VALARM') {
          for (const p of sub.properties) checkSecurityOnProp(p, findings);
          validateAlarm(sub, findings);
        }
      }
    }

    if (method === 'REQUEST' && distinctRequestUids.size > 1) {
      findings.push({
        ruleId: 'ICS-ITIP-002',
        severity: 'warning',
        category: 'itip',
        clients: ['google', 'outlook'],
        line: cal.startLine,
        message: `METHOD:REQUEST contains ${distinctRequestUids.size} distinct VEVENT UIDs; Google Calendar and Outlook expect a single meeting UID per REQUEST invite.`,
        fixable: false,
      });
    }
  }

  // Sort findings deterministically by line, then severity (error before warning), then ruleId
  findings.sort((a, b) => {
    const la = a.line ?? 0;
    const lb = b.line ?? 0;
    if (la !== lb) return la - lb;
    if (a.severity !== b.severity) return a.severity === 'error' ? -1 : 1;
    return String(a.ruleId).localeCompare(String(b.ruleId));
  });

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const clientMatrix = buildClientMatrix(findings);

  return {
    file: options.file ?? '<input>',
    ok: errorCount === 0,
    summary: {
      errors: errorCount,
      warnings: warningCount,
      calendars: vcalendars.length,
      events: eventCount,
      todos: todoCount,
      timezones: timezoneCount,
      physical: parsed.stats,
    },
    clients: clientMatrix,
    findings,
    calendars: parsed.calendars,
  };
}
