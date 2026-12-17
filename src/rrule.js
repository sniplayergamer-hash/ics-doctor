/**
 * RFC 5545 §3.3.10 RRULE validator and deterministic offline occurrence expander.
 */

const VALID_FREQS = new Set([
  'SECONDLY',
  'MINUTELY',
  'HOURLY',
  'DAILY',
  'WEEKLY',
  'MONTHLY',
  'YEARLY',
]);

const VALID_DAYS = ['SU', 'MO', 'TU', 'WE', 'TH', 'FR', 'SA'];
const VALID_DAY_SET = new Set(VALID_DAYS);
const BYDAY_TOKEN_RE = /^([+-]?(?:[1-9]|[1-4][0-9]|5[0-3]))?(SU|MO|TU|WE|TH|FR|SA)$/;

const KNOWN_RRULE_KEYS = new Set([
  'FREQ',
  'UNTIL',
  'COUNT',
  'INTERVAL',
  'BYSECOND',
  'BYMINUTE',
  'BYHOUR',
  'BYDAY',
  'BYMONTHDAY',
  'BYYEARDAY',
  'BYWEEKNO',
  'BYMONTH',
  'BYSETPOS',
  'WKST',
]);

/**
 * Check whether a calendar date (year, month 1..12, day 1..31) is real.
 */
export function isValidCalendarDate(year, month, day) {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(Date.UTC(year, month - 1, day));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day
  );
}

/**
 * Parse an RFC 5545 DATE or DATE-TIME string.
 * Returns null if syntactically or calendrically invalid.
 */
export function parseIcsDateValue(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();

  const dateMatch = /^(\d{4})(\d{2})(\d{2})$/.exec(trimmed);
  if (dateMatch) {
    const year = Number(dateMatch[1]);
    const month = Number(dateMatch[2]);
    const day = Number(dateMatch[3]);
    if (!isValidCalendarDate(year, month, day)) return null;
    return {
      kind: 'date',
      year,
      month,
      day,
      hour: 0,
      minute: 0,
      second: 0,
      isUtc: false,
      utcMs: Date.UTC(year, month - 1, day, 0, 0, 0),
    };
  }

  const dtMatch = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(Z)?$/.exec(trimmed);
  if (dtMatch) {
    const year = Number(dtMatch[1]);
    const month = Number(dtMatch[2]);
    const day = Number(dtMatch[3]);
    const hour = Number(dtMatch[4]);
    const minute = Number(dtMatch[5]);
    const second = Number(dtMatch[6]);
    const isUtc = dtMatch[7] === 'Z';
    if (!isValidCalendarDate(year, month, day)) return null;
    if (hour > 23 || minute > 59 || second > 60) return null;
    return {
      kind: 'datetime',
      year,
      month,
      day,
      hour,
      minute,
      second: Math.min(second, 59),
      isUtc,
      utcMs: Date.UTC(year, month - 1, day, hour, minute, Math.min(second, 59)),
    };
  }

  return null;
}

/**
 * Format a parsed date/datetime back to an ISO-like human string.
 */
export function formatOccurrence(dt, tzid = null) {
  const pad2 = (n) => String(n).padStart(2, '0');
  const pad4 = (n) => String(n).padStart(4, '0');
  const d = `${pad4(dt.year)}-${pad2(dt.month)}-${pad2(dt.day)}`;
  if (dt.kind === 'date') return d;
  const t = `${pad2(dt.hour)}:${pad2(dt.minute)}:${pad2(dt.second)}`;
  if (dt.isUtc) return `${d}T${t}Z`;
  if (tzid) return `${d}T${t} [${tzid}]`;
  return `${d}T${t}`;
}

/**
 * Parse and validate an RFC 5545 RRULE string.
 */
export function parseAndValidateRrule(rruleStr, context = {}) {
  const line = context.line ?? 1;
  const findings = [];
  const parts = Object.create(null);

  if (!rruleStr || !rruleStr.trim()) {
    findings.push({
      ruleId: 'ICS-RRULE-001',
      severity: 'error',
      category: 'rrule',
      clients: ['rfc5545', 'google', 'outlook', 'apple'],
      line,
      message: 'RRULE value is empty.',
      fixable: false,
    });
    return { rule: null, findings };
  }

  for (const token of rruleStr.split(';')) {
    if (!token) continue;
    const eq = token.indexOf('=');
    if (eq <= 0 || eq === token.length - 1) {
      findings.push({
        ruleId: 'ICS-RRULE-001',
        severity: 'error',
        category: 'rrule',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line,
        message: `Malformed RRULE part "${token}" (expected KEY=VALUE).`,
        fixable: false,
      });
      continue;
    }
    const key = token.slice(0, eq).toUpperCase();
    const val = token.slice(eq + 1);
    if (!KNOWN_RRULE_KEYS.has(key)) {
      findings.push({
        ruleId: 'ICS-RRULE-002',
        severity: 'error',
        category: 'rrule',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line,
        message: `Unknown RRULE part "${key}".`,
        fixable: false,
      });
      continue;
    }
    if (parts[key] !== undefined) {
      findings.push({
        ruleId: 'ICS-RRULE-002',
        severity: 'error',
        category: 'rrule',
        clients: ['rfc5545'],
        line,
        message: `Duplicate RRULE part "${key}".`,
        fixable: false,
      });
    }
    parts[key] = val;
  }

  if (!parts.FREQ || !VALID_FREQS.has(parts.FREQ.toUpperCase())) {
    findings.push({
      ruleId: 'ICS-RRULE-003',
      severity: 'error',
      category: 'rrule',
      clients: ['rfc5545', 'google', 'outlook', 'apple'],
      line,
      message: `RRULE requires a valid FREQ (DAILY, WEEKLY, MONTHLY, YEARLY, ...); got "${parts.FREQ ?? ''}".`,
      fixable: false,
    });
  } else {
    parts.FREQ = parts.FREQ.toUpperCase();
  }

  if (parts.COUNT !== undefined && parts.UNTIL !== undefined) {
    findings.push({
      ruleId: 'ICS-RRULE-004',
      severity: 'error',
      category: 'rrule',
      clients: ['rfc5545', 'google', 'outlook', 'apple'],
      line,
      message: 'RRULE cannot contain both COUNT and UNTIL (RFC 5545 §3.3.10).',
      fixable: false,
    });
  }

  let count = null;
  if (parts.COUNT !== undefined) {
    if (!/^[1-9]\d*$/.test(parts.COUNT)) {
      findings.push({
        ruleId: 'ICS-RRULE-005',
        severity: 'error',
        category: 'rrule',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line,
        message: `RRULE COUNT must be a positive integer; got "${parts.COUNT}".`,
        fixable: false,
      });
    } else {
      count = Number(parts.COUNT);
    }
  }

  let interval = 1;
  if (parts.INTERVAL !== undefined) {
    if (!/^[1-9]\d*$/.test(parts.INTERVAL)) {
      findings.push({
        ruleId: 'ICS-RRULE-005',
        severity: 'error',
        category: 'rrule',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line,
        message: `RRULE INTERVAL must be a positive integer; got "${parts.INTERVAL}".`,
        fixable: false,
      });
    } else {
      interval = Number(parts.INTERVAL);
    }
  }

  let until = null;
  if (parts.UNTIL !== undefined) {
    until = parseIcsDateValue(parts.UNTIL);
    if (!until) {
      findings.push({
        ruleId: 'ICS-RRULE-006',
        severity: 'error',
        category: 'rrule',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line,
        message: `RRULE UNTIL has an invalid date/time value "${parts.UNTIL}".`,
        fixable: false,
      });
    } else if (context.dtstart) {
      const ds = context.dtstart;
      if (ds.kind === 'date' && until.kind !== 'date') {
        findings.push({
          ruleId: 'ICS-RRULE-007',
          severity: 'error',
          category: 'rrule',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line,
          message: 'RRULE UNTIL must be a DATE (YYYYMMDD) when DTSTART is VALUE=DATE (RFC 5545 §3.3.10).',
          fixable: false,
        });
      } else if (ds.kind === 'datetime') {
        if (until.kind !== 'datetime') {
          findings.push({
            ruleId: 'ICS-RRULE-007',
            severity: 'error',
            category: 'rrule',
            clients: ['rfc5545', 'google', 'outlook', 'apple'],
            line,
            message: 'RRULE UNTIL must be a DATE-TIME when DTSTART is a DATE-TIME.',
            fixable: false,
          });
        } else if ((ds.isUtc || context.dtstartTzid) && !until.isUtc) {
          findings.push({
            ruleId: 'ICS-RRULE-007',
            severity: 'error',
            category: 'rrule',
            clients: ['rfc5545', 'outlook', 'google'],
            line,
            message: 'RRULE UNTIL must be specified in UTC (trailing "Z") when DTSTART uses UTC or TZID (RFC 5545 §3.3.10).',
            fixable: false,
          });
        } else if (!ds.isUtc && !context.dtstartTzid && until.isUtc) {
          findings.push({
            ruleId: 'ICS-RRULE-007',
            severity: 'error',
            category: 'rrule',
            clients: ['rfc5545'],
            line,
            message: 'RRULE UNTIL must be floating local time (no "Z") when DTSTART is floating local time.',
            fixable: false,
          });
        }
      }
    }
  }

  let byDay = null;
  if (parts.BYDAY !== undefined) {
    byDay = [];
    for (const rawTok of parts.BYDAY.split(',')) {
      const tok = rawTok.toUpperCase();
      const m = BYDAY_TOKEN_RE.exec(tok);
      if (!m) {
        findings.push({
          ruleId: 'ICS-RRULE-008',
          severity: 'error',
          category: 'rrule',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line,
          message: `Invalid BYDAY token "${rawTok}".`,
          fixable: false,
        });
        continue;
      }
      const ord = m[1] ? Number(m[1]) : null;
      if (ord !== null && parts.FREQ && parts.FREQ !== 'MONTHLY' && parts.FREQ !== 'YEARLY') {
        findings.push({
          ruleId: 'ICS-RRULE-008',
          severity: 'error',
          category: 'rrule',
          clients: ['rfc5545', 'outlook'],
          line,
          message: `Numeric BYDAY offset "${tok}" is only valid with FREQ=MONTHLY or FREQ=YEARLY.`,
          fixable: false,
        });
      }
      byDay.push({ ord, day: m[2], dayIdx: VALID_DAYS.indexOf(m[2]) });
    }
  }

  let byMonth = null;
  if (parts.BYMONTH !== undefined) {
    byMonth = [];
    for (const rawTok of parts.BYMONTH.split(',')) {
      if (!/^(?:[1-9]|1[0-2])$/.test(rawTok)) {
        findings.push({
          ruleId: 'ICS-RRULE-008',
          severity: 'error',
          category: 'rrule',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line,
          message: `Invalid BYMONTH value "${rawTok}" (must be 1..12).`,
          fixable: false,
        });
      } else {
        byMonth.push(Number(rawTok));
      }
    }
  }

  let byMonthDay = null;
  if (parts.BYMONTHDAY !== undefined) {
    byMonthDay = [];
    for (const rawTok of parts.BYMONTHDAY.split(',')) {
      if (!/^-?(?:[1-9]|[12]\d|3[01])$/.test(rawTok)) {
        findings.push({
          ruleId: 'ICS-RRULE-008',
          severity: 'error',
          category: 'rrule',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line,
          message: `Invalid BYMONTHDAY value "${rawTok}" (must be -31..-1 or 1..31).`,
          fixable: false,
        });
      } else {
        byMonthDay.push(Number(rawTok));
      }
    }
  }

  let bySetPos = null;
  if (parts.BYSETPOS !== undefined) {
    bySetPos = [];
    for (const rawTok of parts.BYSETPOS.split(',')) {
      if (!/^-?[1-9]\d{0,2}$/.test(rawTok)) {
        findings.push({
          ruleId: 'ICS-RRULE-008',
          severity: 'error',
          category: 'rrule',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line,
          message: `Invalid BYSETPOS value "${rawTok}" (must be -366..-1 or 1..366).`,
          fixable: false,
        });
      } else {
        const n = Number(rawTok);
        if (n < -366 || n > 366 || n === 0) {
          findings.push({
            ruleId: 'ICS-RRULE-008',
            severity: 'error',
            category: 'rrule',
            clients: ['rfc5545', 'google', 'outlook', 'apple'],
            line,
            message: `Invalid BYSETPOS value "${rawTok}" (must be -366..-1 or 1..366).`,
            fixable: false,
          });
        } else {
          bySetPos.push(n);
        }
      }
    }
  }

  let wkst = 'MO';
  if (parts.WKST !== undefined) {
    const w = parts.WKST.toUpperCase();
    if (!VALID_DAY_SET.has(w)) {
      findings.push({
        ruleId: 'ICS-RRULE-008',
        severity: 'error',
        category: 'rrule',
        clients: ['rfc5545'],
        line,
        message: `Invalid WKST value "${parts.WKST}".`,
        fixable: false,
      });
    } else {
      wkst = w;
    }
  }

  const rule = parts.FREQ
    ? { freq: parts.FREQ, interval, count, until, byDay, byMonth, byMonthDay, bySetPos, wkst, raw: parts }
    : null;

  return { rule, findings };
}

function daysInMonth(year, month) {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

function makeDt(base, year, month, day) {
  return {
    kind: base.kind,
    year,
    month,
    day,
    hour: base.hour,
    minute: base.minute,
    second: base.second,
    isUtc: base.isUtc,
    utcMs: Date.UTC(year, month - 1, day, base.hour, base.minute, base.second),
  };
}

function monthCandidatesByDay(year, month, byDay) {
  const totalDays = daysInMonth(year, month);
  const matched = new Set();
  for (const spec of byDay) {
    const allDays = [];
    for (let d = 1; d <= totalDays; d++) {
      if (new Date(Date.UTC(year, month - 1, d)).getUTCDay() === spec.dayIdx) {
        allDays.push(d);
      }
    }
    if (spec.ord === null) {
      for (const d of allDays) matched.add(d);
    } else if (spec.ord > 0 && spec.ord <= allDays.length) {
      matched.add(allDays[spec.ord - 1]);
    } else if (spec.ord < 0 && Math.abs(spec.ord) <= allDays.length) {
      matched.add(allDays[allDays.length + spec.ord]);
    }
  }
  return [...matched].sort((a, b) => a - b);
}

function applyBySetPos(candidates, bySetPos) {
  if (!bySetPos || bySetPos.length === 0) return candidates;
  const picked = [];
  const seen = new Set();
  for (const pos of bySetPos) {
    const idx = pos > 0 ? pos - 1 : candidates.length + pos;
    if (idx >= 0 && idx < candidates.length && !seen.has(idx)) {
      seen.add(idx);
      picked.push(candidates[idx]);
    }
  }
  return picked.sort((a, b) => a.utcMs - b.utcMs);
}

/**
 * Deterministically expand upcoming occurrences of a VEVENT component.
 */
export function expandEventOccurrences(vevent, options = {}) {
  const limit = Math.max(1, Math.min(options.limit ?? 10, 500));
  const maxIterations = options.maxIterations ?? 4000;

  const findProp = (name) => vevent.properties.find((p) => p.name === name);
  const uid = findProp('UID')?.value ?? null;
  const summary = findProp('SUMMARY')?.value ?? null;
  const dtstartProp = findProp('DTSTART');
  const rruleProp = findProp('RRULE');

  if (!dtstartProp) {
    return { uid, summary, tzid: null, occurrences: [], truncated: false, note: 'Missing DTSTART' };
  }
  const dtstart = parseIcsDateValue(dtstartProp.value);
  const tzid = dtstartProp.params?.TZID?.[0] ?? null;
  if (!dtstart) {
    return { uid, summary, tzid, occurrences: [], truncated: false, note: 'Invalid DTSTART' };
  }

  const exdates = new Set();
  for (const p of vevent.properties) {
    if (p.name === 'EXDATE') {
      for (const raw of p.value.split(',')) {
        const parsed = parseIcsDateValue(raw);
        if (parsed) exdates.add(parsed.utcMs);
      }
    }
  }

  if (!rruleProp) {
    const excluded = exdates.has(dtstart.utcMs);
    return {
      uid,
      summary,
      tzid,
      occurrences: [{ iso: formatOccurrence(dtstart, tzid), utcMs: dtstart.utcMs, excluded }],
      truncated: false,
      note: null,
    };
  }

  const { rule } = parseAndValidateRrule(rruleProp.value, {
    line: rruleProp.line,
    dtstart,
    dtstartTzid: tzid,
  });

  if (!rule || !['DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY'].includes(rule.freq)) {
    return {
      uid,
      summary,
      tzid,
      occurrences: [{ iso: formatOccurrence(dtstart, tzid), utcMs: dtstart.utcMs, excluded: exdates.has(dtstart.utcMs) }],
      truncated: false,
      note: rule ? `Frequency ${rule.freq} preview not expanded` : 'Invalid RRULE',
    };
  }

  const results = [];
  let emittedCount = 0;
  let iterations = 0;
  let truncated = false;

  const tryEmit = (dt) => {
    if (dt.utcMs < dtstart.utcMs) return 'continue';
    if (rule.until && dt.utcMs > rule.until.utcMs) return 'stop';
    emittedCount++;
    const excluded = exdates.has(dt.utcMs);
    if (!excluded) {
      results.push({ iso: formatOccurrence(dt, tzid), utcMs: dt.utcMs, excluded: false });
    }
    if (rule.count && emittedCount >= rule.count) return 'stop';
    if (results.length >= limit) {
      truncated = true;
      return 'stop';
    }
    return 'continue';
  };

  if (rule.freq === 'DAILY') {
    const cur = new Date(dtstart.utcMs);
    while (iterations < maxIterations) {
      iterations++;
      const dt = makeDt(dtstart, cur.getUTCFullYear(), cur.getUTCMonth() + 1, cur.getUTCDate());
      const monthOk = !rule.byMonth || rule.byMonth.includes(dt.month);
      const dayIdx = new Date(Date.UTC(dt.year, dt.month - 1, dt.day)).getUTCDay();
      const dayOk = !rule.byDay || rule.byDay.some((b) => b.dayIdx === dayIdx);
      const mdOk = !rule.byMonthDay || rule.byMonthDay.includes(dt.day);
      if (monthOk && dayOk && mdOk) {
        if (tryEmit(dt) === 'stop') break;
      } else if (rule.until && dt.utcMs > rule.until.utcMs) {
        break;
      }
      cur.setUTCDate(cur.getUTCDate() + rule.interval);
    }
  } else if (rule.freq === 'WEEKLY') {
    const wkstIdx = VALID_DAYS.indexOf(rule.wkst);
    const startDow = new Date(Date.UTC(dtstart.year, dtstart.month - 1, dtstart.day)).getUTCDay();
    const diffToWkst = (startDow - wkstIdx + 7) % 7;
    const weekStart = new Date(Date.UTC(dtstart.year, dtstart.month - 1, dtstart.day - diffToWkst));
    const targetDays = rule.byDay
      ? [...new Set(rule.byDay.map((b) => b.dayIdx))]
      : [startDow];

    const orderedOffsets = [];
    for (let o = 0; o < 7; o++) {
      const dow = (wkstIdx + o) % 7;
      if (targetDays.includes(dow)) orderedOffsets.push(o);
    }

    outerWeekly: while (iterations < maxIterations) {
      iterations++;
      const weekCandidates = [];
      for (const o of orderedOffsets) {
        const d = new Date(weekStart.getTime() + o * 86400000);
        const dt = makeDt(dtstart, d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate());
        if (rule.byMonth && !rule.byMonth.includes(dt.month)) continue;
        weekCandidates.push(dt);
      }
      for (const dt of applyBySetPos(weekCandidates, rule.bySetPos)) {
        if (tryEmit(dt) === 'stop') break outerWeekly;
      }
      if (rule.until && weekStart.getTime() > rule.until.utcMs) break;
      weekStart.setUTCDate(weekStart.getUTCDate() + 7 * rule.interval);
    }
  } else if (rule.freq === 'MONTHLY') {
    let year = dtstart.year;
    let month = dtstart.month;
    outerMonthly: while (iterations < maxIterations) {
      iterations++;
      if (!rule.byMonth || rule.byMonth.includes(month)) {
        const dim = daysInMonth(year, month);
        let days;
        if (rule.byDay) {
          days = monthCandidatesByDay(year, month, rule.byDay);
        } else if (rule.byMonthDay) {
          const s = new Set();
          for (const md of rule.byMonthDay) {
            const resolved = md > 0 ? md : dim + 1 + md;
            if (resolved >= 1 && resolved <= dim) s.add(resolved);
          }
          days = [...s].sort((a, b) => a - b);
        } else {
          days = dtstart.day <= dim ? [dtstart.day] : [];
        }
        const monthCandidates = days.map((day) => makeDt(dtstart, year, month, day));
        for (const dt of applyBySetPos(monthCandidates, rule.bySetPos)) {
          if (tryEmit(dt) === 'stop') break outerMonthly;
        }
      }
      if (rule.until && Date.UTC(year, month - 1, 1) > rule.until.utcMs) break;
      const totalMonths = year * 12 + (month - 1) + rule.interval;
      year = Math.floor(totalMonths / 12);
      month = (totalMonths % 12) + 1;
    }
  } else if (rule.freq === 'YEARLY') {
    let year = dtstart.year;
    outerYearly: while (iterations < maxIterations) {
      iterations++;
      const months = rule.byMonth ? [...new Set(rule.byMonth)].sort((a, b) => a - b) : [dtstart.month];
      const yearCandidates = [];
      for (const month of months) {
        const dim = daysInMonth(year, month);
        let days;
        if (rule.byDay) {
          days = monthCandidatesByDay(year, month, rule.byDay);
        } else if (rule.byMonthDay) {
          const s = new Set();
          for (const md of rule.byMonthDay) {
            const resolved = md > 0 ? md : dim + 1 + md;
            if (resolved >= 1 && resolved <= dim) s.add(resolved);
          }
          days = [...s].sort((a, b) => a - b);
        } else {
          days = dtstart.day <= dim ? [dtstart.day] : [];
        }
        for (const day of days) {
          yearCandidates.push(makeDt(dtstart, year, month, day));
        }
      }
      for (const dt of applyBySetPos(yearCandidates, rule.bySetPos)) {
        if (tryEmit(dt) === 'stop') break outerYearly;
      }
      if (rule.until && Date.UTC(year, 0, 1) > rule.until.utcMs) break;
      year += rule.interval;
    }
  }

  return {
    uid,
    summary,
    tzid,
    occurrences: results,
    truncated,
    note: iterations >= maxIterations ? 'Stopped at safety iteration limit' : null,
  };
}
