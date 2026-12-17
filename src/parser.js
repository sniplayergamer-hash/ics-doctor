/**
 * RFC 5545 content line & component tree parser.
 * Handles quoted parameter values, nested components, and exact line mapping.
 */

import { analyzePhysical } from './physical.js';

const MAX_NESTING_DEPTH = 16;
const PROP_NAME_RE = /^[A-Za-z0-9-]+$/;

/**
 * Parse a single unfolded RFC 5545 content line into { name, rawName, params, value }.
 * Respects double-quoted parameter values containing ':' or ';'.
 *
 * @param {string} text
 * @param {number} line
 * @returns {{ prop: object | null, findings: Array<object> }}
 */
export function parseContentLine(text, line) {
  const findings = [];
  let inQuotes = false;
  let colonIdx = -1;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === ':' && !inQuotes) {
      colonIdx = i;
      break;
    }
  }

  if (inQuotes) {
    findings.push({
      ruleId: 'ICS-PARSE-001',
      severity: 'error',
      category: 'syntax',
      clients: ['rfc5545', 'google', 'outlook', 'apple'],
      line,
      message: 'Unclosed double quote in property parameter list.',
      fixable: false,
    });
  }

  if (colonIdx === -1) {
    findings.push({
      ruleId: 'ICS-PARSE-002',
      severity: 'error',
      category: 'syntax',
      clients: ['rfc5545', 'google', 'outlook', 'apple'],
      line,
      message: 'Malformed content line: missing ":" delimiter between property name and value.',
      fixable: false,
    });
    return { prop: null, findings };
  }

  const header = text.slice(0, colonIdx);
  const value = text.slice(colonIdx + 1);

  // Split header on ';' outside double quotes
  const parts = [];
  let current = '';
  let q = false;
  for (let i = 0; i < header.length; i++) {
    const ch = header[i];
    if (ch === '"') {
      q = !q;
      current += ch;
    } else if (ch === ';' && !q) {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  parts.push(current);

  const rawName = parts[0];
  const name = rawName.toUpperCase();
  if (!rawName || !PROP_NAME_RE.test(rawName)) {
    findings.push({
      ruleId: 'ICS-PARSE-003',
      severity: 'error',
      category: 'syntax',
      clients: ['rfc5545', 'google', 'outlook', 'apple'],
      line,
      message: `Invalid property name "${rawName}".`,
      fixable: false,
    });
  }

  /** @type {Record<string, string[]>} */
  const params = Object.create(null);
  for (let idx = 1; idx < parts.length; idx++) {
    const segment = parts[idx];
    const eqIdx = segment.indexOf('=');
    if (eqIdx <= 0) {
      findings.push({
        ruleId: 'ICS-PARSE-004',
        severity: 'error',
        category: 'syntax',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line,
        message: `Malformed parameter "${segment}" (expected NAME=VALUE).`,
        fixable: false,
      });
      continue;
    }
    const pRawName = segment.slice(0, eqIdx);
    const pName = pRawName.toUpperCase();
    const pRawVal = segment.slice(eqIdx + 1);
    if (!PROP_NAME_RE.test(pRawName)) {
      findings.push({
        ruleId: 'ICS-PARSE-004',
        severity: 'error',
        category: 'syntax',
        clients: ['rfc5545'],
        line,
        message: `Invalid parameter name "${pRawName}".`,
        fixable: false,
      });
    }

    // Split multi-valued parameter on ',' outside quotes and unquote
    const vals = [];
    let buf = '';
    let inQ = false;
    for (let j = 0; j < pRawVal.length; j++) {
      const ch = pRawVal[j];
      if (ch === '"') {
        inQ = !inQ;
      } else if (ch === ',' && !inQ) {
        vals.push(buf);
        buf = '';
      } else {
        buf += ch;
      }
    }
    vals.push(buf);

    if (!params[pName]) {
      params[pName] = vals;
    } else {
      params[pName].push(...vals);
    }
  }

  return {
    prop: {
      name,
      rawName,
      params,
      value,
      line,
      raw: text,
    },
    findings,
  };
}

/**
 * Parse raw .ics bytes or string into a component tree + physical/syntax findings.
 *
 * @param {string | Uint8Array} input
 * @param {{ maxLineOctets?: number }} [options]
 */
export function parseIcs(input, options = {}) {
  const physical = analyzePhysical(input, options);
  const findings = [...physical.findings];
  const calendars = [];
  const stack = [];

  for (const item of physical.logicalLines) {
    const { prop, findings: lineFindings } = parseContentLine(item.text, item.startLine);
    if (lineFindings.length > 0) {
      findings.push(...lineFindings);
    }
    if (!prop) continue;

    if (prop.name === 'BEGIN') {
      const compType = prop.value.trim().toUpperCase();
      if (!compType) {
        findings.push({
          ruleId: 'ICS-PARSE-005',
          severity: 'error',
          category: 'syntax',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line: item.startLine,
          message: 'BEGIN property has an empty component name.',
          fixable: false,
        });
        continue;
      }
      if (stack.length >= MAX_NESTING_DEPTH) {
        findings.push({
          ruleId: 'ICS-PARSE-008',
          severity: 'error',
          category: 'syntax',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line: item.startLine,
          message: `Component nesting exceeds maximum allowed depth (${MAX_NESTING_DEPTH}).`,
          fixable: false,
        });
        continue;
      }
      const node = {
        type: compType,
        startLine: item.startLine,
        endLine: null,
        properties: [],
        children: [],
      };
      if (stack.length === 0) {
        if (compType !== 'VCALENDAR') {
          findings.push({
            ruleId: 'ICS-PARSE-007',
            severity: 'error',
            category: 'syntax',
            clients: ['rfc5545', 'google', 'outlook', 'apple'],
            line: item.startLine,
            message: `Top-level component must be VCALENDAR, found BEGIN:${compType}.`,
            fixable: false,
          });
        }
        calendars.push(node);
      } else {
        stack[stack.length - 1].children.push(node);
      }
      stack.push(node);
      continue;
    }

    if (prop.name === 'END') {
      const compType = prop.value.trim().toUpperCase();
      if (stack.length === 0) {
        findings.push({
          ruleId: 'ICS-PARSE-006',
          severity: 'error',
          category: 'syntax',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line: item.startLine,
          message: `Unexpected END:${compType} with no matching BEGIN.`,
          fixable: false,
        });
        continue;
      }
      const top = stack[stack.length - 1];
      if (top.type !== compType) {
        findings.push({
          ruleId: 'ICS-PARSE-006',
          severity: 'error',
          category: 'syntax',
          clients: ['rfc5545', 'google', 'outlook', 'apple'],
          line: item.startLine,
          message: `Mismatched END:${compType}; expected END:${top.type} (opened at line ${top.startLine}).`,
          fixable: false,
        });
        // Try to unwind if an outer component matches
        const matchIdx = stack.findLastIndex((n) => n.type === compType);
        if (matchIdx !== -1) {
          while (stack.length > matchIdx) {
            const popped = stack.pop();
            popped.endLine = item.startLine;
          }
        }
      } else {
        top.endLine = item.startLine;
        stack.pop();
      }
      continue;
    }

    if (stack.length === 0) {
      findings.push({
        ruleId: 'ICS-PARSE-007',
        severity: 'error',
        category: 'syntax',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: item.startLine,
        message: `Property "${prop.name}" appears outside of any VCALENDAR component.`,
        fixable: false,
      });
    } else {
      stack[stack.length - 1].properties.push(prop);
    }
  }

  // Any remaining unclosed components on stack
  while (stack.length > 0) {
    const unclosed = stack.pop();
    findings.push({
      ruleId: 'ICS-PARSE-005',
      severity: 'error',
      category: 'syntax',
      clients: ['rfc5545', 'google', 'outlook', 'apple'],
      line: unclosed.startLine,
      message: `Unclosed component BEGIN:${unclosed.type} (opened at line ${unclosed.startLine}, missing END:${unclosed.type}).`,
      fixable: false,
    });
  }

  return {
    calendars,
    logicalLines: physical.logicalLines,
    findings,
    stats: physical.stats,
  };
}
