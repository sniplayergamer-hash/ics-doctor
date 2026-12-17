/**
 * Deterministic, lossless, spec-safe RFC 5545 auto-fixer.
 * Only applies mechanically safe repairs; never guesses or fabricates event times.
 */

import { analyzePhysical, foldLine } from './physical.js';
import { parseContentLine } from './parser.js';
import { validateIcs } from './rules.js';

const UTC_TZID_RE = /^(?:UTC|GMT|ETC\/UTC|ETC\/GMT)$/i;
const DATE_TIME_NO_Z_RE = /^(\d{8}T\d{6})$/;
const DATE_TIME_WITH_Z_RE = /^(\d{8}T\d{6}Z)$/;

/**
 * Split a content line at the first unquoted colon.
 * @param {string} rawLine
 * @returns {{ header: string, value: string } | null}
 */
function splitUnquotedColon(rawLine) {
  let inQuotes = false;
  for (let i = 0; i < rawLine.length; i++) {
    const ch = rawLine[i];
    if (ch === '"') inQuotes = !inQuotes;
    else if (ch === ':' && !inQuotes) {
      return { header: rawLine.slice(0, i), value: rawLine.slice(i + 1) };
    }
  }
  return null;
}

/**
 * Rebuild a property header without TZID parameter, preserving quoted params with ':' or ';'.
 */
function stripTzidParam(rawLine, replacementValue = null) {
  const split = splitUnquotedColon(rawLine);
  if (!split) return rawLine;

  const { header } = split;
  const value = replacementValue !== null ? replacementValue : split.value;

  const parts = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < header.length; i++) {
    const ch = header[i];
    if (ch === '"') {
      q = !q;
      cur += ch;
    } else if (ch === ';' && !q) {
      parts.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  parts.push(cur);

  const kept = [parts[0]];
  for (let i = 1; i < parts.length; i++) {
    const eq = parts[i].indexOf('=');
    const pName = eq > 0 ? parts[i].slice(0, eq).toUpperCase() : '';
    if (pName !== 'TZID') {
      kept.push(parts[i]);
    }
  }
  return `${kept.join(';')}:${value}`;
}

/**
 * Deterministically repair safe RFC 5545 physical & timezone issues.
 *
 * @param {string | Uint8Array} input
 * @param {{
 *   maxLineOctets?: number,
 *   stamp?: string | null,
 *   file?: string
 * }} [options]
 * @returns {{
 *   fixed: string,
 *   changed: boolean,
 *   changes: string[],
 *   before: ReturnType<typeof validateIcs>,
 *   after: ReturnType<typeof validateIcs>
 * }}
 */
export function fixIcs(input, options = {}) {
  const maxLineOctets = options.maxLineOctets ?? 75;
  const stamp = options.stamp ?? null;
  if (stamp !== null && !/^\d{8}T\d{6}Z$/.test(stamp)) {
    throw new Error(`Invalid --stamp value "${stamp}" (expected UTC format YYYYMMDDTHHMMSSZ).`);
  }

  const before = validateIcs(input, { maxLineOctets, file: options.file });
  const phys = analyzePhysical(input, { maxLineOctets });
  const changes = [];

  if (phys.stats.hasBom) changes.push('Stripped leading UTF-8 BOM');
  if (phys.stats.bareLfCount > 0 || phys.stats.bareCrCount > 0) {
    changes.push('Normalized line endings to RFC 5545 CRLF (\\r\\n)');
  }
  if (phys.stats.midUtf8FoldCount > 0) {
    changes.push(`Repaired ${phys.stats.midUtf8FoldCount} mid-UTF-8 multibyte fold(s)`);
  }
  if (phys.stats.invalidUtf8Count > 0) {
    changes.push(`Warning: ${phys.stats.invalidUtf8Count} line(s) contained invalid UTF-8 bytes replaced with U+FFFD`);
  }
  if (phys.stats.overlongLineCount > 0) {
    changes.push(`Re-folded ${phys.stats.overlongLineCount} overlong line(s) at <= ${maxLineOctets} UTF-8 octets`);
  }

  const outLogical = [];
  let inEvent = false;
  let eventHasDtstamp = false;
  let tzUtcFixed = 0;
  let tzPlusZFixed = 0;
  let dtstampAdded = 0;

  for (const item of phys.logicalLines) {
    let line = item.text;
    const { prop } = parseContentLine(line, item.startLine);

    if (prop) {
      const upperVal = prop.value.trim().toUpperCase();
      if (prop.name === 'BEGIN' && (upperVal === 'VEVENT' || upperVal === 'VTODO')) {
        inEvent = true;
        eventHasDtstamp = false;
      } else if (prop.name === 'DTSTAMP' && inEvent) {
        eventHasDtstamp = true;
      } else if (prop.name === 'END' && (upperVal === 'VEVENT' || upperVal === 'VTODO')) {
        if (inEvent && !eventHasDtstamp && stamp) {
          outLogical.push(`DTSTAMP:${stamp}`);
          dtstampAdded++;
        }
        inEvent = false;
        eventHasDtstamp = false;
      }

      // Normalize TZID=UTC/GMT -> trailing Z, and strip TZID if value already ends in Z
      const tzid = prop.params?.TZID?.[0] ?? null;
      if (tzid) {
        const valTrim = prop.value.trim();
        if (DATE_TIME_WITH_Z_RE.test(valTrim)) {
          line = stripTzidParam(line);
          tzPlusZFixed++;
        } else if (UTC_TZID_RE.test(tzid) && DATE_TIME_NO_Z_RE.test(valTrim)) {
          line = stripTzidParam(line, `${valTrim}Z`);
          tzUtcFixed++;
        }
      }
    }

    outLogical.push(line);
  }

  if (tzUtcFixed > 0) {
    changes.push(`Normalized ${tzUtcFixed} TZID=UTC/GMT property(ies) to trailing "Z"`);
  }
  if (tzPlusZFixed > 0) {
    changes.push(`Removed redundant TZID on ${tzPlusZFixed} UTC ("Z") property(ies)`);
  }
  if (dtstampAdded > 0) {
    changes.push(`Injected deterministic DTSTAMP:${stamp} into ${dtstampAdded} component(s)`);
  }

  const foldedLines = outLogical.map((l) => foldLine(l, maxLineOctets));
  const fixed = foldedLines.length > 0 ? foldedLines.join('\r\n') + '\r\n' : '';
  const after = validateIcs(fixed, { maxLineOctets, file: options.file });

  const originalStr =
    typeof input === 'string'
      ? input
      : new TextDecoder('utf-8', { fatal: false }).decode(input);

  return {
    fixed,
    changed: fixed !== originalStr || changes.length > 0,
    changes,
    before,
    after,
  };
}
