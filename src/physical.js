/**
 * Byte-exact RFC 5545 physical layer analyzer, unfolder, and UTF-8-safe line folder.
 * Zero dependencies; works in Node.js 18+, Edge runtimes, and browsers.
 */

const textEncoder = new TextEncoder();
const fatalDecoder = new TextDecoder('utf-8', { fatal: true });
const lenientDecoder = new TextDecoder('utf-8', { fatal: false });

/**
 * Convert string or Uint8Array/Buffer input to a Uint8Array.
 * @param {string | Uint8Array} input
 * @returns {Uint8Array}
 */
export function toBytes(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (typeof input === 'string') {
    return textEncoder.encode(input);
  }
  throw new TypeError('Input must be a string or Uint8Array');
}

/**
 * Compute UTF-8 octet length of a string.
 * @param {string} str
 * @returns {number}
 */
export function utf8ByteLength(str) {
  return textEncoder.encode(str).byteLength;
}

/**
 * Safely fold a logical RFC 5545 content line at <= maxOctets UTF-8 bytes,
 * strictly on Unicode codepoint boundaries (never splitting multibyte UTF-8
 * sequences or UTF-16 surrogate pairs).
 *
 * @param {string} line - Logical unfolded line (without trailing CRLF)
 * @param {number} [maxOctets=75]
 * @returns {string} Folded line segments joined by CRLF + single SPACE
 */
export function foldLine(line, maxOctets = 75) {
  if (maxOctets < 8) {
    throw new RangeError('maxOctets must be at least 8');
  }
  if (utf8ByteLength(line) <= maxOctets) {
    return line;
  }

  const segments = [];
  let current = '';
  let currentBytes = 0;
  let limit = maxOctets;

  for (const ch of line) {
    const chBytes = utf8ByteLength(ch);
    if (currentBytes + chBytes > limit && current.length > 0) {
      segments.push(current);
      current = ' ' + ch;
      currentBytes = 1 + chBytes;
      limit = maxOctets;
    } else {
      current += ch;
      currentBytes += chBytes;
    }
  }
  if (current.length > 0) {
    segments.push(current);
  }
  return segments.join('\r\n');
}

/**
 * Inspect raw bytes at the RFC 5545 physical layer and unfold continuation lines.
 *
 * @param {string | Uint8Array} input
 * @param {{ maxLineOctets?: number }} [options]
 * @returns {{
 *   logicalLines: Array<{ text: string, startLine: number, endLine: number, byteOffset: number }>,
 *   findings: Array<object>,
 *   stats: {
 *     totalBytes: number,
 *     physicalLines: number,
 *     logicalLines: number,
 *     hasBom: boolean,
 *     bareLfCount: number,
 *     bareCrCount: number,
 *     overlongLineCount: number,
 *     midUtf8FoldCount: number,
 *     invalidUtf8Count: number
 *   }
 * }}
 */
export function analyzePhysical(input, options = {}) {
  const maxLineOctets = options.maxLineOctets ?? 75;
  const raw = toBytes(input);
  const findings = [];
  const stats = {
    totalBytes: raw.byteLength,
    physicalLines: 0,
    logicalLines: 0,
    hasBom: false,
    bareLfCount: 0,
    bareCrCount: 0,
    overlongLineCount: 0,
    midUtf8FoldCount: 0,
    invalidUtf8Count: 0,
  };

  let offset = 0;
  if (raw.byteLength >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    stats.hasBom = true;
    offset = 3;
    findings.push({
      ruleId: 'ICS-PHYS-001',
      severity: 'warning',
      category: 'physical',
      clients: ['outlook', 'rfc5545'],
      line: 1,
      byteOffset: 0,
      message: 'File starts with a UTF-8 BOM (0xEF 0xBB 0xBF); some strict parsers and legacy Exchange imports reject BOM before BEGIN:VCALENDAR.',
      fixable: true,
    });
  }

  // Split into physical lines while preserving exact line endings and byte offsets.
  /** @type {Array<{ bytes: Uint8Array, line: number, byteOffset: number, ending: 'crlf'|'lf'|'cr'|'eof' }>} */
  const physical = [];
  let lineStart = offset;
  let lineNum = 1;

  for (let i = offset; i < raw.byteLength; i++) {
    const b = raw[i];
    if (b === 0x0d) {
      if (i + 1 < raw.byteLength && raw[i + 1] === 0x0a) {
        physical.push({
          bytes: raw.subarray(lineStart, i),
          line: lineNum,
          byteOffset: lineStart,
          ending: 'crlf',
        });
        i++; // skip LF
        lineStart = i + 1;
        lineNum++;
      } else {
        stats.bareCrCount++;
        physical.push({
          bytes: raw.subarray(lineStart, i),
          line: lineNum,
          byteOffset: lineStart,
          ending: 'cr',
        });
        lineStart = i + 1;
        lineNum++;
      }
    } else if (b === 0x0a) {
      stats.bareLfCount++;
      physical.push({
        bytes: raw.subarray(lineStart, i),
        line: lineNum,
        byteOffset: lineStart,
        ending: 'lf',
      });
      lineStart = i + 1;
      lineNum++;
    }
  }
  if (lineStart < raw.byteLength) {
    physical.push({
      bytes: raw.subarray(lineStart, raw.byteLength),
      line: lineNum,
      byteOffset: lineStart,
      ending: 'eof',
    });
  }

  stats.physicalLines = physical.length;

  // Report CRLF violations (summarize first occurrence + total count to keep reports concise)
  if (stats.bareLfCount > 0) {
    const firstBareLf = physical.find((p) => p.ending === 'lf');
    findings.push({
      ruleId: 'ICS-PHYS-003',
      severity: 'error',
      category: 'physical',
      clients: ['outlook', 'rfc5545'],
      line: firstBareLf ? firstBareLf.line : 1,
      byteOffset: firstBareLf ? firstBareLf.byteOffset : 0,
      message: `Found ${stats.bareLfCount} line(s) terminated with bare LF (\\n) instead of RFC 5545 CRLF (\\r\\n); Microsoft Outlook and Exchange often reject bare-LF invites.`,
      fixable: true,
    });
  }
  if (stats.bareCrCount > 0) {
    const firstBareCr = physical.find((p) => p.ending === 'cr');
    findings.push({
      ruleId: 'ICS-PHYS-003',
      severity: 'error',
      category: 'physical',
      clients: ['outlook', 'google', 'apple', 'rfc5545'],
      line: firstBareCr ? firstBareCr.line : 1,
      byteOffset: firstBareCr ? firstBareCr.byteOffset : 0,
      message: `Found ${stats.bareCrCount} line(s) terminated with bare CR (\\r) instead of RFC 5545 CRLF (\\r\\n).`,
      fixable: true,
    });
  }

  // Check 75-octet limit per physical line and unfold logical lines at the byte level
  // so we can detect mid-UTF-8 multibyte character splits across CRLF+SPACE folds!
  /** @type {Array<{ chunks: Uint8Array[], startLine: number, endLine: number, byteOffset: number, physValidUtf8: boolean[] }>} */
  const groups = [];

  for (let idx = 0; idx < physical.length; idx++) {
    const p = physical[idx];

    if (p.bytes.byteLength > maxLineOctets) {
      stats.overlongLineCount++;
      findings.push({
        ruleId: 'ICS-PHYS-004',
        severity: 'warning',
        category: 'physical',
        clients: ['rfc5545', 'outlook'],
        line: p.line,
        byteOffset: p.byteOffset,
        message: `Physical line is ${p.bytes.byteLength} UTF-8 octets (RFC 5545 §3.1 recommends <= ${maxLineOctets} octets).`,
        fixable: true,
      });
    }

    let lineUtf8Ok = true;
    try {
      fatalDecoder.decode(p.bytes);
    } catch {
      lineUtf8Ok = false;
    }

    const isFoldContinuation =
      p.bytes.byteLength > 0 && (p.bytes[0] === 0x20 || p.bytes[0] === 0x09);

    if (isFoldContinuation && groups.length > 0) {
      const current = groups[groups.length - 1];
      current.chunks.push(p.bytes.subarray(1));
      current.endLine = p.line;
      current.physValidUtf8.push(lineUtf8Ok);
    } else if (isFoldContinuation && groups.length === 0) {
      findings.push({
        ruleId: 'ICS-PHYS-007',
        severity: 'error',
        category: 'physical',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: p.line,
        byteOffset: p.byteOffset,
        message: 'First line of file starts with whitespace (orphan fold continuation with no preceding line).',
        fixable: false,
      });
      groups.push({
        chunks: [p.bytes],
        startLine: p.line,
        endLine: p.line,
        byteOffset: p.byteOffset,
        physValidUtf8: [lineUtf8Ok],
      });
    } else {
      groups.push({
        chunks: [p.bytes],
        startLine: p.line,
        endLine: p.line,
        byteOffset: p.byteOffset,
        physValidUtf8: [lineUtf8Ok],
      });
    }
  }

  const logicalLines = [];
  for (const g of groups) {
    let totalLen = 0;
    for (const c of g.chunks) totalLen += c.byteLength;
    const merged = new Uint8Array(totalLen);
    let pos = 0;
    for (const c of g.chunks) {
      merged.set(c, pos);
      pos += c.byteLength;
    }

    let mergedUtf8Ok = true;
    let decoded;
    try {
      decoded = fatalDecoder.decode(merged);
    } catch {
      mergedUtf8Ok = false;
      decoded = lenientDecoder.decode(merged);
    }

    const hadInvalidPhysicalSegment = g.physValidUtf8.some((ok) => !ok);
    if (mergedUtf8Ok && hadInvalidPhysicalSegment && g.chunks.length > 1) {
      stats.midUtf8FoldCount++;
      findings.push({
        ruleId: 'ICS-PHYS-005',
        severity: 'error',
        category: 'physical',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: g.startLine,
        endLine: g.endLine,
        byteOffset: g.byteOffset,
        message: `Line fold splits a multi-byte UTF-8 character across lines ${g.startLine}-${g.endLine}; RFC 5545 §3.1 forbids folding inside a multi-byte UTF-8 sequence.`,
        fixable: true,
      });
    } else if (!mergedUtf8Ok) {
      stats.invalidUtf8Count++;
      findings.push({
        ruleId: 'ICS-PHYS-002',
        severity: 'error',
        category: 'physical',
        clients: ['rfc5545', 'google', 'outlook', 'apple'],
        line: g.startLine,
        endLine: g.endLine,
        byteOffset: g.byteOffset,
        message: `Invalid UTF-8 byte sequence detected on line ${g.startLine}.`,
        fixable: false,
      });
    }

    if (decoded.length === 0) {
      findings.push({
        ruleId: 'ICS-PHYS-006',
        severity: 'warning',
        category: 'physical',
        clients: ['rfc5545', 'outlook'],
        line: g.startLine,
        byteOffset: g.byteOffset,
        message: `Blank line inside iCalendar stream at line ${g.startLine}.`,
        fixable: true,
      });
      continue;
    }

    logicalLines.push({
      text: decoded,
      startLine: g.startLine,
      endLine: g.endLine,
      byteOffset: g.byteOffset,
    });
  }

  stats.logicalLines = logicalLines.length;
  return { logicalLines, findings, stats };
}
