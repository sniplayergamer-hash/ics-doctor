/**
 * CLI implementation for ics-doctor.
 * Supports: check, fix, expand subcommands, recursive directory scanning, stdin (-),
 * strict option validation, and clean exit codes (0 pass, 1 findings, 2 usage/IO error).
 */

import fs from 'node:fs';
import path from 'node:path';
import { validateIcs } from './rules.js';
import { fixIcs } from './fixer.js';
import { parseIcs } from './parser.js';
import { expandEventOccurrences } from './rrule.js';
import {
  formatText,
  formatJson,
  formatSarif,
  formatGithubAnnotations,
} from './formatters.js';

const VERSION = '1.0.0';
const ICS_EXTS = new Set(['.ics', '.ical', '.ifb', '.icalendar']);
const VALID_FORMATS = new Set(['text', 'json', 'sarif', 'github']);

const HELP_TEXT = `ics-doctor v${VERSION} — Zero-dependency RFC 5545/5546 iCalendar (.ics) auditor, auto-fixer & RRULE inspector

Usage:
  npx github:sniplayergamer-hash/ics-doctor check <file|dir|-> [options]
  npx github:sniplayergamer-hash/ics-doctor fix <file|-> [options]
  npx github:sniplayergamer-hash/ics-doctor expand <file|-> [options]

Commands:
  check    Validate .ics file(s) against RFC 5545, iTIP (RFC 5546), Outlook/Google/Apple & security rules
  fix      Deterministically repair BOM, CRLF, mid-UTF-8 folds, 75-octet folding & TZID=UTC issues
  expand   Preview upcoming RRULE occurrences (with EXDATE exclusions) offline

Options:
  --format <type>          Output format for check: text | json | sarif | github (default: text)
                           Output format for expand: text | json (default: text)
  --strict                 Exit with code 1 on warnings as well as errors (check)
  --max-line-octets <num>  RFC 5545 physical line octet limit (integer >= 8, default: 75)
  --out <file>             Write fixed output to a file (fix)
  --in-place               Overwrite the input file in place (fix)
  --stdout                 Write fixed output to stdout (default when neither --out nor --in-place is set)
  --stamp <utc>            Deterministic DTSTAMP (YYYYMMDDTHHMMSSZ) to inject where missing (fix)
  --limit <num>            Max occurrences per event for expand (1..500, default: 10)
  -v, --version            Show version
  -h, --help               Show this help

Exit codes:
  0  Passed (or fix/expand completed cleanly)
  1  Validation errors found (or warnings with --strict)
  2  CLI usage error or unreadable file/directory
`;

function parsePositiveInt(raw, flagName, min = 1, max = Number.MAX_SAFE_INTEGER) {
  if (!/^[1-9]\d*$/.test(raw)) {
    throw new Error(`Invalid ${flagName} value "${raw}": expected a positive integer.`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`Invalid ${flagName} value "${raw}": must be between ${min} and ${max}.`);
  }
  return n;
}

function collectIcsFiles(targetPath) {
  if (targetPath === '-') return ['-'];
  if (!fs.existsSync(targetPath)) {
    throw new Error(`Path not found: ${targetPath}`);
  }
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];
  if (!stat.isDirectory()) {
    throw new Error(`Unsupported path type: ${targetPath}`);
  }

  const found = [];
  const walk = (dir) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const e of entries) {
      if (e.name === '.git' || e.name === 'node_modules') continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        walk(full);
      } else if (e.isFile() && ICS_EXTS.has(path.extname(e.name).toLowerCase())) {
        found.push(full);
      }
    }
  };
  walk(targetPath);
  found.sort();
  return found;
}

function readInputBytes(target, stdinBytes) {
  if (target === '-') {
    if (stdinBytes !== undefined) return stdinBytes;
    return fs.readFileSync(0);
  }
  if (!fs.existsSync(target)) {
    throw new Error(`File not found: ${target}`);
  }
  if (fs.statSync(target).isDirectory()) {
    throw new Error(`Path is a directory: ${target} (expected a single .ics file).`);
  }
  return fs.readFileSync(target);
}

/**
 * Run the CLI programmatically or from bin/ics-doctor.js.
 *
 * @param {string[]} argv
 * @param {{ stdin?: Uint8Array | string }} [io]
 * @returns {{ exitCode: number, stdout: string, stderr: string }}
 */
export function runCli(argv, io = {}) {
  if (!argv || argv.length === 0 || argv.includes('-h') || argv.includes('--help')) {
    return { exitCode: 0, stdout: HELP_TEXT, stderr: '' };
  }
  if (argv.includes('-v') || argv.includes('--version')) {
    return { exitCode: 0, stdout: `${VERSION}\n`, stderr: '' };
  }

  const cmd = argv[0];
  if (!['check', 'fix', 'expand'].includes(cmd)) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Error: Unknown command "${cmd}". Expected "check", "fix", or "expand". Run with --help.\n`,
    };
  }

  const opts = {
    targets: [],
    format: 'text',
    strict: false,
    maxLineOctets: 75,
    out: null,
    inPlace: false,
    toStdout: false,
    stamp: null,
    limit: 10,
  };

  try {
    for (let i = 1; i < argv.length; i++) {
      const tok = argv[i];
      if (tok === '--strict') {
        opts.strict = true;
      } else if (tok === '--in-place') {
        opts.inPlace = true;
      } else if (tok === '--stdout') {
        opts.toStdout = true;
      } else if (tok === '--format') {
        if (i + 1 >= argv.length) throw new Error('Missing value for --format');
        opts.format = argv[++i].toLowerCase();
      } else if (tok === '--max-line-octets') {
        if (i + 1 >= argv.length) throw new Error('Missing value for --max-line-octets');
        opts.maxLineOctets = parsePositiveInt(argv[++i], '--max-line-octets', 8, 998);
      } else if (tok === '--out') {
        if (i + 1 >= argv.length) throw new Error('Missing value for --out');
        opts.out = argv[++i];
      } else if (tok === '--stamp') {
        if (i + 1 >= argv.length) throw new Error('Missing value for --stamp');
        opts.stamp = argv[++i];
      } else if (tok === '--limit') {
        if (i + 1 >= argv.length) throw new Error('Missing value for --limit');
        opts.limit = parsePositiveInt(argv[++i], '--limit', 1, 500);
      } else if (tok.startsWith('-') && tok !== '-') {
        throw new Error(`Unknown option: ${tok}`);
      } else {
        opts.targets.push(tok);
      }
    }

    if (cmd === 'check' && (opts.out || opts.inPlace || opts.toStdout || opts.stamp !== null)) {
      throw new Error('Options --out, --in-place, --stdout, and --stamp are only valid with "fix".');
    }
    if (cmd !== 'expand' && argv.includes('--limit')) {
      throw new Error('Option --limit is only valid with "expand".');
    }
    if (cmd !== 'check' && opts.strict) {
      throw new Error('Option --strict is only valid with "check".');
    }

    if (opts.targets.length === 0) {
      throw new Error(`Command "${cmd}" requires at least one input file, directory, or "-" for stdin.`);
    }

    const stdinBuf =
      io.stdin !== undefined
        ? typeof io.stdin === 'string'
          ? new TextEncoder().encode(io.stdin)
          : io.stdin
        : undefined;

    if (cmd === 'check') {
      if (!VALID_FORMATS.has(opts.format)) {
        throw new Error(`Invalid --format "${opts.format}": expected text, json, sarif, or github.`);
      }
      const files = [];
      for (const t of opts.targets) {
        files.push(...collectIcsFiles(t));
      }
      if (files.length === 0) {
        throw new Error('No .ics files found in the specified target(s).');
      }

      const reports = files.map((f) => {
        const bytes = readInputBytes(f, stdinBuf);
        return validateIcs(bytes, {
          maxLineOctets: opts.maxLineOctets,
          file: f === '-' ? '<stdin>' : f,
        });
      });

      let stdout = '';
      if (opts.format === 'text') stdout = formatText(reports);
      else if (opts.format === 'json') stdout = formatJson(reports);
      else if (opts.format === 'sarif') stdout = formatSarif(reports);
      else if (opts.format === 'github') stdout = formatGithubAnnotations(reports);

      const hasErrors = reports.some((r) => r.summary.errors > 0);
      const hasWarnings = reports.some((r) => r.summary.warnings > 0);
      const exitCode = hasErrors || (opts.strict && hasWarnings) ? 1 : 0;
      return { exitCode, stdout, stderr: '' };
    }

    if (cmd === 'fix') {
      if (opts.targets.length !== 1) {
        throw new Error('Command "fix" accepts exactly one input file (or "-" for stdin).');
      }
      const target = opts.targets[0];
      if (opts.inPlace && target === '-') {
        throw new Error('Cannot use --in-place with stdin ("-").');
      }
      if (opts.inPlace && opts.out) {
        throw new Error('Cannot combine --in-place and --out.');
      }

      const bytes = readInputBytes(target, stdinBuf);
      const res = fixIcs(bytes, {
        maxLineOctets: opts.maxLineOctets,
        stamp: opts.stamp,
        file: target === '-' ? '<stdin>' : target,
      });

      if (opts.inPlace) {
        fs.writeFileSync(target, res.fixed, 'utf8');
        const summary = `Fixed ${target}: ${res.before.summary.errors} -> ${res.after.summary.errors} errors, ${res.before.summary.warnings} -> ${res.after.summary.warnings} warnings.\n`;
        return { exitCode: 0, stdout: summary, stderr: '' };
      }
      if (opts.out) {
        fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
        fs.writeFileSync(opts.out, res.fixed, 'utf8');
        const summary = `Wrote fixed calendar to ${opts.out}: ${res.before.summary.errors} -> ${res.after.summary.errors} errors, ${res.before.summary.warnings} -> ${res.after.summary.warnings} warnings.\n`;
        return { exitCode: 0, stdout: summary, stderr: '' };
      }
      return { exitCode: 0, stdout: res.fixed, stderr: '' };
    }

    if (cmd === 'expand') {
      if (opts.format !== 'text' && opts.format !== 'json') {
        throw new Error(`Invalid --format "${opts.format}" for expand: expected text or json.`);
      }
      if (opts.targets.length !== 1) {
        throw new Error('Command "expand" accepts exactly one input file (or "-" for stdin).');
      }
      const target = opts.targets[0];
      const bytes = readInputBytes(target, stdinBuf);
      const parsed = parseIcs(bytes, { maxLineOctets: opts.maxLineOctets });
      const events = [];
      for (const cal of parsed.calendars) {
        if (cal.type !== 'VCALENDAR') continue;
        for (const child of cal.children) {
          if (child.type === 'VEVENT') {
            events.push(expandEventOccurrences(child, { limit: opts.limit }));
          }
        }
      }

      if (opts.format === 'json') {
        return { exitCode: 0, stdout: JSON.stringify({ file: target === '-' ? '<stdin>' : target, events }, null, 2) + '\n', stderr: '' };
      }

      const lines = [];
      for (const ev of events) {
        lines.push(`EVENT ${ev.summary ?? '(no summary)'} [UID: ${ev.uid ?? 'none'}]`);
        if (ev.occurrences.length === 0) {
          lines.push(`  (no occurrences${ev.note ? ': ' + ev.note : ''})`);
        } else {
          for (const occ of ev.occurrences) {
            lines.push(`  - ${occ.iso}`);
          }
          if (ev.truncated) {
            lines.push(`  ... (truncated at --limit ${opts.limit})`);
          }
        }
      }
      return { exitCode: 0, stdout: lines.join('\n') + (lines.length ? '\n' : ''), stderr: '' };
    }
  } catch (err) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Error: ${err.message}\n`,
    };
  }

  return { exitCode: 2, stdout: '', stderr: 'Error: Unexpected CLI state.\n' };
}
