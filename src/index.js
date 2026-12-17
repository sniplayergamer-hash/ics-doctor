/**
 * Public programmatic ESM API for ics-doctor.
 * Zero external dependencies.
 */

export { analyzePhysical, foldLine, utf8ByteLength, toBytes } from './physical.js';
export { parseIcs, parseContentLine } from './parser.js';
export {
  isValidCalendarDate,
  parseIcsDateValue,
  formatOccurrence,
  parseAndValidateRrule,
  expandEventOccurrences,
} from './rrule.js';
export { validateIcs } from './rules.js';
export { fixIcs } from './fixer.js';
export {
  formatText,
  formatJson,
  formatSarif,
  formatGithubAnnotations,
} from './formatters.js';
