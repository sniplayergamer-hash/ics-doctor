# ics-doctor

**Zero-dependency RFC 5545 / RFC 5546 iCalendar (`.ics`) auditor, deterministic auto-fixer, and offline `RRULE` inspector.**

Catch the silent bugs that break Microsoft Outlook, Google Calendar, and Apple Calendar invites *before* your app emails them — bare LF line endings, mid-UTF-8 multibyte line folds, `TZID=UTC`, missing `VTIMEZONE`, broken iTIP `REQUEST`/`CANCEL` semantics, invalid `RRULE`s, and calendar XSS/Trojan Source payloads — offline in milliseconds with **zero external npm dependencies**.

## Quick Start

Requires **Node.js 18+**. Run directly from GitHub without installing any dependencies:

```bash
# Audit a single .ics file, a directory recursively, or stdin (-)
npx github:sniplayergamer-hash/ics-doctor check examples/broken-outlook.ics

# Repair safe physical & timezone issues deterministically
npx github:sniplayergamer-hash/ics-doctor fix examples/broken-outlook.ics --stamp 20261217T080000Z --out fixed.ics

# Preview upcoming RRULE occurrences (with EXDATE exclusions) offline
npx github:sniplayergamer-hash/ics-doctor expand examples/clean-invite.ics --limit 6
```

Or clone and run locally:

```bash
git clone https://github.com/sniplayergamer-hash/ics-doctor.git
cd ics-doctor
npm test
node bin/ics-doctor.js check examples/broken-outlook.ics
```

## Live Verified Example

Running `check` on [`examples/broken-outlook.ics`](examples/broken-outlook.ics):

```text
FAIL examples/broken-outlook.ics (4 errors, 1 warnings | 1 events, 0 timezones)
  Clients: rfc5545:FAIL  outlook:FAIL  google:FAIL  apple:PASS  security:PASS
  ERROR   L1    ICS-PHYS-003  Found 11 line(s) terminated with bare LF (\n) instead of RFC 5545 CRLF (\r\n); Microsoft Outlook and Exchange often reject bare-LF invites. [fixable]
  ERROR   L4    ICS-EV-002  VEVENT is missing required DTSTAMP property (UTC). [fixable]
  ERROR   L6    ICS-TZ-002  DTSTART uses TZID=UTC; RFC 5545 requires trailing "Z" instead of TZID=UTC/GMT. [fixable]
  ERROR   L7    ICS-TZ-002  DTEND uses TZID=UTC; RFC 5545 requires trailing "Z" instead of TZID=UTC/GMT. [fixable]
  WARNING L8    ICS-PHYS-004  Physical line is 90 UTF-8 octets (RFC 5545 §3.1 recommends <= 75 octets). [fixable]
```

Piping `fix` directly into `check --strict`:

```bash
node bin/ics-doctor.js fix examples/broken-outlook.ics --stamp 20261217T080000Z \
  | node bin/ics-doctor.js check - --strict
```

```text
PASS <stdin> (0 errors, 0 warnings | 1 events, 0 timezones)
  Clients: rfc5545:PASS  outlook:PASS  google:PASS  apple:PASS  security:PASS
```

Expanding [`examples/clean-invite.ics`](examples/clean-invite.ics) (weekly `MO,TH` with `EXDATE` on Dec 24):

```text
EVENT Weekly Architecture Review [UID: weekly-arch-sync-2026@example.com]
  - 2026-12-21T10:00:00 [Europe/Istanbul]
  - 2026-12-28T10:00:00 [Europe/Istanbul]
  - 2026-12-31T10:00:00 [Europe/Istanbul]
  - 2027-01-04T10:00:00 [Europe/Istanbul]
  - 2027-01-07T10:00:00 [Europe/Istanbul]
```

## What It Checks

| Category | Rule IDs | Highlights |
| --- | --- | --- |
| **Physical & UTF-8** | `ICS-PHYS-001..007` | Leading UTF-8 BOM, invalid UTF-8 bytes, bare LF/CR vs CRLF, 75 UTF-8 octet folding limit, **mid-UTF-8 multibyte fold corruption** (Turkish, CJK, emoji), blank lines, orphan folds |
| **Syntax & Structure** | `ICS-PARSE-001..008`, `ICS-CAL-001..005` | Quoted parameters with `:`/`;`, unclosed quotes, mismatched `BEGIN`/`END`, nesting-bomb guard (`> 16`), required `VERSION:2.0` & `PRODID`, `X-WR-TIMEZONE` without `VTIMEZONE` |
| **Timezones** | `ICS-TZ-001..005` | `VTIMEZONE` missing `TZID`/`STANDARD`/`DAYLIGHT`, invalid `TZID=UTC`, illegal `TZID` + trailing `Z`, missing `VTIMEZONE` definition, non-IANA Windows `TZID`s (e.g. `Eastern Standard Time`) |
| **Event & iTIP (RFC 5546)** | `ICS-EV-001..014`, `ICS-ITIP-001..004`, `ICS-ALARM-001..003` | Duplicate `UID` (allowing distinct `RECURRENCE-ID`), impossible calendar dates (`20250229`), `DTEND < DTSTART`, `DTEND`+`DURATION` conflict, `EXDATE` `TZID` mismatch, `REQUEST` missing `ATTENDEE`/`ORGANIZER`, `CANCEL` missing `STATUS:CANCELLED`, `VALARM` constraints |
| **RRULE** | `ICS-RRULE-001..008` | `FREQ`, `COUNT`+`UNTIL` mutual exclusion, `UNTIL` UTC alignment with `DTSTART`, `BYDAY`/`BYMONTH`/`BYMONTHDAY`/`BYSETPOS`/`WKST` bounds, plus offline `expand` with `BYSETPOS` & `EXDATE` |
| **Security Hygiene** | `ICS-SEC-001..003` | Dangerous URI schemes (`javascript:`, `vbscript:`, `data:`, `file:`, including control-char obfuscation), HTML/XSS in `DESCRIPTION` & `X-ALT-DESC` (`<script>`, `<svg/onload=...>`, `data:text/html`), Unicode BiDi (`U+202E`) Trojan Source & control chars in values and `CN` params |

Every report includes a **Client Impact Matrix** (`rfc5545`, `outlook`, `google`, `apple`, `security`) so you know *which* calendar client will break.

## CLI Reference

```text
check <file|dir|->   [--format text|json|sarif|github] [--strict] [--max-line-octets N]
fix <file|->         [--out <file> | --in-place | --stdout] [--stamp YYYYMMDDTHHMMSSZ] [--max-line-octets N]
expand <file|->      [--limit N] [--format text|json]
```

Exit codes: `0` pass, `1` validation errors (or warnings under `--strict`), `2` CLI usage or file I/O error.

## GitHub Action

Use `ics-doctor` in CI to annotate pull requests or upload SARIF 2.1.0 results:

```yaml
- uses: sniplayergamer-hash/ics-doctor@v1
  with:
    path: fixtures/calendars
    format: github   # github | text | json | sarif
    strict: 'true'
```

## Programmatic API (ESM)

```js
import { validateIcs, fixIcs, formatSarif } from './src/index.js';

const report = validateIcs(rawBytes, { file: 'invite.ics' });
if (!report.ok) {
  console.log(formatSarif([report]));
}

const repaired = fixIcs(rawBytes, { stamp: '20261217T080000Z' });
console.log(repaired.fixed);
```

## Honest Comparison

| Tool | Offline CLI & CI | Client Impact Matrix | Mid-UTF-8 Fold & Security Hygiene | Auto-Fixer | Dependencies |
| --- | --- | --- | --- | --- | --- |
| **ics-doctor** | Yes (`text`, `json`, `sarif`, `github` + Action) | Yes (`rfc5545`, `outlook`, `google`, `apple`, `security`) | Yes (raw-byte UTF-8 fold + XSS/URI/BiDi) | Yes (deterministic, lossless) | **0** (Node.js 18+) |
| [iCalendar.org Validator](https://icalendar.org/validator.html) | Web form / remote URL only | RFC 5545 only | No | No | Hosted service |
| [kewisch/ical.js](https://github.com/kewisch/ical.js) | Library (parser/serializer, not a linter) | No | No | Re-serializes AST | 0 (JS library) |
| [icalendar (PyPI)](https://pypi.org/project/icalendar/) | Library (Python read/write, not a linter) | No | No | No | Python ecosystem |
| [judell/icalvalid](https://github.com/judell/icalvalid) | Legacy .NET (unmaintained since 2013) | RFC 5545 only | No | No | .NET / ANTLR |

## When to Use — and When NOT to Use

**Use `ics-doctor` when:**
- Your backend, SaaS, booking flow, or email template generates `.ics` invites and you want to catch Outlook/Google/Apple breakage in CI or unit tests.
- You need a zero-dependency, offline SARIF 2.1.0 / GitHub Actions linter that never uploads private calendar data to a third-party website.
- You want deterministic, lossless repair of BOM, bare LF, mid-UTF-8 line folds, 75-octet folding, and `TZID=UTC`.

**Do NOT use `ics-doctor` when:**
- You need a full CalDAV client/server sync engine or a general-purpose `.ics` builder library (use [`ical.js`](https://github.com/kewisch/ical.js) in JS or [`icalendar`](https://pypi.org/project/icalendar/) in Python, and lint the output with `ics-doctor`).
- You need full historical IANA DST offset math across arbitrary `VTIMEZONE` rules during `expand` (`expand` displays local wall-clock occurrences with their `TZID` label and excludes `EXDATE`s, rather than converting across historical DST tables).
- You want an auto-fixer that guesses missing event times or invents `VTIMEZONE` blocks (`fix` only applies mechanically safe repairs and leaves semantic/security errors visible).

## License

MIT — see [`LICENSE`](LICENSE).
