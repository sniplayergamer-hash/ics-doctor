/**
 * Output formatters for ics-doctor: text, json, sarif (2.1.0), and github annotations.
 */

const TOOL_VERSION = '1.0.0';
const TOOL_INFO_URI = 'https://github.com/sniplayergamer-hash/ics-doctor';

function stripAst(report) {
  const { calendars: _calendars, ...rest } = report;
  return rest;
}

/**
 * Human-readable terminal report with Client Impact Matrix.
 * @param {Array<ReturnType<import('./rules.js').validateIcs>>} reports
 * @returns {string}
 */
export function formatText(reports) {
  const lines = [];
  for (const r of reports) {
    const badge = r.ok ? 'PASS' : 'FAIL';
    lines.push(`${badge} ${r.file} (${r.summary.errors} errors, ${r.summary.warnings} warnings | ${r.summary.events} events, ${r.summary.timezones} timezones)`);
    const matrix = Object.entries(r.clients)
      .map(([name, info]) => `${name}:${info.status.toUpperCase()}`)
      .join('  ');
    lines.push(`  Clients: ${matrix}`);

    for (const f of r.findings) {
      const sev = f.severity.toUpperCase().padEnd(7);
      const loc = f.line ? `L${f.line}` : 'L1';
      const fixTag = f.fixable ? ' [fixable]' : '';
      lines.push(`  ${sev} ${loc.padEnd(5)} ${f.ruleId}  ${f.message}${fixTag}`);
    }
  }
  return lines.join('\n') + '\n';
}

/**
 * Deterministic JSON output (without bulky AST nodes).
 * @param {Array<object>} reports
 * @returns {string}
 */
export function formatJson(reports) {
  const cleaned = reports.map(stripAst);
  const payload = cleaned.length === 1 ? cleaned[0] : { files: cleaned };
  return JSON.stringify(payload, null, 2) + '\n';
}

/**
 * Valid SARIF 2.1.0 output for GitHub Code Scanning & CI dashboards.
 * @param {Array<object>} reports
 * @returns {string}
 */
export function formatSarif(reports) {
  const ruleMap = new Map();
  const results = [];

  for (const r of reports) {
    const uri = String(r.file || '<input>').replace(/\\/g, '/');
    for (const f of r.findings) {
      if (!ruleMap.has(f.ruleId)) {
        ruleMap.set(f.ruleId, {
          id: f.ruleId,
          shortDescription: { text: `${f.category} rule ${f.ruleId}` },
          properties: {
            category: f.category,
            clients: f.clients,
          },
        });
      }
      results.push({
        ruleId: f.ruleId,
        level: f.severity === 'error' ? 'error' : 'warning',
        message: { text: f.message },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: {
                startLine: Math.max(1, Number(f.line) || 1),
              },
            },
          },
        ],
      });
    }
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ics-doctor',
            version: TOOL_VERSION,
            informationUri: TOOL_INFO_URI,
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}

function escapeGithubProp(str) {
  return String(str)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A')
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

function escapeGithubData(str) {
  return String(str)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

/**
 * GitHub Actions workflow annotation commands.
 * @param {Array<object>} reports
 * @returns {string}
 */
export function formatGithubAnnotations(reports) {
  const lines = [];
  for (const r of reports) {
    const file = escapeGithubProp(String(r.file || '<input>').replace(/\\/g, '/'));
    for (const f of r.findings) {
      const cmd = f.severity === 'error' ? 'error' : 'warning';
      const line = Math.max(1, Number(f.line) || 1);
      const title = escapeGithubProp(f.ruleId);
      const msg = escapeGithubData(f.message);
      lines.push(`::${cmd} file=${file},line=${line},title=${title}::${msg}`);
    }
  }
  return lines.length > 0 ? lines.join('\n') + '\n' : '';
}
