'use strict';

const https = require('https');
const { execSync } = require('child_process');

/**
 * Simple HTTPS GET that returns parsed JSON, or null on failure.
 * Follows one level of redirects and enforces a timeout.
 */
function httpsGet(url) {
  return new Promise((resolve) => {
    const req = https.get(url, {
      headers: {
        'User-Agent': 'depweight-cli/1.0.0',
        'Accept': 'application/json',
      },
    }, (res) => {
      // Follow redirect
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return resolve(httpsGet(res.headers.location));
      }

      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try { resolve(JSON.parse(data)); }
        catch { resolve(null); }
      });
      res.on('error', () => resolve(null));
    });

    req.on('error', () => resolve(null));
    // Abort after 10 seconds per package
    req.setTimeout(10000, () => { req.destroy(); resolve(null); });
  });
}

/**
 * Encode a package name for use in a registry URL.
 * Scoped packages: @scope/pkg  →  @scope%2Fpkg
 */
function encodePackageName(name) {
  if (name.startsWith('@')) {
    const slash = name.indexOf('/');
    if (slash !== -1) {
      return name.slice(0, slash) + '%2F' + name.slice(slash + 1);
    }
  }
  return encodeURIComponent(name);
}

/**
 * Fetch the publish date of the latest version of a package from the npm registry.
 * Returns { publishedAt: Date | null }.
 */
async function fetchRegistryInfo(pkgName) {
  try {
    const encoded = encodePackageName(pkgName);
    const data = await httpsGet(`https://registry.npmjs.org/${encoded}`);
    if (!data) return {};

    const latest = data['dist-tags']?.latest;
    const publishedAt =
      (latest && data.time?.[latest])
        ? new Date(data.time[latest])
        : data.time?.modified
          ? new Date(data.time.modified)
          : null;

    return { publishedAt };
  } catch {
    return {};
  }
}

/**
 * Run `npm audit --json` and return a map of package name → array of vulns.
 * Each vuln: { severity, title, fixAvailable }.
 */
async function getAuditData(projectDir) {
  try {
    let stdout = '';
    try {
      stdout = execSync('npm audit --json', {
        cwd: projectDir,
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: 30000,
      });
    } catch (e) {
      // npm audit exits with non-zero when vulnerabilities are found — that's normal
      stdout = e.stdout || '';
    }

    const data = JSON.parse(stdout);
    const vulns = {};

    // npm audit v7+ format (auditReportVersion: 2)
    if (data.vulnerabilities) {
      for (const [pkg, info] of Object.entries(data.vulnerabilities)) {
        if (!vulns[pkg]) vulns[pkg] = [];
        vulns[pkg].push({
          severity:     info.severity || 'unknown',
          title:        info.name || pkg,
          fixAvailable: !!info.fixAvailable,
        });
      }
    }

    return vulns;
  } catch {
    return {};
  }
}

module.exports = { fetchRegistryInfo, getAuditData };
