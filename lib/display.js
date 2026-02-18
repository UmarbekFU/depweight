'use strict';

// ─── ANSI helpers ────────────────────────────────────────────────────────────

const c = {
  reset:      '\x1b[0m',
  bold:       '\x1b[1m',
  dim:        '\x1b[2m',
  red:        '\x1b[31m',
  green:      '\x1b[32m',
  yellow:     '\x1b[33m',
  cyan:       '\x1b[36m',
  gray:       '\x1b[90m',
  redBold:    '\x1b[1;31m',
  yellowBold: '\x1b[1;33m',
  greenBold:  '\x1b[1;32m',
};

/** Strip ANSI escape codes to get the printable length of a string. */
function visibleLen(str) {
  return str.replace(/\x1b\[[0-9;]*m/g, '').length;
}

/** Left-pad a string to `len` visible characters. */
function lpad(str, len) {
  const diff = len - visibleLen(str);
  return diff > 0 ? ' '.repeat(diff) + str : str;
}

/** Right-pad (append spaces) a string to `len` visible characters. */
function rpad(str, len) {
  const diff = len - visibleLen(str);
  return diff > 0 ? str + ' '.repeat(diff) : str;
}

// ─── Formatters ──────────────────────────────────────────────────────────────

function formatSize(bytes) {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024)      return `${(bytes / 1024).toFixed(0)} KB`;
  return `${bytes} B`;
}

function colorSize(bytes) {
  const str = formatSize(bytes);
  if (bytes >= 10 * 1024 ** 2)  return c.redBold    + str + c.reset;
  if (bytes >= 2 * 1024 ** 2)   return c.yellow      + str + c.reset;
  return str;
}

function formatAge(date) {
  if (!date) return c.dim + 'unknown' + c.reset;
  const days = Math.floor((Date.now() - date) / 86_400_000);
  let str;
  if (days < 14)       str = `${days}d ago`;
  else if (days < 90)  str = `${Math.round(days / 7)}wk ago`;
  else if (days < 365) str = `${Math.round(days / 30)}mo ago`;
  else {
    const yr = Math.round(days / 365);
    str = `${yr}yr${yr !== 1 ? 's' : ''} ago`;
  }
  if (days > 730) return c.yellow + str + c.reset;
  return c.dim + str + c.reset;
}

function colorDeps(n) {
  if (n === 0)   return c.dim + '0' + c.reset;
  if (n > 100)   return c.red    + n + c.reset;
  if (n > 30)    return c.yellow + n + c.reset;
  return String(n);
}

function vulnStr(vulns) {
  if (vulns.length === 0) return c.dim + '—' + c.reset;
  const critical = vulns.filter(v => v.severity === 'critical').length;
  const high     = vulns.filter(v => v.severity === 'high').length;
  const label    = vulns.length === 1 ? '1' : `${vulns.length}`;
  if (critical) return c.redBold    + label + ' !' + c.reset;
  if (high)     return c.red        + label + ' !' + c.reset;
  return          c.yellow          + label + ' ⚠' + c.reset;
}

function weightBar(score) {
  const WIDTH = 10;
  const filled = Math.round((score / 100) * WIDTH);
  const bar = '█'.repeat(filled) + '░'.repeat(WIDTH - filled);
  let barColor, numColor;
  if (score >= 70) { barColor = c.red;    numColor = c.redBold;    }
  else if (score >= 40) { barColor = c.yellow; numColor = c.yellowBold; }
  else               { barColor = c.green;  numColor = c.greenBold;  }
  return `${barColor}${bar}${c.reset} ${numColor}${String(score).padStart(3)}${c.reset}`;
}

// ─── Weight scoring ───────────────────────────────────────────────────────────

/**
 * Compute a 0-100 "bloat score" for a dependency.
 * Higher = more expensive / riskier to keep.
 */
function calculateWeight(dep) {
  let score = 0;

  // Disk size: log scale, max 25 pts
  const sizeMB = dep.diskSize / (1024 ** 2);
  score += Math.min(25, sizeMB < 0.05 ? 1 : Math.log2(sizeMB + 1) * 8);

  // Transitive deps: log scale, max 20 pts
  const td = dep.transitiveDeps;
  score += Math.min(20, td < 5 ? td * 0.5 : Math.log2(td + 1) * 4);

  // Not used in source: biggest single penalty
  if (!dep.used) score += 35;

  // Vulnerabilities
  for (const v of dep.vulnerabilities) {
    switch (v.severity) {
      case 'critical': score += 20; break;
      case 'high':     score += 14; break;
      case 'moderate': score +=  8; break;
      default:         score +=  3;
    }
  }

  // Age: old = more concern
  if (dep.publishedAt) {
    const ageYears = (Date.now() - dep.publishedAt) / (365 * 86_400_000);
    if (ageYears > 3)      score += 10;
    else if (ageYears > 2) score +=  6;
    else if (ageYears > 1) score +=  2;
  } else {
    score += 5; // unknown age gets a small penalty
  }

  return Math.min(100, Math.round(score));
}

// ─── Main display ─────────────────────────────────────────────────────────────

function display(results, projectDir, projectName) {
  // Attach weight scores
  for (const dep of results) {
    dep.weight = calculateWeight(dep);
  }

  // Sort by weight descending (heaviest first)
  results.sort((a, b) => b.weight - a.weight);

  // Derive column widths dynamically
  const nameWidth = Math.min(30, Math.max(12, ...results.map(r => r.name.length)));

  const COL = {
    name:  nameWidth,
    size:  9,
    deps:  6,
    age:   13,
    vuln:  6,
    used:  6,
    // weight bar is fixed-width: 10 bar + 1 space + 3 digits = 14 visible chars
  };

  const header = [
    rpad('PACKAGE',  COL.name),
    rpad('SIZE',     COL.size),
    lpad('DEPS',     COL.deps),
    rpad('UPDATED',  COL.age),
    lpad('VULN',     COL.vuln),
    rpad('USED',     COL.used),
    'WEIGHT',
  ].join('  ');

  const dividerLen = visibleLen(header);

  console.log('');
  console.log(`  ${c.dim}${header}${c.reset}`);
  console.log(`  ${c.dim}${'─'.repeat(dividerLen)}${c.reset}`);

  for (const dep of results) {
    // Name (with dev badge)
    let nameCol = dep.name;
    if (dep.isDev) nameCol += c.dim + ' dev' + c.reset;

    // Size
    const sizeCol = colorSize(dep.diskSize);

    // Transitive deps
    const depsCol = colorDeps(dep.transitiveDeps);

    // Last published
    const ageCol = formatAge(dep.publishedAt);

    // Vulnerabilities
    const vulnCol = vulnStr(dep.vulnerabilities);

    // Used in source
    const usedCol = dep.used
      ? c.green  + '✓ yes' + c.reset
      : c.redBold + '✗ NO'  + c.reset;

    // Weight bar
    const weightCol = weightBar(dep.weight);

    const row = [
      rpad(nameCol, COL.name),
      rpad(sizeCol,  COL.size),
      lpad(depsCol,  COL.deps),
      rpad(ageCol,   COL.age),
      lpad(vulnCol,  COL.vuln),
      rpad(usedCol,  COL.used),
      weightCol,
    ].join('  ');

    console.log(`  ${row}`);
  }

  // ─── Summary ───────────────────────────────────────────────────────────────
  const totalSize    = results.reduce((s, r) => s + r.diskSize, 0);
  const unusedDeps   = results.filter(r => !r.used);
  const allVulns     = results.flatMap(r => r.vulnerabilities);
  const criticalVulns = allVulns.filter(v => v.severity === 'critical').length;
  const highVulns     = allVulns.filter(v => v.severity === 'high').length;

  console.log('');
  console.log(`  ${c.dim}${'─'.repeat(Math.min(dividerLen, 60))}${c.reset}`);
  console.log('');
  console.log(
    `  ${c.bold}${formatSize(totalSize)}${c.reset} across ` +
    `${c.bold}${results.length}${c.reset} direct packages`
  );

  if (unusedDeps.length > 0) {
    const sample = unusedDeps.slice(0, 3).map(d => d.name).join(', ');
    const more   = unusedDeps.length > 3 ? ` +${unusedDeps.length - 3} more` : '';
    console.log(
      `  ${c.redBold}${unusedDeps.length} unused${c.reset}` +
      `  ${c.dim}${sample}${more}${c.reset}`
    );
  }

  if (allVulns.length > 0) {
    const parts = [];
    if (criticalVulns) parts.push(`${criticalVulns} critical`);
    if (highVulns)     parts.push(`${highVulns} high`);
    const rest = allVulns.length - criticalVulns - highVulns;
    if (rest > 0)      parts.push(`${rest} other`);
    console.log(
      `  ${c.redBold}${allVulns.length} vuln${allVulns.length !== 1 ? 's' : ''}${c.reset}` +
      `  ${c.dim}${parts.join(', ')} — run npm audit fix${c.reset}`
    );
  }

  // ─── Tips ─────────────────────────────────────────────────────────────────
  const tips = [];

  // Biggest unused package
  const bigUnused = [...unusedDeps].sort((a, b) => b.diskSize - a.diskSize)[0];
  if (bigUnused) {
    tips.push(
      `${c.bold}${bigUnused.name}${c.reset} (${formatSize(bigUnused.diskSize)}) ` +
      `not found in source — safe to remove?`
    );
  }

  // Heaviest transitive chain
  const mostTrans = [...results].sort((a, b) => b.transitiveDeps - a.transitiveDeps)[0];
  if (mostTrans && mostTrans.transitiveDeps > 50) {
    tips.push(
      `${c.bold}${mostTrans.name}${c.reset} drags in ` +
      `${c.bold}${mostTrans.transitiveDeps}${c.reset} transitive packages`
    );
  }

  // Very stale packages
  const stale = results.filter(
    r => r.publishedAt && (Date.now() - r.publishedAt) > 3 * 365 * 86_400_000
  );
  if (stale.length > 0) {
    const sample = stale.slice(0, 2).map(d => d.name).join(', ');
    const more   = stale.length > 2 ? ` +${stale.length - 2} more` : '';
    tips.push(
      `${stale.length} package${stale.length > 1 ? 's are' : ' is'} 3+ years old ` +
      `${c.dim}(${sample}${more})${c.reset}`
    );
  }

  if (tips.length > 0) {
    console.log('');
    for (const tip of tips) {
      console.log(`  ${c.cyan}→${c.reset} ${tip}`);
    }
  }

  console.log('');
}

module.exports = { display, calculateWeight };
