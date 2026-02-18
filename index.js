#!/usr/bin/env node
'use strict';

const path = require('path');
const fs = require('fs');

const HELP = `
depweight — Show the real cost of every dependency

Usage:
  depweight [directory] [options]

Options:
  --no-registry   Skip npm registry lookups (faster, works offline)
  --no-audit      Skip npm audit vulnerability check
  --prod          Only production dependencies (skip devDependencies)
  --json          Output raw JSON
  --help          Show this help

Examples:
  depweight                        # Analyze current directory
  depweight ./my-app               # Analyze a specific project
  depweight --no-registry          # Local analysis only (no network)
  depweight --prod --no-audit      # Fast prod-only scan
`;

async function main() {
  const args = process.argv.slice(2);

  if (args.includes('--help') || args.includes('-h')) {
    console.log(HELP);
    process.exit(0);
  }

  const opts = {
    registry: !args.includes('--no-registry'),
    audit:    !args.includes('--no-audit'),
    dev:      !args.includes('--prod'),
    json:     args.includes('--json'),
  };

  const dirArg = args.find(a => !a.startsWith('--'));
  const projectDir = dirArg ? path.resolve(dirArg) : process.cwd();

  // Validate project
  const pkgJsonPath = path.join(projectDir, 'package.json');
  if (!fs.existsSync(pkgJsonPath)) {
    console.error(`\x1b[31mError:\x1b[0m No package.json found at ${projectDir}`);
    process.exit(1);
  }

  const nodeModulesPath = path.join(projectDir, 'node_modules');
  if (!fs.existsSync(nodeModulesPath)) {
    console.error(`\x1b[31mError:\x1b[0m node_modules not found — run npm install first`);
    process.exit(1);
  }

  let pkgJson;
  try {
    pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
  } catch (e) {
    console.error(`\x1b[31mError:\x1b[0m Could not parse package.json: ${e.message}`);
    process.exit(1);
  }

  const deps = {
    ...(opts.dev ? pkgJson.devDependencies || {} : {}),
    ...(pkgJson.dependencies || {}),
  };
  const depNames = Object.keys(deps);

  if (depNames.length === 0) {
    console.log('No dependencies found in package.json');
    process.exit(0);
  }

  const projectName = pkgJson.name || path.basename(projectDir);

  if (!opts.json) {
    process.stderr.write(`\x1b[1mdepweight\x1b[0m  \x1b[2m${projectDir}\x1b[0m\n\n`);
  }

  // Step 1: Local analysis (disk size, transitive deps) — always fast
  const { getLocalInfo } = require('./lib/local');
  if (!opts.json) process.stderr.write('\x1b[2mScanning packages...\x1b[0m\r');
  const localInfo = getLocalInfo(depNames, nodeModulesPath);
  if (!opts.json) process.stderr.write('\x1b[2K');

  // Step 2: Source usage scan
  const { scanUsage } = require('./lib/usage');
  if (!opts.json) process.stderr.write('\x1b[2mScanning source files...\x1b[0m\r');
  const usedDeps = scanUsage(projectDir, depNames);
  if (!opts.json) process.stderr.write('\x1b[2K');

  // Step 3: npm audit
  const { getAuditData, fetchRegistryInfo } = require('./lib/registry');
  let auditData = {};
  if (opts.audit) {
    if (!opts.json) process.stderr.write('\x1b[2mRunning npm audit...\x1b[0m\r');
    auditData = await getAuditData(projectDir);
    if (!opts.json) process.stderr.write('\x1b[2K');
  }

  // Step 4: Registry info — parallel with concurrency cap
  let registryInfo = {};
  if (opts.registry) {
    let done = 0;
    const total = depNames.length;
    const CONCURRENCY = 8;

    const printProgress = () => {
      if (!opts.json) {
        process.stderr.write(`\x1b[2mFetching registry info: ${done}/${total}...\x1b[0m\r`);
      }
    };

    printProgress();

    for (let i = 0; i < depNames.length; i += CONCURRENCY) {
      const chunk = depNames.slice(i, i + CONCURRENCY);
      const results = await Promise.all(
        chunk.map(name => fetchRegistryInfo(name).then(info => ({ name, info })))
      );
      for (const { name, info } of results) {
        registryInfo[name] = info;
        done++;
      }
      printProgress();
    }
    if (!opts.json) process.stderr.write('\x1b[2K');
  }

  // Assemble results
  const results = depNames
    .filter(name => localInfo[name])
    .map(name => {
      const local    = localInfo[name];
      const registry = registryInfo[name] || {};
      const vulns    = auditData[name] || [];
      const used     = usedDeps.has(name);
      const isDev    = !!(pkgJson.devDependencies || {})[name] &&
                       !(pkgJson.dependencies || {})[name];

      return {
        name,
        version:        local.version,
        diskSize:       local.diskSize,
        transitiveDeps: local.transitiveDeps,
        publishedAt:    registry.publishedAt || null,
        vulnerabilities: vulns,
        used,
        isDev,
      };
    });

  if (opts.json) {
    console.log(JSON.stringify(results, null, 2));
    return;
  }

  const { display } = require('./lib/display');
  display(results, projectDir, projectName);
}

main().catch(err => {
  console.error(`\x1b[31mError:\x1b[0m ${err.message}`);
  if (process.env.DEBUG) console.error(err.stack);
  process.exit(1);
});
