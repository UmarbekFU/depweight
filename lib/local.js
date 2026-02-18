'use strict';

const fs = require('fs');
const path = require('path');

/**
 * Recursively sum the byte size of a directory.
 */
function getDirSize(dir) {
  let total = 0;
  try {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        total += getDirSize(full);
      } else if (entry.isFile()) {
        try { total += fs.statSync(full).size; } catch {}
      }
    }
  } catch {}
  return total;
}

/**
 * Walk the dependency tree from `pkgName` and collect all reachable
 * package names into `visited` (using the hoisted node_modules layout).
 */
function collectTransitiveDeps(pkgName, nodeModulesPath, visited) {
  if (visited.has(pkgName)) return;
  visited.add(pkgName);

  const pkgJsonPath = path.join(nodeModulesPath, pkgName, 'package.json');
  let deps = [];
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
    deps = Object.keys(pkg.dependencies || {});
  } catch {
    return;
  }

  for (const dep of deps) {
    collectTransitiveDeps(dep, nodeModulesPath, visited);
  }
}

/**
 * For each dep name, compute disk size and transitive dep count.
 * Returns a map of name → { version, diskSize, transitiveDeps }.
 */
function getLocalInfo(depNames, nodeModulesPath) {
  const result = {};

  for (const name of depNames) {
    const pkgDir = path.join(nodeModulesPath, name);
    if (!fs.existsSync(pkgDir)) continue;

    // Read installed version
    let version = 'unknown';
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
      version = pkg.version || 'unknown';
    } catch {}

    // Disk footprint of this package's directory only
    const diskSize = getDirSize(pkgDir);

    // Unique transitive dep count (packages reachable from this one)
    const visited = new Set();
    collectTransitiveDeps(name, nodeModulesPath, visited);
    const transitiveDeps = Math.max(0, visited.size - 1); // exclude self

    result[name] = { version, diskSize, transitiveDeps };
  }

  return result;
}

module.exports = { getLocalInfo };
