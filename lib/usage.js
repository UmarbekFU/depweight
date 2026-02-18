'use strict';

const fs = require('fs');
const path = require('path');

const SRC_EXTENSIONS = new Set([
  '.js', '.jsx', '.ts', '.tsx',
  '.mjs', '.cjs',
  '.vue', '.svelte', '.astro',
]);

const IGNORE_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build',
  '.next', 'out', '.nuxt', 'coverage',
  '.cache', '__pycache__', '.turbo', '.vercel',
]);

/**
 * Scan a single file for import/require references to any of the deps.
 * Adds matched names to the `used` Set.
 */
function checkFile(filePath, depNames, used) {
  let content;
  try {
    content = fs.readFileSync(filePath, 'utf8');
  } catch {
    return;
  }

  for (const dep of depNames) {
    if (used.has(dep)) continue;

    // Escape special regex chars (important for scoped packages like @scope/pkg)
    const escaped = dep.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

    // Match the package name as a string literal boundary:
    //   'dep'  "dep"  'dep/subpath'  "dep/subpath"
    //   import('dep')  require('dep')  from 'dep'
    if (new RegExp(`['"]${escaped}(?:[/'"])`, 'm').test(content)) {
      used.add(dep);
    }
  }
}

/**
 * Recursively walk a directory tree, calling checkFile on source files.
 */
function walkDir(dir, depNames, used) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) {
        walkDir(path.join(dir, entry.name), depNames, used);
      }
    } else if (entry.isFile() && SRC_EXTENSIONS.has(path.extname(entry.name))) {
      checkFile(path.join(dir, entry.name), depNames, used);
    }
  }
}

/**
 * Scan all source files under projectDir and return a Set of dep names
 * that appear to be imported/required somewhere in the codebase.
 */
function scanUsage(projectDir, depNames) {
  const used = new Set();
  walkDir(projectDir, depNames, used);
  return used;
}

module.exports = { scanUsage };
