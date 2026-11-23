// Compatibility-only import patch for @umijs/history 5.3.1 + the official
// query-string 10.0.0 API. No parsing or decoding code is implemented here.
// Run explicitly after npm ci --ignore-scripts; this is not a postinstall.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');

const specs = [
  ['index.js', '68b89e339387a43cf86f5367ac60ac68056889f61a1fd6bb05217627e1191814', '19d2b1050d3c522eb220b2c8871a1adf025bd31c2b38cc9b467174d9c92c96c6', 'esm'],
  ['browser.js', '894618538b7ab0ec198dd26fc2aceb40c2618c51eafc5e9cb71711f6a1dea046', '30f342a50e89d0216d18deb5bee27ee1af266762d76518eedf9983a1b4f49c76', 'esm'],
  ['hash.js', '2c0e58964ede2c0ca70947c45f87cd088ebff38dba833420fe0d17e610fe679e', '3906fa77581430de73f71e85d16ec7759630d42520813b021f1bf6cb1de6f802', 'esm'],
  ['history.development.js', 'c707c62841e6c4f6237668078e2839fb9715dc379cb217519fea5e667fb150af', '648f5e7c44225555a65a3b1b6ac6439dd3dd95002e7088f95380106ace8aecc2', 'esm'],
  ['history.production.min.js', '87794bad91eddf54695fc3423776b688f190d2c5ae071c36b70fab40b6fe5101', '434a0f9b49b21896741bb12d68ec1b2a770765a48df04aeded4afd4dd9e77661', 'esm-min'],
  ['umd/history.development.js', '5183335b496a21cd10430f2668c4be1a39ddb4c4dd0a6aacf6c6af98fbf35573', 'f2fe304dd1592a3e7ac45453bce5493c73a217f31073ec15ee93a6f411ecb485', 'cjs'],
  ['umd/history.production.min.js', '75b997a9e6f2bec10bcc47365c6b4973240ad52e99988d6b779573ed2c8dce8f', 'a0beaaed098b6951ed63271895e17cdfc8d704dfbde7cb2a22bfcbfefe2f16de', 'cjs-min'],
];
const replacements = {
  esm: ["import { parse, stringify } from 'query-string';", "import queryString from 'query-string';\nconst { parse, stringify } = queryString;"],
  'esm-min': ['import{parse as t,stringify as e}from"query-string";', 'import __queryString from"query-string";var {parse:t,stringify:e}=__queryString;'],
  cjs: ["require('query-string'))", "require('query-string').default)"],
  'cjs-min': ['require("query-string"))', 'require("query-string").default)'],
};
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
function fail() { throw new Error('history compatibility patch: unexpected dependency or file; installation stopped'); }
function main() {
  if (process.argv.length > 3 || (process.argv[2] && process.argv[2] !== '--check')) fail();
  const checkOnly = process.argv[2] === '--check';
  const historyPackage = require.resolve('@umijs/history/package.json');
  const root = path.dirname(historyPackage);
  if (JSON.parse(fs.readFileSync(historyPackage, 'utf8')).version !== '5.3.1') fail();
  const historyRequire = createRequire(historyPackage);
  const queryRoot = path.dirname(historyRequire.resolve('query-string'));
  if (JSON.parse(fs.readFileSync(path.join(queryRoot, 'package.json'), 'utf8')).version !== '10.0.0') fail();
  const changes = [];
  // Validate all files before changing any. A partially completed prior run is
  // safe to resume, but any unrelated edit or unrecognized revision fails.
  for (const [file, before, after, kind] of specs) {
    const filename = path.join(root, file);
    const data = fs.readFileSync(filename, 'utf8');
    const current = hash(data);
    if (current === after) continue;
    if (checkOnly || current !== before) fail();
    const [from, to] = replacements[kind];
    if (data.indexOf(from) < 0 || data.indexOf(from) !== data.lastIndexOf(from)) fail();
    const updated = data.replace(from, to);
    if (hash(updated) !== after) fail();
    changes.push([filename, updated]);
  }
  for (const [filename, updated] of changes) fs.writeFileSync(filename, updated);
  for (const [file, , after] of specs) if (hash(fs.readFileSync(path.join(root, file))) !== after) fail();
  console.log('history compatibility patch verified');
}
try { main(); } catch (e) { console.error(e.message); process.exitCode = 1; }
