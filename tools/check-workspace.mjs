import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const lock = JSON.parse(fs.readFileSync(path.join(root, 'tools/icsm.lock.json'), 'utf8'));
const git = (args, cwd = root) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
assert.equal(git(['rev-parse', 'HEAD'], path.join(root, lock.checkout)), lock.revision, 'ICSM checkout differs from lock');
const link = git(['ls-files', '--stage', '--', lock.checkout]);
assert.equal(link.split(/\s+/)[0], '160000', 'ICSM must be a submodule');
assert.equal(link.split(/\s+/)[1], lock.revision, 'ICSM gitlink differs from lock');

function hashes(directory, relative = '') {
  return fs.readdirSync(path.join(directory, relative), { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name))
    .flatMap((entry) => {
      const child = path.join(relative, entry.name);
      if (entry.isDirectory()) return hashes(directory, child);
      assert(entry.isFile(), `Unexpected skill entry: ${child}`);
      return [[child, createHash('sha256').update(fs.readFileSync(path.join(directory, child))).digest('hex')]];
    });
}
assert.deepEqual(
  hashes(path.join(root, lock.skillDestination)),
  hashes(path.join(root, lock.checkout, lock.skillSource)),
  'Installed skill differs from the pinned upstream skill',
);

const markdownDocuments = ['README.md', 'README.zh-CN.md', 'web/README.md', 'web/README.zh-CN.md'];
for (const language of fs.readdirSync(path.join(root, 'docs'), { withFileTypes: true })) {
  if (!language.isDirectory()) continue;
  for (const entry of fs.readdirSync(path.join(root, 'docs', language.name))) {
    if (entry.endsWith('.md')) markdownDocuments.push(path.join('docs', language.name, entry));
  }
}
for (const document of markdownDocuments) {
  const text = fs.readFileSync(path.join(root, document), 'utf8');
  for (const match of text.matchAll(/\]\(([^)\s]+)\)/g)) {
    if (/^[a-z]+:/i.test(match[1]) || match[1].startsWith('#')) continue;
    const target = path.resolve(root, path.dirname(document), match[1].split('#')[0]);
    assert(fs.existsSync(target), `Broken link in ${document}: ${match[1]}`);
  }
}
for (const forbidden of ['tasks.md', 'docs/design', 'docs/generated']) {
  assert(!fs.existsSync(path.join(root, forbidden)), `Parallel authority: ${forbidden}`);
}
const mcp = JSON.parse(fs.readFileSync(path.join(root, '.mcp.json'), 'utf8'));
assert.equal(mcp.mcpServers.icsm.command, './tools/icsm-mcp');
assert(!mcp.mcpServers.icsm.env?.ICSM_MCP_ALLOW_WRITE, 'Do not persist write-session permission');
assert(fs.statSync(path.join(root, 'tools/icsm-mcp')).mode & 0o111, 'MCP launcher must be executable');

// Inspect Switchyard files only; never scan the ICSM implementation as documentation.
const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { cwd: root })
  .toString().split('\0').filter(Boolean);
const secretPatterns = [
  /-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED)? ?PRIVATE KEY-----/,
  /(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})/,
];
for (const file of new Set(files)) {
  if (file === lock.checkout || file.startsWith(`${lock.checkout}/`)) continue;
  const absolute = path.join(root, file);
  if (!fs.existsSync(absolute) || !fs.statSync(absolute).isFile()) continue;
  const content = fs.readFileSync(absolute, 'utf8');
  for (const pattern of secretPatterns) assert(!pattern.test(content), `Possible credential in ${file}`);
}
console.log('Workspace checks passed: pinned tool, skill parity, links, local MCP, authority layout, credential patterns.');
