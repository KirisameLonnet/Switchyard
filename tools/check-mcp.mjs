import assert from 'node:assert/strict';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const env = { ...process.env };
delete env.ICSM_MCP_ALLOW_WRITE;
const child = spawn(path.join(root, 'tools/icsm-mcp'), [], { cwd: root, env, stdio: ['pipe', 'pipe', 'pipe'] });
const pending = new Map();
let nextId = 0;
let stderr = '';
child.stderr.on('data', (data) => { stderr = (stderr + data.toString()).slice(-4000); });
const lines = createInterface({ input: child.stdout });
lines.on('line', (line) => {
  let value;
  try { value = JSON.parse(line); } catch { return; }
  const waiter = pending.get(value.id);
  if (!waiter) return;
  pending.delete(value.id);
  clearTimeout(waiter.timer);
  if (value.error) waiter.reject(new Error(JSON.stringify(value.error)));
  else waiter.resolve(value.result);
});
function failPending(error) {
  for (const waiter of pending.values()) { clearTimeout(waiter.timer); waiter.reject(error); }
  pending.clear();
}
child.on('error', failPending);
child.on('exit', (code) => failPending(new Error(`MCP exited (${code}): ${stderr}`)));
function request(method, params) {
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`MCP timeout: ${method}`)); }, 20000);
    pending.set(id, { resolve, reject, timer });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
}
function textContent(result) {
  assert(!result.isError, JSON.stringify(result));
  return result.content?.filter((item) => item.type === 'text').map((item) => item.text).join('\n') ?? '';
}
try {
  await request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'switchyard-workspace-check', version: '1.0.0' } });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  const catalog = await request('tools/list', {});
  for (const name of ['icsm_status', 'icsm_spec_query', 'icsm_validate']) {
    assert(catalog.tools.some((tool) => tool.name === name), `Missing MCP tool: ${name}`);
  }
  const status = textContent(await request('tools/call', { name: 'icsm_status', arguments: {} }));
  assert(status.includes('objects'), 'Invalid status response');
  const query = textContent(await request('tools/call', { name: 'icsm_spec_query', arguments: { kind: 'arch', text: 'Switchyard', limit: 10 } }));
  assert(query.includes('Switchyard'), 'MCP resolved a different workspace');
  const validation = textContent(await request('tools/call', { name: 'icsm_validate', arguments: {} }));
  assert.equal(JSON.parse(validation).ok, true, 'MCP validation failed');
  console.log('MCP smoke passed: initialize, tool catalog, Switchyard query, read-only validation.');
} finally {
  lines.close();
  child.stdin.end();
  child.kill('SIGTERM');
}
