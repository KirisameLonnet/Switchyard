'use strict';
// Serve only disposable lab assets to QEMU's user-mode management NICs.
const { createServer } = require('node:http');
const { createReadStream, statSync } = require('node:fs');
const { join } = require('node:path');
const root = join(process.env.SWITCHYARD_PERSONAL_LAB || '/var/tmp/swy-personal-1171', 'media');
const port = Number(process.env.SWITCHYARD_PERSONAL_ASSETS_PORT || 18080);
if (!Number.isInteger(port) || port < 1024 || port > 65535) throw Error('Invalid isolated asset port');
createServer((request, response) => {
  if (request.method !== 'GET' || !/^\/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?$/.test(request.url)) { response.writeHead(404).end(); return; }
  const file = join(root, request.url.slice(1));
  try { response.setHeader('Content-Length', statSync(file).size); createReadStream(file).pipe(response); }
  catch { response.writeHead(404).end(); }
}).listen(port, '127.0.0.1');
