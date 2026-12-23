const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const read = relative => fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');

test('audit request and pager share the server page-size ceiling', () => {
  const ceiling = read('../internal/controller/audit_query.go').match(/const MaxAuditPageSize = (\d+)/)?.[1];
  assert.ok(ceiling);
  assert.ok(read('src/api/audit.ts').includes(`export const AUDIT_PAGE_SIZE = ${ceiling};`));
  assert.ok(read('src/api/audit.ts').includes('pageSize: AUDIT_PAGE_SIZE'));
  assert.ok(read('src/pages/audit.tsx').includes('pageSize={AUDIT_PAGE_SIZE} pageSizeOptions={[AUDIT_PAGE_SIZE]}'));
});
