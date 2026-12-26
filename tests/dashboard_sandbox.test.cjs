'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const source = fs.readFileSync(path.join(__dirname, '../runtime/static/app.js'), 'utf8');
const start = source.indexOf("C['sandbox-enforcement'] =");
const end = source.indexOf('/* -- MCP tools */', start);
assert.ok(start >= 0 && end > start);
function harness(answer) {
  const writes = [], confirms = [], messages = [];
  const ctx = {C: {}, H: (s,...v) => String.raw({raw:s},...v), modal: async x => { confirms.push(x); return answer; },
    put: async (url, body) => {writes.push(JSON.parse(JSON.stringify({url,body})));}, done: m => messages.push(m)};
  vm.runInNewContext(source.slice(start,end), ctx);
  return {handler:ctx.C['sandbox-enforcement'],writes,confirms,messages};
}
test('disable requires explicit typed confirmation and preserves other policy settings', async () => {
  const h=harness(true); await h.handler({checked:false,disabled:false});
  assert.equal(h.confirms[0].typed,'DISABLE SANDBOX');
  assert.deepEqual(h.writes,[{url:'/api/admin/config',body:{confirm_isolation_loss:true,sandbox:{backend:'none',require_enforcement:false,acknowledge_unenforced:true}}}]);
});
test('cancel does not modify the backend', async () => {
  const h=harness(null); const t={checked:false,disabled:false}; await h.handler(t);
  assert.equal(t.checked,true); assert.equal(h.writes.length,0);
});
test('enable restores automatic enforcement and clears acknowledgement', async () => {
  const h=harness(true); await h.handler({checked:true,disabled:false});
  assert.equal(h.confirms.length,0);
  assert.deepEqual(h.writes,[{url:'/api/admin/config',body:{sandbox:{backend:'auto',require_enforcement:true,acknowledge_unenforced:false}}}]);
});
