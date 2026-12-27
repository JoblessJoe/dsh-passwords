import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { makeDeny, wantsJson, wsReject } from '../src/deny.ts';

function fakeRes() {
  const r: any = { headers: {} as Record<string, string>, code: 0, body: '', ctype: '' };
  r.setHeader = (k: string, v: string) => { r.headers[k] = v; };
  r.status = (c: number) => { r.code = c; return r; };
  r.type = (c: string) => { r.ctype = c; return r; };
  r.send = (b: string) => { r.body = b; return r; };
  return r;
}
const { deny, fail } = makeDeny((_l, m) => `<p>${m}</p>`);

test('wantsJson: accept header and /api/ path', () => {
  assert.equal(wantsJson({ headers: { accept: 'application/json' }, url: '/x' }), true);
  assert.equal(wantsJson({ headers: { accept: 'text/html' }, url: '/api/x' }), false);
  assert.equal(wantsJson({ headers: {}, url: '/api/x' }), true);
  assert.equal(wantsJson({ headers: {}, url: '/x' }), false);
});

test('deny: plugin-not-allowed gives JSON with reason header for API paths', () => {
  const res = fakeRes();
  deny({ headers: {}, url: '/api/plugins/deep-projects/x', originalUrl: '/api/plugins/deep-projects/x' } as any, res, 'en', 'gw.pluginNotAllowed', 403, { plugin: 'deep-projects' });
  assert.equal(res.code, 403);
  assert.equal(res.headers['x-dshpw-reason'], 'plugin-not-allowed');
  const b = JSON.parse(res.body);
  assert.equal(b.ok, false);
  assert.equal(b.error.code, 'plugin-not-allowed');
  assert.match(b.error.message, /deep-projects.*allowlist/);
});

test('deny: browser navigation gets HTML page', () => {
  const res = fakeRes();
  deny({ headers: { accept: 'text/html' }, url: '/p', originalUrl: '/p' } as any, res, 'en', 'gw.folderDenied');
  assert.equal(res.ctype, 'html');
  assert.equal(res.headers['x-dshpw-reason'], 'folder-not-allowed');
  assert.match(res.body, /Ask the owner|owner to allow/);
});

test('fail: upstream message carries reason code', () => {
  const res = fakeRes();
  fail({ headers: { accept: 'application/json' }, url: '/api/a', originalUrl: '/api/a' } as any, res, 502, 'upstream-down', 'x');
  assert.equal(res.headers['x-dshpw-reason'], 'upstream-down');
  assert.equal(JSON.parse(res.body).error.message, 'x');
});

test('wsReject: reason header and one-line body', () => {
  const s = new PassThrough();
  let out = '';
  s.on('data', (d) => { out += d; });
  wsReject(s, 403, 'permission-off', 'SSH is off.');
  assert.match(out, /^HTTP\/1\.1 403 Forbidden\r\nx-dshpw-reason: permission-off\r\n/);
  assert.ok(out.endsWith('\r\n\r\nSSH is off.\n'));
});
