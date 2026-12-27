import { test } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';

import { AuthService } from '../src/auth.js';
import { Database } from '../src/db.js';
import { createFieldCrypto } from '../src/encrypt.js';
import type { PlatformConfig } from '../src/config.js';

function setup() {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'dshpw-sso-'));
  const dbPath = path.join(dir, 'p.db');
  const db = new Database(dbPath, createFieldCrypto('k', 'k'));
  db.init();
  const config: PlatformConfig = {
    setupKey: 'k', dbPath, dbEncKey: 'k',
    gateway: { host: '127.0.0.1', port: 0, upstream: 'http://127.0.0.1:1', tls: null, redirectPort: null, publicHost: '', domain: 'localhost', autoTls: false, acmeEmail: '', acmeStaging: false },
    jwtSecret: 's', internalSecret: 'i', patch: { dshRoot: '', restartService: '' }, endpointRules: [],
  };
  return { dir, db, auth: new AuthService(config, db) };
}

test('SSO: first admin-group user is owner, later users are jailed sub-users', async () => {
  const { dir, db, auth } = setup();
  try {
    const opts = { adminGroup: 'admins', allowedGroup: '', userRoot: path.join(dir, 'users'), userSandbox: 'workspace-write' };
    const owner = await auth.ssoLogin({ username: 'jo', groups: ['admins'] }, opts);
    assert.ok(owner?.token);
    assert.equal(db.getUserByUsername('jo')?.role, 'admin');

    const sub = await auth.ssoLogin({ username: 'bro', groups: ['dsh', 'admins'] }, opts);
    assert.ok(sub?.token);
    const row = db.getUserByUsername('bro')!;
    assert.equal(row.role, 'user'); // only the very first user can become owner
    const home = path.join(dir, 'users', 'bro');
    assert.ok(existsSync(home));
    const perms = db.getPermissions(row.id)!;
    assert.deepEqual(perms.allowed_folders, [home]);
    assert.equal(perms.sandbox_mode, 'workspace-write');
    assert.equal(perms.allow_ssh, false);
    assert.equal(perms.allow_workspace_create, true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('SSO: bad names, wrong group and banned users get no session', async () => {
  const { dir, db, auth } = setup();
  try {
    const opts = { adminGroup: 'admins', allowedGroup: 'dsh', userRoot: path.join(dir, 'users') };
    for (const bad of ['..', '.', 'a/b', '', 'x'.repeat(65), 'a b']) {
      assert.equal(await auth.ssoLogin({ username: bad, groups: ['dsh'] }, opts), null, `rejects ${JSON.stringify(bad)}`);
    }
    assert.equal(await auth.ssoLogin({ username: 'eve', groups: ['other'] }, opts), null);
    assert.ok(await auth.ssoLogin({ username: 'eve', groups: ['dsh'] }, opts));
    const id = db.getUserByUsername('eve')!.id;
    const p = db.getPermissions(id)!;
    db.setPermissions(id, { ...{ allowedFolders: p.allowed_folders, hourlyTokenLimit: null, dailyMinutesLimit: null, allowUpload: false, allowGitDownload: false, allowWorkspaceCreate: false }, banned: true, sandboxMode: null });
    assert.equal(await auth.ssoLogin({ username: 'eve', groups: ['dsh'] }, opts), null);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
