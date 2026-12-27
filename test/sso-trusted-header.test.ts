import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadSsoConfig } from '../src/sso/index.js';

test('SSO config: per-user root and sandbox default', () => {
  const c = loadSsoConfig({ MCP_SSO_PROVIDER: 'trusted-header', MCP_SSO_USER_ROOT: '/srv/users' })!;
  assert.equal(c.userRoot, '/srv/users');
  assert.equal(c.userSandbox, 'workspace-write');
});
