import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifySubuserPath, setSubuserPluginAllowlist } from '../src/permissions.js';

const opts = { endpointRules: [], transport: 'http' as const };

test('default: plugin routes stay open to sub-users (upstream behaviour)', () => {
  setSubuserPluginAllowlist(undefined);
  assert.equal(classifySubuserPath('/api/deep-projects/list', opts), 'third-party');
});

test('allowlist "none": every plugin surface is owner-only, official and platform stay', () => {
  setSubuserPluginAllowlist('none');
  assert.equal(classifySubuserPath('/api/deep-projects/list', opts), 'owner-only');
  assert.equal(classifySubuserPath('/cognitex/window', opts), 'owner-only');
  assert.equal(classifySubuserPath('/api/dsh-passwords/me', opts), 'platform');
  assert.equal(classifySubuserPath('/plugins/dsh-vitals/data', opts), 'owner-only');
  assert.equal(classifySubuserPath('/plugins/dsh-vitals', opts), 'official');
  assert.equal(classifySubuserPath('/plugins/', opts), 'official'); // combined bundles: path is /plugins/, bundle list is in the query
  assert.equal(classifySubuserPath('/plugins/??@deepseek-ai/dsh-api-gateway/client.js,dsh-vitals/client.js', opts), 'official');
  setSubuserPluginAllowlist('deep-projects');
  assert.notEqual(classifySubuserPath('/api/deep-projects/list', opts), 'owner-only');
  assert.equal(classifySubuserPath('/api/other/x', opts), 'owner-only');
  setSubuserPluginAllowlist(undefined);
});
