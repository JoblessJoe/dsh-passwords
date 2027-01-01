import assert from 'node:assert/strict';
import test from 'node:test';
import { withEntryUrlFallback } from '../src/plugin.js';

function fakeCtx() {
  let listener: ((base: string, entries: Array<{ label: string; url: string }>) => void) | undefined;
  return {
    ctx: { on: (_event: string, fn: typeof listener) => { listener = fn; } } as never,
    announce: (url: string) => listener?.('http://127.0.0.1:3080/', [{ label: 'dsh web', url }]),
  };
}

test('keeps a native authenticatedUrl untouched', () => {
  const native = { authenticatedUrl: () => 'x' };
  assert.equal(withEntryUrlFallback(fakeCtx().ctx, native), native);
});

test('rebuilds the launch URL from the announced entry (dsh 0.4+)', () => {
  const { ctx, announce } = fakeCtx();
  const conn = withEntryUrlFallback(ctx, undefined) as { authenticatedUrl(b: string): string };
  assert.throws(() => conn.authenticatedUrl('http://127.0.0.1:3080/'));
  announce('http://127.0.0.1:3080/?token=abc');
  assert.equal(conn.authenticatedUrl('http://127.0.0.1:3080/'), 'http://127.0.0.1:3080/?token=abc');
});
