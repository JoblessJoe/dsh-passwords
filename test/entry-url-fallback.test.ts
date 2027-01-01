import assert from 'node:assert/strict';
import test from 'node:test';
import { withEntryUrlFallback } from '../src/plugin.js';

type Entry = { label: string; url: string };

function fakeCtx() {
  let listener: ((base: string, entries: Entry[]) => void) | undefined;
  return {
    ctx: { on: (_event: string, fn: typeof listener) => { listener = fn; } } as never,
    /** Emit like dsh: our listener runs first, the token package pushes its entry afterwards. */
    emit: (url: string) => {
      const entries: Entry[] = [];
      listener?.('http://127.0.0.1:3080/', entries);
      entries.push({ label: 'dsh web', url });
    },
  };
}

test('keeps a native authenticatedUrl untouched', () => {
  const native = { authenticatedUrl: () => 'x' };
  assert.equal(withEntryUrlFallback(fakeCtx().ctx, native), native);
});

test('rebuilds the launch URL from the announced entry (dsh 0.4+), even when added after our listener', () => {
  const { ctx, emit } = fakeCtx();
  const conn = withEntryUrlFallback(ctx, undefined) as { authenticatedUrl(b: string): string };
  assert.throws(() => conn.authenticatedUrl('http://127.0.0.1:3080/'));
  emit('http://127.0.0.1:3080/?token=abc');
  assert.equal(conn.authenticatedUrl('http://127.0.0.1:3080/'), 'http://127.0.0.1:3080/?token=abc');
});
