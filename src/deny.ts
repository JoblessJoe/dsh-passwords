// Gateway refusals: one place that sets the status, the `x-dshpw-reason` header,
// a rate-limited log line, and a JSON body (API clients) or HTML page (browsers).
// Never logs bodies/cookies; messages never carry paths or other users' data.
import type { Request, Response } from 'express';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import { t, type Lang } from './i18n.js';

/** i18n key → machine reason code. */
const KEY_REASON: Record<string, string> = {
  'gw.banned': 'banned',
  'gw.adminOnly': 'owner-only',
  'gw.pluginNotAllowed': 'plugin-not-allowed',
  'gw.noSsh': 'permission-off',
  'gw.noUpload': 'permission-off',
  'gw.noGit': 'permission-off',
  'gw.workspaceDenied': 'permission-off',
  'gw.timeLimit': 'time-limit',
  'gw.tokenLimit': 'token-limit',
  'gw.folderDenied': 'folder-not-allowed',
  'gw.bodyTooLarge': 'body-too-large',
  'gw.sandboxDenied': 'sandbox-level',
  'gw.crossOrigin': 'cross-origin',
  'gw.notSignedIn': 'not-signed-in',
};

const loggedAt = new Map<string, number>();

/** One warn line per (user, reason, path) per minute. */
export function logDenied(userId: number | null | undefined, reason: string, target: string): void {
  const p = target.split('?')[0].slice(0, 120);
  const key = `${userId ?? '-'}:${reason}:${p}`;
  const now = Date.now();
  if ((loggedAt.get(key) ?? 0) + 60_000 > now) return;
  loggedAt.set(key, now);
  if (loggedAt.size > 500) loggedAt.clear();
  console.warn(`[dsh-passwords] request denied: user=${userId ?? 'unknown'} reason=${reason} path=${p}`);
}

/** API/RPC callers (JSON accept or /api/ path) get JSON; browser navigation gets HTML. */
export function wantsJson(req: Pick<IncomingMessage, 'headers' | 'url'>): boolean {
  const accept = String(req.headers.accept ?? '');
  if (accept.includes('application/json')) return true;
  if (accept.includes('text/html')) return false;
  return (req.url ?? '').startsWith('/api/');
}

export function makeDeny(page: (lang: Lang, message: string) => string) {
  /** Send a refusal with an explicit message. */
  function fail(req: Request, res: Response, status: number, reason: string, message: string): void {
    const uid = (req as { dshpwUser?: number }).dshpwUser;
    logDenied(uid, reason, req.originalUrl ?? req.url ?? '');
    res.setHeader('x-dshpw-reason', reason);
    if (wantsJson(req)) {
      res.status(status).type('application/json').send(JSON.stringify({ ok: false, error: { code: reason, message } }));
    } else {
      res.status(status).type('text/plain').send(message);
    }
  }
  /** Send a refusal using an i18n key (HTML page for browsers). */
  function deny(req: Request, res: Response, lang: Lang, key: string, status = 403, params?: Record<string, string>): void {
    const reason = KEY_REASON[key] ?? 'denied';
    const message = t(lang, key, params);
    if (wantsJson(req)) return fail(req, res, status, reason, message);
    const uid = (req as { dshpwUser?: number }).dshpwUser;
    logDenied(uid, reason, req.originalUrl ?? req.url ?? '');
    res.setHeader('x-dshpw-reason', reason);
    res.status(status).type('html').send(page(lang, message));
  }
  return { deny, fail };
}

/** Reject a websocket upgrade with a reason header and a one-line body. */
export function wsReject(socket: Duplex, status: number, reason: string, message: string, userId?: number | null, path?: string): void {
  if (path !== undefined) logDenied(userId, reason, path);
  const text = { 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found' }[status] ?? 'Error';
  const body = `${message}\n`;
  socket.end(
    `HTTP/1.1 ${status} ${text}\r\nx-dshpw-reason: ${reason}\r\nContent-Type: text/plain; charset=utf-8\r\n` +
    `Content-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
  );
}
