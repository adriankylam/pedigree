// The iPhone app signs in with a per-device token instead of Cloudflare Access. A token is made
// in Settings on the web (behind Access), shown once as a QR code, and only its SHA-256 hash is
// stored. The app sends it as "Authorization: Bearer pg1_..." to /api/app/v1/*, which the Worker
// maps to the same /api/v1 routes as that person. Checking a token reads one indexed row.

import { json, error } from './lib/http.js';

export const MAX_DEVICES = 10; // per person
const TOKEN_RE = /^pg1_[A-Za-z0-9]{40}$/;
const SEEN_EVERY = 3600e3;

export async function hashToken(token) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const ABC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
function random62(n) {
  let out = '';
  while (out.length < n) {
    for (const b of crypto.getRandomValues(new Uint8Array(n * 2))) if (b < 248 && out.length < n) out += ABC[b % 62];
  }
  return out;
}

// The device row (with its owner's email) for a valid bearer token, or null.
export async function deviceFromRequest(request, env, ctx, now = Date.now()) {
  const m = /^Bearer\s+(\S+)$/i.exec(request.headers.get('authorization') || '');
  if (!m || !TOKEN_RE.test(m[1])) return null;
  const row = await env.DB.prepare('SELECT id, email, name, last_used_at FROM devices WHERE hash = ?').bind(await hashToken(m[1])).first();
  if (!row) return null;
  if (!row.last_used_at || now - row.last_used_at > SEEN_EVERY) {
    const seen = env.DB.prepare('UPDATE devices SET last_used_at = ? WHERE id = ?').bind(now, row.id).run();
    if (ctx && ctx.waitUntil) ctx.waitUntil(seen); else await seen;
  }
  return row;
}

export const deviceRoutes = {
  'GET /api/v1/devices': async (req, env, ctx) => {
    const { results } = await env.DB.prepare(`SELECT id, name, created_at, last_used_at FROM devices WHERE email = ? ORDER BY created_at DESC LIMIT ${MAX_DEVICES}`).bind(ctx.user.email).all();
    return json({ devices: results });
  },
  'POST /api/v1/devices': async (req, env, ctx) => {
    if (ctx.device) return error(403, 'web_only', 'Link new devices from the website');
    let body = {};
    try { body = await req.json(); } catch { /* empty body is fine */ }
    const name = String(body.name || 'iPhone').trim().slice(0, 60) || 'iPhone';
    const { results } = await env.DB.prepare(`SELECT id FROM devices WHERE email = ? LIMIT ${MAX_DEVICES + 1}`).bind(ctx.user.email).all();
    if (results.length >= MAX_DEVICES) return error(409, 'too_many_devices', `You can link up to ${MAX_DEVICES} devices. Remove one first.`);
    const token = `pg1_${random62(40)}`;
    const device = { id: random62(16), name, created_at: Date.now(), last_used_at: null };
    await env.DB.prepare('INSERT INTO devices (id, email, name, hash, created_at) VALUES (?, ?, ?, ?, ?)')
      .bind(device.id, ctx.user.email, device.name, await hashToken(token), device.created_at).run();
    const server = new URL(req.url).origin;
    const pair = `pedigree://pair?server=${encodeURIComponent(server)}&token=${token}&name=${encodeURIComponent(name)}`;
    return json({ device, token, pair }, { status: 201 });
  },
  'DELETE /api/v1/devices/:id': async (req, env, ctx, { id }) => {
    const r = await env.DB.prepare('DELETE FROM devices WHERE id = ? AND email = ?').bind(id, ctx.user.email).run();
    if (!r.meta || !r.meta.changes) return error(404, 'not_found', 'No such device');
    return json({ ok: true });
  },
};
