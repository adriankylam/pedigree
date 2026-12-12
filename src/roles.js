// People and roles.
//   viewer    browses; living people show as "Private"
//   member    also sees living relatives (within their step limit) and can comment
//   editor    can suggest changes (a reviewer approves them, unless the editor is trusted)
//   reviewer  sees everything except "confidential", approves or rejects changes
//   manager   everything: people, settings, import and export
// The owner (ALLOWED_EMAIL) and anyone marked admin manage every tree and can make new ones.

import { verifyAccess, signinReason, reasonCode } from './lib/access.js';

export const ROLES = ['viewer', 'member', 'editor', 'reviewer', 'manager'];
export const rank = (role) => ROLES.indexOf(role);
export const ROLE_LABELS = { viewer: 'Viewer', member: 'Family member', editor: 'Editor', reviewer: 'Reviewer', manager: 'Manager' };

const SEEN_EVERY = 3600e3;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const cleanEmail = (e) => String(e || '').trim().toLowerCase();
export const validEmail = (e) => EMAIL_RE.test(e) && e.length <= 200;

// The kit's verifyAccess admits one email (ALLOWED_EMAIL). This app admits many, so the token
// is checked (signature, audience, issuer, expiry) against the email it claims, and the email is
// then looked up in the users table. The owner is always let in.
function claimedEmail(request) {
  const token = request.headers.get('Cf-Access-Jwt-Assertion') || '';
  const part = token.split('.')[1];
  if (!part) return '';
  try {
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(part.length / 4) * 4, '=');
    const claims = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
    return cleanEmail(claims.email);
  } catch { return ''; }
}

// -> { email } | { service: true } | { fail: code, message }
export async function signedIn(request, env, opts) {
  if (!env.ACCESS_TEAM || !env.ACCESS_AUD || !env.ALLOWED_EMAIL) return { fail: 'not_set_up', message: 'The pedigree Worker is missing ACCESS_TEAM, ACCESS_AUD or ALLOWED_EMAIL' };
  const claimed = claimedEmail(request);
  const who = await verifyAccess(request, claimed ? { ...env, ALLOWED_EMAIL: claimed } : env, opts);
  if (who === 'service') return { service: true };
  if (who) return { email: cleanEmail(who) };
  const code = reasonCode(signinReason(request, claimed ? { ...env, ALLOWED_EMAIL: claimed } : env));
  if (code === 'no_token') return { fail: 'signin', message: 'Sign in through Cloudflare Access first' };
  return { fail: 'token_rejected', message: `Access signed you in, but the token was refused (${code})` };
}

export const isOwner = (env, email) => cleanEmail(env.ALLOWED_EMAIL) === email || (env.DEV_EMAIL && cleanEmail(env.DEV_EMAIL) === email && !env.ACCESS_AUD);

// The person behind an email: { email, name, admin, prefs } or null (not invited, or paused).
export async function loadUser(env, email, ctx, now = Date.now()) {
  const owner = isOwner(env, email);
  let row = await env.DB.prepare('SELECT email, name, admin, paused, prefs, last_seen FROM users WHERE email = ?').bind(email).first();
  if (!row && owner) {
    await env.DB.prepare('INSERT OR IGNORE INTO users (email, name, admin, created_at, last_seen) VALUES (?, ?, 1, ?, ?)').bind(email, '', now, now).run();
    row = { email, name: '', admin: 1, paused: 0, prefs: '{}', last_seen: now };
  }
  if (!row) return null;
  if (row.paused && !owner) return null;
  if (!row.last_seen || now - row.last_seen > SEEN_EVERY) {
    const seen = env.DB.prepare('UPDATE users SET last_seen = ? WHERE email = ?').bind(now, email).run();
    if (ctx && ctx.waitUntil) ctx.waitUntil(seen); else await seen;
  }
  let prefs = {};
  try { prefs = JSON.parse(row.prefs || '{}'); } catch { prefs = {}; }
  return { email, name: row.name, admin: !!row.admin || owner, owner, prefs };
}

// The user's membership of one tree (admins manage every tree). null = no access.
export async function membership(env, user, tree) {
  const row = await env.DB.prepare('SELECT role, person, steps, trusted FROM members WHERE tree = ? AND email = ?').bind(tree, user.email).first();
  if (user.admin) return { role: 'manager', person: row ? row.person : null, steps: 0, trusted: 1 };
  if (!row || !ROLES.includes(row.role)) return null;
  return { role: row.role, person: row.person || null, steps: Number(row.steps) || 0, trusted: row.trusted ? 1 : 0 };
}
