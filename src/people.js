// Who is in a tree (managers), everyone who can sign in (the owner), and comments.
//
// Signing in is Cloudflare Access with a one-time email code. If CF_API_TOKEN, CF_ACCOUNT_ID
// and ACCESS_GROUP_ID are set, inviting or removing someone also updates the Access group the
// app's policy uses, so nobody has to edit Access by hand. Without them, add each email to the
// Access policy yourself (the app tells you so).

import { json, error } from './lib/http.js';
import { ROLES, cleanEmail, validEmail, isOwner } from './roles.js';
import { can, visibility, treeSettings } from './privacy.js';
import { getGraph } from './graph.js';
import { notify } from './inbox.js';
import { userNames, admins } from './changes.js';

const clean = (s, n) => String(s ?? '').trim().slice(0, n);
async function body(req) { try { return await req.json(); } catch { return {}; } }

export async function syncAccessGroup(env, fetchFn = fetch) {
  if (!env.CF_API_TOKEN || !env.CF_ACCOUNT_ID || !env.ACCESS_GROUP_ID) return { synced: false, reason: 'not_set_up' };
  const { results } = await env.DB.prepare('SELECT email FROM users WHERE paused = 0 LIMIT 1000').all();
  const emails = [...new Set([...results.map((r) => r.email), cleanEmail(env.ALLOWED_EMAIL)].filter(Boolean))];
  const base = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(env.CF_ACCOUNT_ID)}/access/groups/${encodeURIComponent(env.ACCESS_GROUP_ID)}`;
  const headers = { authorization: `Bearer ${env.CF_API_TOKEN}`, 'content-type': 'application/json' };
  try {
    const cur = await fetchFn(base, { headers });
    const data = await cur.json();
    if (!cur.ok || !data.success) return { synced: false, reason: 'read_failed', status: cur.status };
    const res = await fetchFn(base, { method: 'PUT', headers, body: JSON.stringify({ name: data.result.name, include: emails.map((email) => ({ email: { email } })) }) });
    const out = await res.json().catch(() => ({}));
    return res.ok && out.success ? { synced: true, count: emails.length } : { synced: false, reason: 'write_failed', status: res.status };
  } catch (err) {
    return { synced: false, reason: 'network', message: String(err && err.message || err).slice(0, 200) };
  }
}

async function memberList(env, tree) {
  const { results } = await env.DB.prepare(`SELECT m.email, m.role, m.person, m.steps, m.trusted, m.added_at, u.name, u.last_seen, u.paused
    FROM members m LEFT JOIN users u ON u.email = m.email WHERE m.tree = ? ORDER BY m.added_at LIMIT 500`).bind(tree).all();
  return results.map((r) => ({ email: r.email, name: r.name || '', role: r.role, person: r.person, steps: r.steps, trusted: !!r.trusted, addedAt: r.added_at, lastSeen: r.last_seen, paused: !!r.paused }));
}

function readMember(b, { partial = false } = {}) {
  const out = {};
  if (!partial || b.role !== undefined) {
    if (!ROLES.includes(b.role)) return { fail: `Role must be one of: ${ROLES.join(', ')}` };
    out.role = b.role;
  }
  if (!partial || b.person !== undefined) out.person = clean(b.person, 32) || null;
  if (!partial || b.steps !== undefined) { const s = Number(b.steps) || 0; out.steps = Math.max(0, Math.min(20, Math.round(s))); }
  if (!partial || b.trusted !== undefined) out.trusted = b.trusted ? 1 : 0;
  return out;
}

export const peopleRoutes = {
  // ---------- Members of one tree (managers) ----------
  'GET /api/v1/trees/:t/members': async (req, env, ctx) => {
    if (!can(ctx.member, 'manage')) return error(403, 'not_manager', 'Only managers can see who is in the tree');
    return json({ members: await memberList(env, ctx.tree.id), accessSync: !!(env.CF_API_TOKEN && env.CF_ACCOUNT_ID && env.ACCESS_GROUP_ID) });
  },

  // Invite someone (or change an existing member): { email, name, role, person, steps, trusted }
  'POST /api/v1/trees/:t/members': async (req, env, ctx) => {
    if (!can(ctx.member, 'manage')) return error(403, 'not_manager', 'Only managers can invite people');
    const b = await body(req);
    const email = cleanEmail(b.email);
    if (!validEmail(email)) return error(400, 'bad_email', 'That doesn\'t look like an email address');
    const m = readMember(b);
    if (m.fail) return error(400, 'bad_request', m.fail);
    const now = Date.now();
    const { results: count } = await env.DB.prepare('SELECT email FROM users LIMIT 1001').all();
    const known = count.some((r) => r.email === email);
    if (!known && count.length >= 1000) return error(409, 'too_many', 'Up to 1,000 people');
    await env.DB.batch([
      env.DB.prepare('INSERT INTO users (email, name, created_at) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET name = CASE WHEN users.name = \'\' THEN excluded.name ELSE users.name END').bind(email, clean(b.name, 80), now),
      env.DB.prepare(`INSERT INTO members (tree, email, role, person, steps, trusted, added_by, added_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(tree, email) DO UPDATE SET role = excluded.role, person = excluded.person, steps = excluded.steps, trusted = excluded.trusted`)
        .bind(ctx.tree.id, email, m.role, m.person, m.steps, m.trusted, ctx.user.email, now),
    ]);
    const access = known ? { synced: true, unchanged: true } : await syncAccessGroup(env);
    if (!known) notify(env, ctx, [ctx.user.email], { tree: ctx.tree.id, kind: 'member', text: `${email} can now sign in to ${ctx.tree.name}`, url: `/#/t/${ctx.tree.id}/people` });
    return json({ ok: true, access }, { status: known ? 200 : 201 });
  },

  'PATCH /api/v1/trees/:t/members/:email': async (req, env, ctx, p) => {
    if (!can(ctx.member, 'manage')) return error(403, 'not_manager', 'Only managers can change roles');
    const b = await body(req);
    const m = readMember(b, { partial: true });
    if (m.fail) return error(400, 'bad_request', m.fail);
    const email = cleanEmail(p.email);
    const cur = await env.DB.prepare('SELECT * FROM members WHERE tree = ? AND email = ?').bind(ctx.tree.id, email).first();
    if (!cur) return error(404, 'not_found', 'That person isn\'t in this tree');
    const next = { ...cur, ...m };
    await env.DB.prepare('UPDATE members SET role = ?, person = ?, steps = ?, trusted = ? WHERE tree = ? AND email = ?')
      .bind(next.role, next.person, next.steps, next.trusted, ctx.tree.id, email).run();
    if (b.name !== undefined) await env.DB.prepare('UPDATE users SET name = ? WHERE email = ?').bind(clean(b.name, 80), email).run();
    return json({ ok: true });
  },

  'DELETE /api/v1/trees/:t/members/:email': async (req, env, ctx, p) => {
    if (!can(ctx.member, 'manage')) return error(403, 'not_manager', 'Only managers can remove people');
    const email = cleanEmail(p.email);
    if (isOwner(env, email)) return error(400, 'owner', 'The owner can\'t be removed');
    await env.DB.prepare('DELETE FROM members WHERE tree = ? AND email = ?').bind(ctx.tree.id, email).run();
    // Someone in no tree at all can't sign in any more.
    const other = await env.DB.prepare('SELECT 1 AS x FROM members WHERE email = ? LIMIT 1').bind(email).first();
    let access = { synced: true, unchanged: true };
    if (!other) {
      await removeUser(env, email);
      access = await syncAccessGroup(env);
    }
    return json({ ok: true, access });
  },

  // ---------- Everyone who can sign in (the owner and admins) ----------
  'GET /api/v1/users': async (req, env, ctx) => {
    if (!ctx.user.admin) return error(403, 'not_admin', 'Only the owner can see everyone');
    const { results } = await env.DB.prepare('SELECT email, name, admin, paused, created_at, last_seen FROM users ORDER BY email LIMIT 1000').all();
    const { results: ms } = await env.DB.prepare('SELECT m.email, m.tree, m.role, t.name FROM members m JOIN trees t ON t.id = m.tree LIMIT 5000').all();
    return json({ users: results.map((u) => ({ email: u.email, name: u.name, admin: !!u.admin || isOwner(env, u.email), owner: isOwner(env, u.email), paused: !!u.paused, created: u.created_at, lastSeen: u.last_seen,
      trees: ms.filter((m) => m.email === u.email).map((m) => ({ id: m.tree, name: m.name, role: m.role })) })),
    accessSync: !!(env.CF_API_TOKEN && env.CF_ACCOUNT_ID && env.ACCESS_GROUP_ID) });
  },

  'PATCH /api/v1/users/:email': async (req, env, ctx, p) => {
    if (!ctx.user.admin) return error(403, 'not_admin', 'Only the owner can change that');
    const email = cleanEmail(p.email);
    const b = await body(req);
    const cur = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
    if (!cur) return error(404, 'not_found', 'No such person');
    if (isOwner(env, email) && (b.paused || b.admin === false)) return error(400, 'owner', 'The owner can\'t be paused');
    const paused = b.paused !== undefined ? (b.paused ? 1 : 0) : cur.paused;
    const admin = b.admin !== undefined && ctx.user.owner ? (b.admin ? 1 : 0) : cur.admin;
    const name = b.name !== undefined ? clean(b.name, 80) : cur.name;
    await env.DB.prepare('UPDATE users SET paused = ?, admin = ?, name = ? WHERE email = ?').bind(paused, admin, name, email).run();
    const access = paused !== cur.paused ? await syncAccessGroup(env) : { synced: true, unchanged: true };
    return json({ ok: true, access });
  },

  'DELETE /api/v1/users/:email': async (req, env, ctx, p) => {
    if (!ctx.user.admin) return error(403, 'not_admin', 'Only the owner can remove people');
    const email = cleanEmail(p.email);
    if (isOwner(env, email)) return error(400, 'owner', 'The owner can\'t be removed');
    await env.DB.prepare('DELETE FROM members WHERE email = ?').bind(email).run();
    await removeUser(env, email);
    return json({ ok: true, access: await syncAccessGroup(env) });
  },

  'POST /api/v1/users/sync-access': async (req, env, ctx) => {
    if (!ctx.user.admin) return error(403, 'not_admin', 'Only the owner can do that');
    return json(await syncAccessGroup(env));
  },

  // ---------- Comments ----------
  'GET /api/v1/trees/:t/comments': async (req, env, ctx, p, url) => {
    const xref = url.searchParams.get('xref');
    const before = Number(url.searchParams.get('before')) || 9e15;
    const g = await getGraph(env, ctx.tree.id, ctx.tree.rev, ctx);
    const v = visibility(g, ctx.member, treeSettings(ctx.tree.settings));
    let rows;
    if (xref) {
      if (v.vis(xref) !== 'full') return json({ comments: [] });
      ({ results: rows } = await env.DB.prepare('SELECT * FROM comments WHERE tree = ? AND xref = ? AND deleted = 0 ORDER BY id LIMIT 200').bind(ctx.tree.id, xref).all());
    } else {
      ({ results: rows } = await env.DB.prepare('SELECT * FROM comments WHERE tree = ? AND id < ? AND deleted = 0 ORDER BY id DESC LIMIT 50').bind(ctx.tree.id, before).all());
      rows = rows.filter((r) => v.vis(r.xref) === 'full');
    }
    const names = await userNames(env, rows.map((r) => r.author));
    return json({ comments: rows.map((r) => ({ id: r.id, xref: r.xref, author: r.author, authorName: names[r.author] || '', body: r.body, at: r.at, edited: r.edited_at, mine: r.author === ctx.user.email })) });
  },

  'POST /api/v1/trees/:t/comments': async (req, env, ctx) => {
    if (!can(ctx.member, 'comment')) return error(403, 'read_only', 'Your role can\'t comment');
    const b = await body(req);
    const xref = clean(b.xref, 32);
    const text = clean(b.body, 5000);
    if (!xref || !text) return error(400, 'bad_request', 'Write something first');
    const g = await getGraph(env, ctx.tree.id, ctx.tree.rev, ctx);
    const v = visibility(g, ctx.member, treeSettings(ctx.tree.settings));
    if (v.vis(xref) !== 'full') return error(404, 'not_found', 'That record doesn\'t exist');
    const now = Date.now();
    const r = await env.DB.prepare('INSERT INTO comments (tree, xref, author, body, at) VALUES (?, ?, ?, ?, ?) RETURNING id').bind(ctx.tree.id, xref, ctx.user.email, text, now).first();
    // Tell everyone else in the conversation, and whoever this person is linked to.
    const { results: before } = await env.DB.prepare('SELECT DISTINCT author FROM comments WHERE tree = ? AND xref = ? AND deleted = 0 LIMIT 50').bind(ctx.tree.id, xref).all();
    const { results: linked } = await env.DB.prepare('SELECT email FROM members WHERE tree = ? AND person = ? LIMIT 10').bind(ctx.tree.id, xref).all();
    const { results: managers } = await env.DB.prepare("SELECT email FROM members WHERE tree = ? AND role = 'manager' LIMIT 20").bind(ctx.tree.id).all();
    // Only people who can see the record hear about it.
    const to = [...before.map((x) => x.author), ...linked.map((x) => x.email), ...managers.map((x) => x.email), ...await admins(env)];
    const allowed = [];
    for (const email of new Set(to)) {
      const m = await env.DB.prepare('SELECT role, person, steps FROM members WHERE tree = ? AND email = ?').bind(ctx.tree.id, email).first();
      const u = await env.DB.prepare('SELECT admin FROM users WHERE email = ?').bind(email).first();
      const mem = u && (u.admin || isOwner(env, email)) ? { role: 'manager', steps: 0 } : m;
      if (mem && visibility(g, mem, treeSettings(ctx.tree.settings)).vis(xref) === 'full') allowed.push(email);
    }
    const title = (await env.DB.prepare('SELECT title FROM records WHERE tree = ? AND xref = ?').bind(ctx.tree.id, xref).first() || {}).title || xref;
    notify(env, ctx, allowed, { tree: ctx.tree.id, kind: 'comment', xref, ref: r.id, text: `${ctx.user.name || ctx.user.email} on ${title}: ${text.slice(0, 140)}`, url: `/#/t/${ctx.tree.id}/x/${xref}` }, { except: ctx.user.email });
    return json({ id: r.id }, { status: 201 });
  },

  'PATCH /api/v1/trees/:t/comments/:id': async (req, env, ctx, p) => {
    const b = await body(req);
    const c = await env.DB.prepare('SELECT * FROM comments WHERE id = ? AND tree = ?').bind(Number(p.id), ctx.tree.id).first();
    if (!c || c.deleted) return error(404, 'not_found', 'No such comment');
    if (c.author !== ctx.user.email) return error(403, 'not_yours', 'You can only edit your own comments');
    const text = clean(b.body, 5000);
    if (!text) return error(400, 'bad_request', 'Write something first');
    await env.DB.prepare('UPDATE comments SET body = ?, edited_at = ? WHERE id = ?').bind(text, Date.now(), c.id).run();
    return json({ ok: true });
  },

  'DELETE /api/v1/trees/:t/comments/:id': async (req, env, ctx, p) => {
    const c = await env.DB.prepare('SELECT * FROM comments WHERE id = ? AND tree = ?').bind(Number(p.id), ctx.tree.id).first();
    if (!c || c.deleted) return error(404, 'not_found', 'No such comment');
    if (c.author !== ctx.user.email && !can(ctx.member, 'manage')) return error(403, 'not_yours', 'You can only delete your own comments');
    await env.DB.prepare('UPDATE comments SET deleted = 1 WHERE id = ?').bind(c.id).run();
    return json({ ok: true });
  },
};

async function removeUser(env, email) {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM users WHERE email = ?').bind(email),
    env.DB.prepare('DELETE FROM devices WHERE email = ?').bind(email),
    env.DB.prepare('DELETE FROM push_subs WHERE email = ?').bind(email),
    env.DB.prepare('DELETE FROM notes_in WHERE email = ?').bind(email),
  ]);
}
