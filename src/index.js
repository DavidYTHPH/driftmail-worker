import { hashPassword, verifyPassword, signToken, verifyToken } from './auth.js';
import { parseAndStore } from './mail.js';

const USERNAME_RE = /^[a-z0-9](?:[a-z0-9._-]{1,30}[a-z0-9])$/;

function allowedDomains(env) {
  return (env.ALLOWED_DOMAINS || '').split(',').map((d) => d.trim().toLowerCase()).filter(Boolean);
}

function cors(origin) {
  return {
    'Access-Control-Allow-Origin': origin || '*',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400',
  };
}

function json(data, init = {}, origin) {
  return new Response(data === null ? null : JSON.stringify(data), {
    ...init,
    headers: { 'Content-Type': 'application/json', ...cors(origin), ...(init.headers || {}) },
  });
}

function err(status, detail, origin) {
  return json({ detail }, { status }, origin);
}

function snippet(text, html) {
  const source = (text || '').trim() || (html || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  return source.length > 140 ? `${source.slice(0, 140)}…` : source;
}

async function requireAuth(request, env) {
  const header = request.headers.get('Authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) throw new ApiError(401, 'Missing token');
  let payload;
  try {
    payload = await verifyToken(token, env.JWT_SECRET);
  } catch {
    throw new ApiError(401, 'Invalid or expired session');
  }
  const inbox = await env.DB.prepare(
    `SELECT inboxes.id as inbox_id, inboxes.address as address, inboxes.created_at as created_at, users.username as username
     FROM inboxes JOIN users ON users.id = inboxes.user_id WHERE users.id = ?`
  ).bind(payload.sub).first();
  if (!inbox) throw new ApiError(401, 'Account no longer exists');
  return { userId: payload.sub, inboxId: inbox.inbox_id, address: inbox.address, createdAt: inbox.created_at, username: inbox.username };
}

class ApiError extends Error {
  constructor(status, detail) { super(detail); this.status = status; }
}

async function handleSignup(request, env, origin) {
  const body = await request.json().catch(() => ({}));
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  const domain = String(body.domain || '').trim().toLowerCase();
  const domains = allowedDomains(env);

  if (!USERNAME_RE.test(username)) return err(400, 'Use 3–32 letters, numbers, dots, dashes or underscores.', origin);
  if (password.length < 8) return err(400, 'Password needs to be at least 8 characters.', origin);
  if (!domains.includes(domain)) return err(400, 'Pick one of the available domains.', origin);

  const address = `${username}@${domain}`;
  const existing = await env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(username).first();
  if (existing) return err(409, 'That address is already taken.', origin);

  const { hash, salt } = await hashPassword(password);
  const now = Date.now();
  const userResult = await env.DB.prepare(
    'INSERT INTO users (username, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?)'
  ).bind(username, hash, salt, now).run();
  const userId = userResult.meta.last_row_id;
  await env.DB.prepare(
    'INSERT INTO inboxes (user_id, address, created_at) VALUES (?, ?, ?)'
  ).bind(userId, address, now).run();

  const token = await signToken({ sub: userId, username }, env.JWT_SECRET);
  return json({ address, token, createdAt: now }, { status: 201 }, origin);
}

async function handleLogin(request, env, origin) {
  const body = await request.json().catch(() => ({}));
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');

  const user = await env.DB.prepare('SELECT id, password_hash, password_salt FROM users WHERE username = ?').bind(username).first();
  if (!user) return err(401, 'Wrong username or password.', origin);
  const ok = await verifyPassword(password, user.password_salt, user.password_hash);
  if (!ok) return err(401, 'Wrong username or password.', origin);

  const inbox = await env.DB.prepare('SELECT address, created_at FROM inboxes WHERE user_id = ?').bind(user.id).first();
  const token = await signToken({ sub: user.id, username }, env.JWT_SECRET);
  return json({ address: inbox.address, token, createdAt: inbox.created_at }, {}, origin);
}

async function handleMe(auth, origin) {
  return json({ address: auth.address, username: auth.username, createdAt: auth.createdAt }, {}, origin);
}

async function handleListMessages(auth, env, origin) {
  const rows = await env.DB.prepare(
    `SELECT m.id, m.from_address, m.from_name, m.subject, m.text_body, m.html_body, m.received_at, m.is_read,
            (SELECT COUNT(*) FROM attachments a WHERE a.message_id = m.id) as attachment_count
     FROM messages m WHERE m.inbox_id = ? ORDER BY m.received_at DESC LIMIT 500`
  ).bind(auth.inboxId).all();

  const list = rows.results.map((m) => ({
    id: m.id,
    from: { name: m.from_name || '', address: m.from_address || '' },
    subject: m.subject || '(no subject)',
    intro: snippet(m.text_body, m.html_body),
    createdAt: new Date(m.received_at).toISOString(),
    seen: !!m.is_read,
    hasAttachments: m.attachment_count > 0,
  }));
  return json(list, {}, origin);
}

async function handleGetMessage(auth, env, id, origin) {
  const m = await env.DB.prepare(
    `SELECT * FROM messages WHERE id = ? AND inbox_id = ?`
  ).bind(id, auth.inboxId).first();
  if (!m) return err(404, 'Message not found', origin);

  const atts = await env.DB.prepare(
    `SELECT id, filename, content_type, size_bytes FROM attachments WHERE message_id = ?`
  ).bind(id).all();

  if (!m.is_read) {
    await env.DB.prepare('UPDATE messages SET is_read = 1 WHERE id = ?').bind(id).run();
  }

  return json({
    id: m.id,
    from: { name: m.from_name || '', address: m.from_address || '' },
    subject: m.subject || '(no subject)',
    createdAt: new Date(m.received_at).toISOString(),
    text: m.text_body || '',
    html: m.html_body || '',
    attachments: atts.results.map((a) => ({
      id: a.id,
      filename: a.filename || 'attachment',
      size: a.size_bytes || 0,
      available: true,
    })),
  }, {}, origin);
}

async function handleDeleteMessage(auth, env, id, origin) {
  const atts = await env.DB.prepare(
    `SELECT a.r2_key FROM attachments a JOIN messages m ON m.id = a.message_id WHERE m.id = ? AND m.inbox_id = ?`
  ).bind(id, auth.inboxId).all();
  for (const row of atts.results) {
    await env.ATTACHMENTS.delete(row.r2_key);
  }
  await env.DB.prepare('DELETE FROM messages WHERE id = ? AND inbox_id = ?').bind(id, auth.inboxId).run();
  return new Response(null, { status: 204, headers: cors(origin) });
}

async function handleDownloadAttachment(auth, env, messageId, attId, origin) {
  const att = await env.DB.prepare(
    `SELECT a.* FROM attachments a JOIN messages m ON m.id = a.message_id WHERE a.id = ? AND m.id = ? AND m.inbox_id = ?`
  ).bind(attId, messageId, auth.inboxId).first();
  if (!att) return err(404, 'Attachment not found', origin);
  const obj = await env.ATTACHMENTS.get(att.r2_key);
  if (!obj) return err(404, 'Attachment no longer stored', origin);
  return new Response(obj.body, {
    headers: {
      'Content-Type': att.content_type || 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${(att.filename || 'attachment').replace(/"/g, '')}"`,
      ...cors(origin),
    },
  });
}

async function handleDeleteAccount(auth, env, origin) {
  const atts = await env.DB.prepare(
    `SELECT a.r2_key FROM attachments a JOIN messages m ON m.id = a.message_id WHERE m.inbox_id = ?`
  ).bind(auth.inboxId).all();
  for (const row of atts.results) {
    await env.ATTACHMENTS.delete(row.r2_key);
  }
  await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(auth.userId).run();
  return new Response(null, { status: 204, headers: cors(origin) });
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get('Origin');
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (request.method === 'OPTIONS') return new Response(null, { headers: cors(origin) });

    try {
      if (path === '/config' && request.method === 'GET') {
        return json({ domains: allowedDomains(env) }, {}, origin);
      }
      if (path === '/signup' && request.method === 'POST') return handleSignup(request, env, origin);
      if (path === '/login' && request.method === 'POST') return handleLogin(request, env, origin);

      // Everything below here requires a valid session.
      const auth = await requireAuth(request, env);

      if (path === '/me' && request.method === 'GET') return handleMe(auth, origin);
      if (path === '/account' && request.method === 'DELETE') return handleDeleteAccount(auth, env, origin);
      if (path === '/messages' && request.method === 'GET') return handleListMessages(auth, env, origin);

      let match = path.match(/^\/messages\/([^/]+)$/);
      if (match) {
        const id = decodeURIComponent(match[1]);
        if (request.method === 'GET') return handleGetMessage(auth, env, id, origin);
        if (request.method === 'DELETE') return handleDeleteMessage(auth, env, id, origin);
        if (request.method === 'PATCH') {
          const body = await request.json().catch(() => ({}));
          await env.DB.prepare('UPDATE messages SET is_read = ? WHERE id = ? AND inbox_id = ?')
            .bind(body.read ? 1 : 0, id, auth.inboxId).run();
          return json({ ok: true }, {}, origin);
        }
      }

      match = path.match(/^\/messages\/([^/]+)\/attachments\/([^/]+)$/);
      if (match && request.method === 'GET') {
        return handleDownloadAttachment(auth, env, decodeURIComponent(match[1]), decodeURIComponent(match[2]), origin);
      }

      return err(404, 'Not found', origin);
    } catch (e) {
      if (e instanceof ApiError) return err(e.status, e.message, origin);
      console.error(e);
      return err(500, 'Internal error', origin);
    }
  },

  // Cloudflare Email Routing invokes this directly — wire a "Send to a Worker" rule
  // (catch-all is simplest) for each domain in ALLOWED_DOMAINS to this worker.
  async email(message, env, ctx) {
    const to = (message.to || '').toLowerCase();
    const inbox = await env.DB.prepare('SELECT id FROM inboxes WHERE address = ?').bind(to).first();
    if (!inbox) {
      message.setReject('No such mailbox');
      return;
    }

    const parsed = await parseAndStore(message, env);
    const receivedAt = Date.now();
    const result = await env.DB.prepare(
      `INSERT INTO messages (inbox_id, from_address, from_name, subject, text_body, html_body, received_at, is_read, size_bytes)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`
    ).bind(inbox.id, parsed.fromAddress, parsed.fromName, parsed.subject, parsed.text, parsed.html, receivedAt, parsed.sizeBytes).run();

    const messageId = result.meta.last_row_id;
    for (const a of parsed.attachments) {
      await env.DB.prepare(
        'INSERT INTO attachments (message_id, filename, content_type, size_bytes, r2_key) VALUES (?, ?, ?, ?, ?)'
      ).bind(messageId, a.filename, a.contentType, a.size, a.r2Key).run();
    }
  },
};
