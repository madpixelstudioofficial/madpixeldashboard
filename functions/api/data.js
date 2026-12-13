const OWNER_EMAIL = 'naman778485@gmail.com';
const WORKSPACE_ID = 'owner-workspace';
const MAX_BODY_BYTES = 500 * 1024;

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    }
  });
}

function base64urlToBytes(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const raw = atob(padded);
  return Uint8Array.from(raw, ch => ch.charCodeAt(0));
}

async function verifySignature(payload, signature, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const signed = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(payload)
  );

  const expected = new Uint8Array(signed);
  let actual;

  try {
    actual = base64urlToBytes(signature);
  } catch {
    return false;
  }

  if (actual.length !== expected.length) return false;

  let diff = 0;

  for (let i = 0; i < expected.length; i++) {
    diff |= expected[i] ^ actual[i];
  }

  return diff === 0;
}

async function authorized(request, env) {
  if (!env.SESSION_SECRET) return false;

  const cookieHeader = request.headers.get('Cookie') || '';
  const match = cookieHeader.match(/(?:^|;\s*)mps_session=([^;]+)/);

  if (!match) return false;

  const token = match[1];
  const dot = token.lastIndexOf('.');

  if (dot < 1) return false;

  const payload = token.slice(0, dot);
  const signature = token.slice(dot + 1);

  if (!(await verifySignature(payload, signature, env.SESSION_SECRET))) {
    return false;
  }

  try {
    const decoded = new TextDecoder().decode(
      base64urlToBytes(payload)
    );

    const session = JSON.parse(decoded);

    return (
      String(session.email || '').toLowerCase() === OWNER_EMAIL &&
      Number.isFinite(Number(session.exp)) &&
      Number(session.exp) > Date.now()
    );
  } catch {
    return false;
  }
}

export async function onRequestGet({ request, env }) {
  if (!(await authorized(request, env))) {
    return json({ error: 'Unauthorized' }, 401);
  }

  if (!env.DB) {
    return json({ error: 'D1 binding DB is not configured.' }, 500);
  }

  try {
    const row = await env.DB.prepare(
      'SELECT data, updated_at FROM workspace_data WHERE id = ?'
    ).bind(WORKSPACE_ID).first();

    if (!row) {
      return json({ data: null, updatedAt: null });
    }

    let data;

    try {
      data = JSON.parse(row.data);
    } catch {
      return json({ error: 'Stored workspace data is invalid.' }, 500);
    }

    return json({
      data,
      updatedAt: row.updated_at || null
    });

  } catch {
    return json({ error: 'Could not read workspace data.' }, 500);
  }
}

export async function onRequestPut({ request, env }) {
  if (!(await authorized(request, env))) {
    return json({ error: 'Unauthorized' }, 401);
  }

  if (!env.DB) {
    return json({ error: 'D1 binding DB is not configured.' }, 500);
  }

  const contentLength = Number(
    request.headers.get('Content-Length') || 0
  );

  if (contentLength > MAX_BODY_BYTES) {
    return json({ error: 'Workspace data is too large.' }, 413);
  }

  try {
    const raw = await request.text();

    if (new TextEncoder().encode(raw).length > MAX_BODY_BYTES) {
      return json({ error: 'Workspace data is too large.' }, 413);
    }

    const data = JSON.parse(raw);

    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return json({ error: 'Invalid workspace data.' }, 400);
    }

    const allowedArrays = [
      'tasks',
      'projects',
      'activities',
      'clients',
      'notes',
      'links',
      'apps'
    ];

    for (const key of allowedArrays) {
      if (data[key] !== undefined && !Array.isArray(data[key])) {
        return json({
          error: `Invalid workspace field: ${key}`
        }, 400);
      }
    }

    if (
      data.account !== undefined &&
      (!data.account ||
        typeof data.account !== 'object' ||
        Array.isArray(data.account))
    ) {
      return json({ error: 'Invalid account data.' }, 400);
    }

    const serialized = JSON.stringify(data);

    await env.DB.prepare(`
      INSERT INTO workspace_data (id, data, updated_at)
      VALUES (?, ?, CURRENT_TIMESTAMP)
      ON CONFLICT(id) DO UPDATE SET
        data = excluded.data,
        updated_at = CURRENT_TIMESTAMP
    `)
      .bind(WORKSPACE_ID, serialized)
      .run();

    return json({
      success: true,
      updatedAt: new Date().toISOString()
    });

  } catch (error) {
    if (error instanceof SyntaxError) {
      return json({
        error: 'Request body must be valid JSON.'
      }, 400);
    }

    return json({
      error: 'Could not save workspace data.'
    }, 500);
  }
}
