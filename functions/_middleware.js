function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function verifySignature(payload, signature, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );

  return crypto.subtle.verify(
    'HMAC',
    key,
    base64UrlToBytes(signature),
    new TextEncoder().encode(payload)
  );
}

export async function onRequest({ request, env, next }) {
  const url = new URL(request.url);

  if (!url.pathname.startsWith('/api/')) {
    return next();
  }

  if (url.pathname === '/api/auth/google' && request.method === 'POST') {
    return next();
  }

  if (!env.SESSION_SECRET) {
    return Response.json({ error: 'Session configuration missing.' }, { status: 500 });
  }

  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(/(?:^|;\s*)mps_session=([^;]+)/);

  if (!match) {
    return Response.json({ error: 'Unauthorized.' }, { status: 401 });
  }

  const parts = match[1].split('.');
  if (parts.length !== 2) {
    return Response.json({ error: 'Invalid session.' }, { status: 401 });
  }

  const [payload, signature] = parts;

  try {
    const valid = await verifySignature(payload, signature, env.SESSION_SECRET);
    if (!valid) throw new Error('Invalid signature');

    const decoded = JSON.parse(
      new TextDecoder().decode(base64UrlToBytes(payload))
    );

    if (
      decoded.email !== 'naman778485@gmail.com' ||
      !Number.isFinite(decoded.exp) ||
      decoded.exp <= Date.now()
    ) {
      throw new Error('Expired or invalid session');
    }

    return next();
  } catch {
    return Response.json({ error: 'Invalid or expired session.' }, { status: 401 });
  }
}
