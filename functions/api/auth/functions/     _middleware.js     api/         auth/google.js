const OWNER_EMAIL = 'naman778485@gmail.com';

function decodeBase64Url(value) {
  const base64 = value
    .replace(/-/g, '+')
    .replace(/_/g, '/');

  const padded = base64 + '='.repeat((4 - base64.length % 4) % 4);

  return Uint8Array.from(
    atob(padded),
    c => c.charCodeAt(0)
  );
}

async function verifySession(token, secret) {
  try {
    const parts = token.split('.');

    if (parts.length !== 2) return false;

    const [payload, signature] = parts;

    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );

    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      decodeBase64Url(signature),
      new TextEncoder().encode(payload)
    );

    if (!valid) return false;

    const session = JSON.parse(
      new TextDecoder().decode(decodeBase64Url(payload))
    );

    return (
      session.email === OWNER_EMAIL &&
      Number(session.exp) > Date.now()
    );
  } catch {
    return false;
  }
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  // Allow Google login to reach its own verification endpoint.
  if (
    url.pathname === '/api/auth/google' &&
    request.method === 'POST'
  ) {
    return context.next();
  }

  // Protect all other API endpoints.
  if (url.pathname.startsWith('/api/')) {
    const cookie = request.headers.get('Cookie') || '';

    const match = cookie.match(/(?:^|;\s*)mps_session=([^;]+)/);

    if (!match || !env.SESSION_SECRET) {
      return Response.json(
        { error: 'Unauthorized. Please sign in.' },
        { status: 401 }
      );
    }

    const authenticated = await verifySession(
      match[1],
      env.SESSION_SECRET
    );

    if (!authenticated) {
      return Response.json(
        { error: 'Invalid or expired session.' },
        { status: 401 }
      );
    }
  }

  return context.next();
}
