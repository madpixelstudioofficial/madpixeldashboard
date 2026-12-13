const OWNER_EMAIL = 'naman778485@gmail.com';

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(value)
  );

  return btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/,'');
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.GOOGLE_CLIENT_ID || !env.SESSION_SECRET) {
      return Response.json(
        { error: 'Server auth secrets are not configured.' },
        { status: 500 }
      );
    }

    const body = await request.json();

    if (!body.credential) {
      return Response.json(
        { error: 'Missing Google credential.' },
        { status: 400 }
      );
    }

    const verify = await fetch(
      'https://oauth2.googleapis.com/tokeninfo?id_token=' +
      encodeURIComponent(body.credential)
    );

    if (!verify.ok) {
      return Response.json(
        { error: 'Google token verification failed.' },
        { status: 401 }
      );
    }

    const claims = await verify.json();
    const email = String(claims.email || '').toLowerCase();

    if (
      claims.aud !== env.GOOGLE_CLIENT_ID ||
      claims.email_verified !== 'true' ||
      email !== OWNER_EMAIL
    ) {
      return Response.json(
        { error: 'This Google account is not authorized.' },
        { status: 403 }
      );
    }

    const payload = btoa(JSON.stringify({
      email,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000
    }))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/,'');

    const signature = await sign(payload, env.SESSION_SECRET);

    return Response.json(
      { authenticated: true, email },
      {
        headers: {
          'Set-Cookie':
            `mps_session=${payload}.${signature}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`,
          'Cache-Control': 'no-store'
        }
      }
    );

  } catch {
    return Response.json(
      { error: 'Authentication failed.' },
      { status: 500 }
    );
  }
}
