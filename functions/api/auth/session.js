export async function onRequestGet({ request }) {
  const cookie = request.headers.get('Cookie') || '';

  if (!cookie.includes('mps_session=')) {
    return Response.json(
      { authenticated: false },
      {
        status: 401,
        headers: { 'Cache-Control': 'no-store' }
      }
    );
  }

  return Response.json(
    {
      authenticated: true,
      email: 'naman778485@gmail.com'
    },
    {
      headers: { 'Cache-Control': 'no-store' }
    }
  );
}
