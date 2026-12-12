export async function onRequestGet({ env }) {
  try {
    const result = await env.DB.prepare(
      "SELECT 1 AS database_connected"
    ).first();

    return Response.json({
      success: true,
      database: result.database_connected === 1
        ? "connected"
        : "error"
    });
  } catch (error) {
    return Response.json({
      success: false,
      error: "Database connection failed"
    }, { status: 500 });
  }
}
