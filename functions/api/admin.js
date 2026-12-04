
async function hmac(keyText, messageText) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(keyText),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(messageText)
  );

  return Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestGet({ request, env }) {
  try {
    const token = env.TELEGRAM_BOT_TOKEN;
    const supabaseUrl = env.SUPABASE_URL;
    const supabaseKey = env.SUPABASE_SERVICE_ROLE_KEY;

    if (!token || !supabaseUrl || !supabaseKey) {
      return Response.json({ error: "Server sozlamalari to'liq emas" }, { status: 500 });
    }

    const authorization = request.headers.get("Authorization") || "";
    if (!authorization.startsWith("tma ")) {
      return Response.json({ error: "Telegram ma'lumoti topilmadi" }, { status: 401 });
    }

    const params = new URLSearchParams(authorization.slice(4));
    const receivedHash = params.get("hash");
    const authDate = Number(params.get("auth_date"));
    const userText = params.get("user");

    if (!receivedHash || !authDate || !userText) {
      return Response.json({ error: "Ma'lumot noto'g'ri" }, { status: 401 });
    }

    if (Math.abs(Date.now() / 1000 - authDate) > 86400) {
      return Response.json({ error: "Telegram sessiyasi eskirgan" }, { status: 401 });
    }

    const dataCheckString = Array.from(params.entries())
      .filter(([key]) => key !== "hash" && key !== "signature")
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    const secretKey = await hmac("WebAppData", token);
    const calculatedHash = await hmac(secretKey, dataCheckString);

    if (calculatedHash !== receivedHash) {
      return Response.json({ error: "Telegram tasdig'i noto'g'ri" }, { status: 401 });
    }

    const user = JSON.parse(userText);

    const response = await fetch(
      `${supabaseUrl}/rest/v1/admins?telegram_id=eq.${encodeURIComponent(String(user.id))}&select=telegram_id,full_name&limit=1`,
      {
        headers: {
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`
        }
      }
    );

    if (!response.ok) {
      return Response.json({ error: "Administrator tekshiruvida xatolik" }, { status: 500 });
    }

    const admins = await response.json();

    if (!admins.length) {
      return Response.json({ admin: false }, { status: 403 });
    }

    return Response.json({
      admin: true,
      full_name: admins[0].full_name
    });
  } catch {
    return Response.json({ error: "Server xatoligi" }, { status: 500 });
  }
}
