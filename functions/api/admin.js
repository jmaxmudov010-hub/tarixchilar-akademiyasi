
async function hmac(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(message)
    )
  );
}

function toHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

export async function onRequestGet({ request, env }) {
  try {
    const token = env.TELEGRAM_BOT_TOKEN;
    const supabaseUrl = env.SUPABASE_URL;
    const supabaseKey = env.SUPABASE_SERVICE_ROLE_KEY;

    if (!token || !supabaseUrl || !supabaseKey) {
      return Response.json(
        { error: "Server sozlamalari to'liq emas" },
        { status: 500 }
      );
    }

    const authorization =
      request.headers.get("Authorization") || "";

    if (!authorization.startsWith("tma ")) {
      return Response.json(
        { error: "Telegram ma'lumoti topilmadi" },
        { status: 401 }
      );
    }

    const params = new URLSearchParams(
      authorization.slice(4)
    );

    const receivedHash = params.get("hash");
    const authDate = Number(params.get("auth_date"));
    const userText = params.get("user");

    if (!receivedHash || !authDate || !userText) {
      return Response.json(
        { error: "Ma'lumot noto'g'ri" },
        { status: 401 }
      );
    }

    const now = Math.floor(Date.now() / 1000);

    if (now - authDate > 86400 || authDate > now + 60) {
      return Response.json(
        { error: "Telegram sessiyasi eskirgan" },
        { status: 401 }
      );
    }

    const dataCheckString = Array.from(params.entries())
      .filter(([key]) =>
        key !== "hash" && key !== "signature"
      )
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    const encoder = new TextEncoder();

    const secretKey = await hmac(
      encoder.encode("WebAppData"),
      token
    );

    const calculatedHash = toHex(
      await hmac(secretKey, dataCheckString)
    );

    if (!safeEqual(calculatedHash, receivedHash.toLowerCase())) {
      return Response.json(
        { error: "Telegram tasdig'i noto'g'ri" },
        { status: 401 }
      );
    }

    const user = JSON.parse(userText);

    if (!user.id) {
      return Response.json(
        { error: "Foydalanuvchi aniqlanmadi" },
        { status: 401 }
      );
    }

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
      return Response.json(
        { error: "Administrator tekshiruvida xatolik" },
        { status: 500 }
      );
    }

    const admins = await response.json();

    if (!admins.length) {
  return Response.json(
    {
      admin: false,
      received_id: String(user.id),
      found_count: admins.length
    },
    { status: 403 }
  );
}

    return Response.json({
      admin: true,
      full_name: admins[0].full_name
    });

  } catch {
    return Response.json(
      { error: "Server xatoligi" },
      { status: 500 }
    );
  }
}
