// Worker proxy para PSN Trophy Tracker. No guarda ni registra nada.
const ORIGIN = "https://albertosanturdee.github.io"; // solo tu web puede usarlo
const AUTH = "https://ca.account.sony.com/api/authz/v3/oauth";
const CLIENT_ID = "09515159-7237-4370-9b40-3806e67c0891";
const BASIC = "Basic MDk1MTUxNTktNzIzNy00MzcwLTliNDAtMzgwNmU2N2MwODkxOnVjUGprYTV0bnRCMktxc1A="; // credencial publica de psn-api
const REDIRECT = "com.scee.psxandroid.scecompcall://redirect";
const SCOPE = "psn:mobile.v2.core psn:clientapp";

const cors = {
  "Access-Control-Allow-Origin": ORIGIN,
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};
const json = (o, s = 200) =>
  new Response(JSON.stringify(o), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

async function tokenCall(params) {
  const r = await fetch(AUTH + "/token", {
    method: "POST",
    headers: { Authorization: BASIC, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...params, token_format: "jwt" }),
  });
  const t = await r.json().catch(() => ({}));
  if (!r.ok) return json({ error: "token_error", status: r.status, detail: t }, 502);
  return json({
    accessToken: t.access_token, expiresIn: t.expires_in,
    refreshToken: t.refresh_token, refreshTokenExpiresIn: t.refresh_token_expires_in,
  });
}

export default {
  async fetch(req) {
    if (req.method === "OPTIONS") return new Response(null, { headers: cors });
    if (req.headers.get("Origin") && req.headers.get("Origin") !== ORIGIN) return json({ error: "origin" }, 403);
    const url = new URL(req.url);

    if (url.pathname === "/auth" && req.method === "POST") {
      const { npsso } = await req.json().catch(() => ({}));
      if (!npsso || npsso.length !== 64) return json({ error: "npsso_invalido" }, 400);
      const q = new URLSearchParams({
        access_type: "offline", client_id: CLIENT_ID, response_type: "code",
        scope: SCOPE, redirect_uri: REDIRECT,
      });
      const r = await fetch(AUTH + "/authorize?" + q, { headers: { Cookie: "npsso=" + npsso }, redirect: "manual" });
      const loc = r.headers.get("location") || "";
      const m = loc.match(/[?&]code=([^&]+)/);
      if (!m) return json({ error: "sin_codigo", status: r.status, hint: "NPSSO caducado o incorrecto" }, 401);
      return tokenCall({ code: m[1], redirect_uri: REDIRECT, grant_type: "authorization_code" });
    }

    if (url.pathname === "/refresh" && req.method === "POST") {
      const { refreshToken } = await req.json().catch(() => ({}));
      if (!refreshToken) return json({ error: "falta_refresh" }, 400);
      return tokenCall({ refresh_token: refreshToken, grant_type: "refresh_token", scope: SCOPE });
    }

    // Proxy de solo lectura hacia la API de trofeos
    if (url.pathname.startsWith("/trophy/") && req.method === "GET") {
      const target = "https://m.np.playstation.com/api/trophy/v1/" + url.pathname.slice(8) + url.search;
      const r = await fetch(target, { headers: { Authorization: req.headers.get("Authorization") || "" } });
      return new Response(await r.text(), { status: r.status, headers: { ...cors, "Content-Type": "application/json" } });
    }
    // Tiempo de juego (lista de juegos jugados), solo lectura
    if (url.pathname.startsWith("/gamelist/") && req.method === "GET") {
      const target = "https://m.np.playstation.com/api/gamelist/v2/" + url.pathname.slice(10) + url.search;
      const r = await fetch(target, { headers: { Authorization: req.headers.get("Authorization") || "" } });
      return new Response(await r.text(), { status: r.status, headers: { ...cors, "Content-Type": "application/json" } });
    }
    return json({ error: "ruta" }, 404);
  },
};
