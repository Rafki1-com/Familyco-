import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

// Koleksi data Familyco. Setiap koleksi disimpan sebagai satu blob JSON {id: dokumen}.
const COLL = ["accounts","config","posts","tasks","shop","events","chat","logs","polls","menu","fin","vault","profiles","gscores","grooms"];
// Kolom berat (foto, banner, suara) tidak ikut dikirim tiap polling; diambil terpisah lewat /api/f/...
const HEAVY = { profiles: ["photo", "banner"], chat: ["audio"] };
const SENSITIVE = ["fin", "vault", "menu", "events"];
const S = () => getStore("familyco");
const SECRET = () => process.env.SESSION_SECRET || "";
const TTL = 12 * 3600 * 1000;
const b64 = (s) => Buffer.from(s).toString("base64url");
const mac = (b) => crypto.createHmac("sha256", SECRET()).update(b).digest("base64url");
const sign = (p) => { const b = b64(JSON.stringify(p)); return b + "." + mac(b); };
const verify = (t) => {
  try {
    const [b, s] = t.split(".");
    const x = mac(b);
    if (s.length !== x.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(x))) return null;
    const p = JSON.parse(Buffer.from(b, "base64url"));
    return p.exp > Date.now() ? p : null;
  } catch { return null; }
};
const pbk = (p, salt) => new Promise((ok, no) => crypto.pbkdf2(p, salt, 120000, 32, "sha256", (e, k) => (e ? no(e) : ok(k.toString("hex")))));
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const rd = async (c) => (await S().get(c, { type: "json" })) || {};
const hash10 = (v) => "@" + crypto.createHash("sha1").update(String(v)).digest("hex").slice(0, 10);

export default async (req) => {
  const parts = new URL(req.url).pathname.replace(/^\/api\//, "").split("/");
  const m = req.method;
  if (!SECRET()) return J({ error: "SESSION_SECRET belum diatur di Netlify." }, 500);
  const body = m === "GET" || m === "DELETE" ? null : await req.json().catch(() => ({}));
  const cfg = await rd("config"), accs = await rd("accounts");

  if (parts[0] === "hasadmin") return J({ has: !!cfg.admin });

  if (parts[0] === "setup" && m === "POST") {
    if (cfg.admin) return J({ error: "Sandi admin sudah dibuat." }, 409);
    if (!process.env.SETUP_KEY || body.key !== process.env.SETUP_KEY) return J({ error: "Kode aktivasi salah." }, 403);
    cfg.admin = { salt: String(body.salt), hash: String(body.hash) };
    await S().setJSON("config", cfg);
    return J({ token: sign({ role: "admin", exp: Date.now() + TTL }), role: "admin" });
  }

  if (parts[0] === "login" && m === "POST") {
    const t = body.admin ? cfg.admin : accs[String(body.u || "")];
    await new Promise((r) => setTimeout(r, 400));
    const ok = t && (body.admin || t.active) && t.hash === (await pbk(String(body.p || ""), t.salt));
    if (!ok) return J({ error: body.admin ? "Sandi admin salah." : "Nama pengguna atau sandi salah." }, 401);
    const role = body.admin ? "admin" : "member";
    return J({ token: sign({ role, id: body.u, exp: Date.now() + TTL }), role, id: body.u });
  }

  const au = verify((req.headers.get("authorization") || "").slice(7));
  if (!au) return J({ error: "Belum masuk." }, 401);
  const me = au.role === "member" ? accs[au.id] : null;
  if (au.role === "member" && (!me || !me.active)) return J({ error: "Akun tidak aktif." }, 401);
  const adm = au.role === "admin", perm = me ? me.perm || "full" : "full";

  // Semua data (ringan). Kolom berat diganti penanda "@hash".
  if (parts[0] === "all" && m === "GET") {
    const out = {};
    await Promise.all(COLL.map(async (c) => {
      let d = c === "config" ? cfg : c === "accounts" ? accs : await rd(c);
      if (c === "accounts") d = Object.fromEntries(Object.entries(d).map(([k, v]) => [k, { ...v, hash: undefined, salt: undefined }]));
      else if (c === "config") d = cfg.admin ? { admin: {} } : {};
      else if ((SENSITIVE.slice(0, 2).includes(c)) && !adm && perm !== "full") d = {};
      else {
        if (c === "chat") d = Object.fromEntries(Object.entries(d).sort().slice(-150));
        if (c === "logs") d = Object.fromEntries(Object.entries(d).sort().slice(-200));
        if (c === "grooms") d = Object.fromEntries(Object.entries(d).filter(([, v]) => Date.now() - (v.at || 0) < 2 * 864e5));
        if (HEAVY[c]) d = Object.fromEntries(Object.entries(d).map(([k, v]) => {
          const o = { ...v };
          for (const f of HEAVY[c]) if (typeof o[f] === "string" && o[f]) o[f] = hash10(o[f]);
          return [k, o];
        }));
      }
      out[c] = d;
    }));
    return J(out);
  }

  // Ambil satu kolom berat: /api/f/<koleksi>/<id>/<kolom>
  if (parts[0] === "f" && m === "GET") {
    const [, c, id, f] = parts;
    if (!HEAVY[c] || !HEAVY[c].includes(f)) return J({ error: "Permintaan tidak valid." }, 400);
    const d = await rd(c);
    return J({ v: (d[id] && d[id][f]) || "" });
  }

  if (parts[0] === "c" && (m === "PUT" || m === "DELETE")) {
    const [, c, id] = parts;
    if (!COLL.includes(c) || !id || id.length > 80) return J({ error: "Permintaan tidak valid." }, 400);
    if (!adm) {
      const own = ["profiles", "gscores"].includes(c);
      if (["accounts", "config"].includes(c)
        || (own && id !== au.id)
        || (perm === "view" && !["logs", "profiles"].includes(c))
        || (SENSITIVE.includes(c) && perm !== "full")
        || (m === "DELETE" && perm !== "full" && !["grooms", "profiles"].includes(c)))
        return J({ error: "Tidak diizinkan untuk hak aksesmu." }, 403);
    }
    const d = c === "config" ? cfg : c === "accounts" ? accs : await rd(c);
    if (m === "DELETE") delete d[id];
    else {
      if (c === "config" && id !== "admin") return J({ error: "Permintaan tidak valid." }, 400);
      const v = body || {};
      if (c === "accounts") { const o = d[id] || {}; v.hash = v.hash || o.hash; v.salt = v.salt || o.salt; }
      d[id] = v;
    }
    await S().setJSON(c, d);
    return J({ ok: 1 });
  }
  return J({ error: "Tidak ditemukan." }, 404);
};

export const config = { path: "/api/*" };
