// This schema is additive and can be applied to both a new and a v1 database.
const schema = `CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,paid INTEGER NOT NULL DEFAULT 0,blocked INTEGER NOT NULL DEFAULT 0,used INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,job TEXT,job_until INTEGER,completed TEXT);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY,uid TEXT NOT NULL REFERENCES users(id),kind TEXT NOT NULL CHECK(kind IN ('web','device','pair')),expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(uid);
CREATE TABLE IF NOT EXISTS otp (email TEXT PRIMARY KEY,hash TEXT NOT NULL,expires INTEGER NOT NULL,tries INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS codes (hash TEXT PRIMARY KEY,uid TEXT UNIQUE NOT NULL REFERENCES users(id),expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY,uid TEXT NOT NULL,kind TEXT NOT NULL,at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS limits (id TEXT PRIMARY KEY,n INTEGER NOT NULL,until_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships (voucher TEXT PRIMARY KEY,uid TEXT NOT NULL REFERENCES users(id),starts INTEGER NOT NULL,ends INTEGER NOT NULL,claim_until INTEGER NOT NULL,claimed INTEGER,issued INTEGER NOT NULL,CHECK(starts<ends AND claim_until<=ends));
CREATE INDEX IF NOT EXISTS member_dates ON memberships(uid,starts,ends);
CREATE UNIQUE INDEX IF NOT EXISTS single_pending ON memberships(uid) WHERE claimed IS NULL;
CREATE TABLE IF NOT EXISTS cover (id INTEGER PRIMARY KEY CHECK(id=1),mime TEXT NOT NULL,bytes BLOB NOT NULL,version TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cover_before (id INTEGER PRIMARY KEY CHECK(id=1),mime TEXT NOT NULL,bytes BLOB NOT NULL,version TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS store_codes (hash TEXT PRIMARY KEY,ref TEXT UNIQUE NOT NULL,issued INTEGER NOT NULL,claim_until INTEGER NOT NULL,amount INTEGER NOT NULL CHECK(amount>0),unit TEXT NOT NULL CHECK(unit IN ('days','months','years')),claimed INTEGER,uid TEXT REFERENCES users(id),receipt TEXT UNIQUE,revoked INTEGER,CHECK(claim_until>issued),CHECK((claimed IS NULL AND uid IS NULL AND receipt IS NULL) OR (claimed IS NOT NULL AND uid IS NOT NULL AND receipt IS NOT NULL AND revoked IS NULL)));
CREATE INDEX IF NOT EXISTS store_codes_issued ON store_codes(issued DESC);
CREATE TABLE IF NOT EXISTS password_credentials(uid TEXT PRIMARY KEY REFERENCES users(id), salt TEXT NOT NULL, verifier TEXT NOT NULL, iterations INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS password_resets(uid TEXT PRIMARY KEY REFERENCES users(id), code_hash TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL);
`;
let setup;
async function ensureDB(db) {
  if (!db) fail(503, "اربط قاعدة D1 باسم DB");
  if (!setup)
    setup = db
      .batch(
        schema
          .trim()
          .split("\n")
          .map((sql) => db.prepare(sql)),
      )
      .catch((err) => {
        setup = null;
        throw err;
      });
  await setup;
}
function dateStart(raw) {
  if (typeof raw !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(raw))
    fail(400, "اختر التواريخ المطلوبة");
  const utc = Date.parse(raw + "T00:00:00Z");
  if (!Number.isFinite(utc) || new Date(utc).toISOString().slice(0, 10) !== raw)
    fail(400, "تاريخ غير صالح");
  return utc / 1000 - 10800;
}
const currentPlan =
  "EXISTS (SELECT 1 FROM memberships m WHERE m.uid=users.id AND m.claimed IS NOT NULL AND m.starts<=? AND m.ends>?)";
function period(body) {
  const starts = dateStart(body.start),
    ends = dateStart(body.end) + 86400,
    claimUntil = dateStart(body.redeemBy || body.end) + 86400;
  if (
    ends <= starts ||
    ends <= now() ||
    claimUntil <= now() ||
    claimUntil > ends
  )
    fail(
      400,
      "اختر بداية تسبق انتهاء الاشتراك ومهلة استرداد سارية داخل فترة الصلاحية أو قبلها",
    );
  return { starts, ends, claimUntil };
}
// The paid term starts at redemption. Keep local time in Riyadh and clamp
// month-end dates, including 29 February on a non-leap anniversary.
function termEnd(stamp, amount, unit) {
  if (unit === "days") return stamp + 86400 * amount;
  const date = new Date((stamp + 10800) * 1000);
  const day = date.getUTCDate();
  date.setUTCDate(1);
  date.setUTCMonth(date.getUTCMonth() + amount * (unit === "years" ? 12 : 1));
  const last = new Date(
    Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 0),
  ).getUTCDate();
  date.setUTCDate(Math.min(day, last));
  return date.getTime() / 1000 - 10800;
}
function storeUrl(input) {
  if (typeof input !== "string" || input.length > 2048)
    fail(400, "تحقق من رابط المتجر");
  if (!input.trim()) return "";
  try {
    const url = new URL(input.trim());
    if (url.protocol === "https:" && !url.username && !url.password)
      return url.href;
  } catch {}
  fail(400, "استخدم رابط HTTPS كاملًا من دون بيانات دخول");
}
function makeCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  return Array.from(
    crypto.getRandomValues(new Uint8Array(32)),
    (v) => alphabet[v & 31],
  ).join("");
}
function pictureMime(bytes) {
  const b = new Uint8Array(bytes);
  if (b[0] === 255 && b[1] === 216 && b[2] === 255) return "image/jpeg";
  if ([137, 80, 78, 71, 13, 10, 26, 10].every((v, i) => b[i] === v))
    return "image/png";
  if (
    String.fromCharCode(...b.subarray(0, 4)) === "RIFF" &&
    String.fromCharCode(...b.subarray(8, 12)) === "WEBP"
  )
    return "image/webp";
  fail(400, "استخدم صورة JPG أو PNG أو WebP");
}
const enc = new TextEncoder();
const hex = (a) =>
  Array.from(new Uint8Array(a), (i) => i.toString(16).padStart(2, "0")).join(
    "",
  );
const secret = (n = 32) => hex(crypto.getRandomValues(new Uint8Array(n)));
const digest = async (x) =>
  hex(await crypto.subtle.digest("SHA-256", enc.encode(x)));
const apiHeaders = {
  "cache-control": "private, no-store",
  "content-type": "application/json; charset=utf-8",
  "x-content-type-options": "nosniff",
};
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { ...apiHeaders, ...extra },
  });
const fail = (status, message) => {
  throw json({ error: message }, status);
};
const now = () => Math.floor(Date.now() / 1000);
const norm = (v) =>
  String(v || "")
    .trim()
    .toLowerCase();
const compact = (v) => norm(v).replace(/[- ]/g, "");
const cookie = (name, token, age) =>
  "__Host-" +
  name +
  "=" +
  token +
  "; Path=/; Secure; SameSite=Lax; HttpOnly; Max-Age=" +
  age;
const readCookie = (r, k) =>
  r.headers
    .get("cookie")
    ?.split(/; */)
    .find((x) => x.startsWith("__Host-" + k + "="))
    ?.split("=")[1];
const urls = {
  "/get/android": [
    "FRAME-Vision.apk",
    "application/vnd.android.package-archive",
  ],
  "/get/windows": ["FRAME-Vision-Windows.zip", "application/zip"],
};
// Cloudflare Workers' Web Crypto caps PBKDF2 at 100,000 iterations.
// Each account has a fresh 16-byte salt. Verification uses native Web Crypto.
const rounds = 100000;
const proofText = enc.encode("FRAME credential v1");
async function verifier(password, salt, iterations, expected) {
  const source = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations },
    source,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign", "verify"],
  );
  if (expected !== undefined)
    return crypto.subtle.verify(
      "HMAC",
      key,
      Uint8Array.from(expected.match(/../g), (x) => parseInt(x, 16)),
      proofText,
    );
  return hex(await crypto.subtle.sign("HMAC", key, proofText));
}
async function ownerMatches(password, value) {
  if (typeof value !== "string" || value.length < 12) return false;
  const k = await crypto.subtle.generateKey(
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
  const tag = await crypto.subtle.sign("HMAC", k, enc.encode(value));
  return crypto.subtle.verify("HMAC", k, tag, enc.encode(password));
}
const workerOrigin =
  "https://frame-ai-for-vid-and-photo-v3.faisalgg507gg.workers.dev";
const readRelease = async (r, env) => {
  if (!env.ASSETS) return null;
  const res = await env.ASSETS.fetch(
    new Request(new URL("/packages/index.json", r.url)),
  );
  if (!res.ok || !res.headers.get("content-type")?.includes("application/json"))
    return null;
  return res.json();
};
// Stream a single file from verified Workers Static Assets. At most one part
// is read at a time. A resumed download can cross any number of boundaries.
async function bundledFile(r, env, path, key, type) {
  if (!env.ASSETS) return null;
  const read = (name, headers) =>
    env.ASSETS.fetch(
      new Request(new URL("/packages/" + name, r.url), { headers }),
    );
  const index = await read("index.json");
  if (
    !index.ok ||
    !index.headers.get("content-type")?.includes("application/json")
  )
    return null;
  const meta = (await index.json())[path.split("/").pop()];
  if (!meta || meta.filename !== key || !meta.files.length) return null;
  const { size, files, partSize, hash } = meta;
  const headers = new Headers({
    "Content-Disposition": 'attachment; filename="' + key + '"',
    "Content-Type": type,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "private, no-cache, no-transform",
    "Accept-Ranges": "bytes",
    ETag: '"' + hash + '"',
    "X-Checksum-SHA256": hash,
  });
  const range = r.headers.get("range"),
    tag = r.headers.get("if-range");
  let start = 0,
    end = size - 1,
    status = 200;
  if (range && (!tag || tag === headers.get("ETag"))) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (m && (m[1] || m[2])) {
      start = m[1] ? Number(m[1]) : Math.max(0, size - Number(m[2]));
      if (m[1] && m[2]) end = Math.min(end, Number(m[2]));
    } else start = size;
    if (start > end)
      return new Response(null, {
        status: 416,
        headers: { "Content-Range": "bytes */" + size },
      });
    headers.set("Content-Range", "bytes " + start + "-" + end + "/" + size);
    status = 206;
  }
  headers.set("Content-Length", String(end - start + 1));
  if (r.method === "HEAD") return new Response(null, { status, headers });
  const stream = new FixedLengthStream(end - start + 1);
  async function send() {
    for (
      let i = Math.floor(start / partSize);
      i <= Math.floor(end / partSize);
      i++
    ) {
      const pos = i * partSize;
      const a = Math.max(0, start - pos),
        b = Math.min(partSize - 1, end - pos);
      const partial = a !== 0 || b !== Math.min(partSize, size - pos) - 1;
      const res = await read(
        files[i],
        partial ? { Range: "bytes=" + a + "-" + b } : {},
      );
      if (!res.ok || !res.body) throw Error("Missing release segment");
      if (
        (res.status === 206 || !partial) &&
        Number(res.headers.get("content-length")) === b - a + 1
      ) {
        await res.body.pipeTo(stream.writable, { preventClose: true });
        continue;
      }
      const writer = stream.writable.getWriter();
      let skip = res.status === 206 ? 0 : a,
        remaining = b - a + 1;
      const reader = res.body.getReader();
      try {
        while (remaining) {
          const { value, done } = await reader.read();
          if (done) throw Error("Incomplete release segment");
          if (skip >= value.length) {
            skip -= value.length;
            continue;
          }
          const chunk = value.subarray(skip, skip + remaining);
          remaining -= chunk.length;
          skip = 0;
          await writer.write(chunk);
        }
      } finally {
        writer.releaseLock();
        await reader.cancel();
      }
    }
    await stream.writable.close();
  }
  send().catch((error) => stream.writable.abort(error).catch(() => {}));
  return new Response(stream.readable, { status, headers });
}
const binary = async (r, env, path) => {
  if (!["HEAD", "GET"].includes(r.method))
    return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
  const [key, type] = urls[path],
    f = await env.BUCKET?.get(key);
  const link = env[path === "/get/android" ? "ANDROID_URL" : "WINDOWS_URL"];
  if (!f && link && link.startsWith("https://"))
    return Response.redirect(link, 302);
  if (!f)
    return (
      (await bundledFile(r, env, path, key, type)) ??
      json({ error: "ملفات التطبيق غير متاحة حاليًا" }, 503)
    );
  const headers = {
    "content-type": type,
    "content-disposition": 'attachment; filename="' + key + '"',
    "content-length": String(f.size),
    etag: f.httpEtag,
    "x-content-type-options": "nosniff",
  };
  return new Response(r.method === "HEAD" ? null : f.body, { headers });
};
const policy =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'";
export async function route(r, env) {
  const u = new URL(r.url),
    p = u.pathname;
  const origin = u.origin,
    owner = norm(env.OWNER_EMAIL);
  if (p === "/cover" || p === "/cover-before") {
    if (!["GET", "HEAD"].includes(r.method)) fail(405, "طلب غير مدعوم");
    const row = env.DB
      ? await env.DB.prepare(
          p === "/cover"
            ? "SELECT * FROM cover WHERE id=1"
            : "SELECT * FROM cover_before WHERE id=1",
        )
          .first()
          .catch(() => null)
      : null;
    if (!row) return new Response(null, { status: 204 });
    return new Response(
      r.method === "HEAD" ? null : new Uint8Array(row.bytes),
      {
        headers: {
          "Content-Type": row.mime,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "public,max-age=60,must-revalidate",
          ETag: '"' + row.version + '"',
        },
      },
    );
  }
  if (p.startsWith("/packages/")) return new Response(null, { status: 404 });
  if (
    ["/account.js", "/frame-account-v5.js", "/frame-account-v6.js"].includes(p)
  )
    return new Response(r.method === "HEAD" ? null : accountClient, {
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  if (p === "/api/version")
    return json({
      release: "frame-password-v6",
      authentication: "password",
      databaseBound: !!env.DB,
    });
  if (
    p.startsWith("/api/") &&
    ![env.ORIGIN || "https://7lm.online", workerOrigin].includes(origin) &&
    !["localhost", "127.0.0.1"].includes(u.hostname)
  )
    fail(403, "استخدم رابط التطبيق المعتمد");
  if (
    [
      "/api/email",
      "/api/verify",
      "/api/google",
      "/api/google/callback",
    ].includes(p)
  )
    fail(404, "استخدم البريد وكلمة المرور");
  if (Object.hasOwn(urls, p)) return binary(r, env, p);
  if (!p.startsWith("/api/")) {
    const dest = [
      "/account",
      "/owner",
      "/activate",
      "/dashboard",
      "/subscription",
      "/download",
      "/register",
      "/login",
    ].includes(p)
      ? new URL("/", u.origin)
      : u;
    const res = await env.ASSETS.fetch(new Request(dest, r));
    const headers = new Headers(res.headers);
    headers.set("Content-Security-Policy", policy);
    headers.set("Referrer-Policy", "no-referrer");
    headers.set("X-Content-Type-Options", "nosniff");
    if (
      headers.get("Content-Type")?.includes("text/html") &&
      res.status === 200
    ) {
      headers.set("Cache-Control", "no-store");
      headers.set("X-Frame-Release", "frame-password-v6");
      for (const k of [
        "etag",
        "content-length",
        "content-encoding",
        "last-modified",
      ])
        headers.delete(k);
      const html =
        r.method === "HEAD"
          ? null
          : (await res.text())
              .replace('src="account.js"', 'src="/frame-account-v6.js"')
              .replace("</head>", "<style>" + accountCss + "</style></head>");
      return new Response(html, { headers });
    }
    return new Response(res.body, { status: res.status, headers });
  }
  await ensureDB(env.DB);
  const db = env.DB,
    query = (s, ...params) =>
      params.length ? db.prepare(s).bind(...params) : db.prepare(s);
  const event = (uid, what) =>
    query("INSERT INTO events(uid,kind,at) VALUES(?,?,?)", uid, what, now());
  const limit = async (key, max, span) => {
    let id = await digest(key + ":" + Math.floor(now() / span));
    let { n } = await query(
      "INSERT INTO limits(id,n,until_at) VALUES(?,1,?) ON CONFLICT(id) DO UPDATE SET n=n+1 RETURNING n",
      id,
      now() + span,
    ).first();
    if (n > max) fail(429, "محاولات كثيرة. حاول لاحقًا.");
  };
  const ip = r.headers.get("cf-connecting-ip") || "local";
  const post = r.method === "POST",
    upload = p === "/api/cover" && post;
  if (!post && r.method !== "GET") fail(405, "طلب غير مدعوم");
  if (
    post &&
    ((r.headers.get("origin") && r.headers.get("origin") !== origin) ||
      (!upload &&
        !r.headers.get("content-type")?.startsWith("application/json")))
  )
    fail(403, "طلب غير صالح");
  if (Number(r.headers.get("content-length")) > (upload ? 3810000 : 4096))
    fail(413, "طلب كبير");
  const body = post && !upload ? await r.json().catch(() => null) : {};
  if (!body || typeof body !== "object") fail(400, "تحقّق من البيانات");
  // Bind owner sessions to the current Cloudflare secret. Rotating it logs
  // out existing owner web sessions. Member sign-in never needs a site key.
  const tokenHash = async (token) =>
    token.startsWith("owner.")
      ? digest(JSON.stringify([token, owner, env.OWNER_PASSWORD || ""]))
      : digest(token);
  const issueSession = async (id, isOwner = false, version = null) => {
    const sid = (isOwner ? "owner." : "") + secret(),
      ttl = isOwner ? 4 * 3600 : 7 * 86400;
    const ok = await query(
      "INSERT INTO sessions(token,uid,kind,expires) SELECT ?,id,'web',? FROM users WHERE id=? AND blocked=0 AND (?=1 OR EXISTS(SELECT 1 FROM password_credentials c WHERE c.uid=users.id AND c.salt=?)) RETURNING uid",
      await tokenHash(sid),
      now() + ttl,
      id,
      +isOwner,
      version,
    ).first();
    if (!ok) fail(403, "تعذّر الدخول. تحقق من حالة الحساب.");
    return json({ ok: true }, 200, {
      "set-cookie": cookie("session", sid, ttl),
    });
  };
  if (["/api/register", "/api/login", "/api/reset-password"].includes(p)) {
    if (!post) fail(405, "استخدم نموذج الحساب");
    if (r.headers.get("origin") !== u.origin)
      fail(403, "تعذّر التحقق من مصدر الطلب");
    const email = norm(body.email),
      pass = body.password;
    if (
      typeof body.email !== "string" ||
      email.length > 254 ||
      !/^[^\s<>@,;]+@[^\s<>@,;]+\.[a-z]{2,}$/i.test(email)
    )
      fail(400, "تحقق من عنوان البريد الإلكتروني");
    const signingIn = p === "/api/login";
    if (
      typeof pass !== "string" ||
      pass.length > 128 ||
      pass.trim().length < (signingIn ? 1 : 12)
    )
      fail(
        400,
        "اختر كلمة مرور من 12 إلى 128 حرفًا، دون احتساب الفراغات على الطرفين.",
      );
    await limit("credentials:" + ip, 35, 600);
    await limit("credentials-per-address:" + email, 12, 600);
    if (!signingIn) await limit("registrations:" + ip, 15, 3600);
    const invalid = () => fail(401, "البريد أو كلمة المرور غير صحيحة.");
    if (owner && email === owner) {
      if (!signingIn) fail(409, "البريد محجوز. استخدم تسجيل الدخول.");
      if (!(await ownerMatches(pass, env.OWNER_PASSWORD))) return invalid();
      await query(
        "INSERT OR IGNORE INTO users(id,email,created) VALUES(?,?,?)",
        secret(16),
        email,
        now(),
      ).run();
      const account = await query(
        "SELECT id FROM users WHERE email=?",
        email,
      ).first();
      return issueSession(account.id, true);
    }
    if (signingIn) {
      const rec = await query(
        "SELECT u.id,u.blocked,c.salt,c.verifier,c.iterations FROM users u JOIN password_credentials c ON c.uid=u.id WHERE u.email=?",
        email,
      ).first();
      const valid = await verifier(
        pass,
        rec?.salt || secret(16),
        rec?.iterations || rounds,
        rec?.verifier || "00".repeat(32),
      );
      if (!rec || !valid) return invalid();
      if (rec.blocked) fail(403, "الحساب موقوف");
      return issueSession(rec.id, false, rec.salt);
    }
    const salt = secret(16),
      check = await verifier(pass, salt, rounds),
      t = now();
    if (p === "/api/register") {
      const id = secret(16);
      // Only this request's freshly inserted uid can receive a credential.
      // Never claim an existing email, a pre-issued subscription or an old user.
      const [, added] = await db.batch([
        query(
          "INSERT INTO users(id,email,created) VALUES(?,?,?) ON CONFLICT(email) DO NOTHING",
          id,
          email,
          t,
        ),
        query(
          "INSERT INTO password_credentials(uid,salt,verifier,iterations,updated) SELECT id,?,?,?,? FROM users WHERE id=? AND email=? RETURNING uid",
          salt,
          check,
          rounds,
          t,
          id,
          email,
        ),
      ]);
      if (!added.results.length)
        fail(409, "البريد مسجل مسبقًا. سجّل الدخول أو اختر استعادة الحساب.");
      return issueSession(id, false, salt);
    }
    // Recovery is owner-issued after checking the customer's identity. Codes
    // are single-use, expire in 15 minutes and cannot change the owner's login.
    const codeHash = await digest(compact(body.code));
    const [updated] = await db.batch([
      query(
        "INSERT INTO password_credentials(uid,salt,verifier,iterations,updated) SELECT u.id,?,?,?,? FROM users u JOIN password_resets x ON x.uid=u.id WHERE u.email=? AND u.blocked=0 AND x.code_hash=? AND x.expires>? ON CONFLICT(uid) DO UPDATE SET salt=excluded.salt,verifier=excluded.verifier,iterations=excluded.iterations,updated=excluded.updated RETURNING uid",
        salt,
        check,
        rounds,
        t,
        email,
        codeHash,
        t,
      ),
      query(
        "DELETE FROM password_resets WHERE code_hash=? AND uid IN (SELECT uid FROM password_credentials WHERE salt=?)",
        codeHash,
        salt,
      ),
      query(
        "DELETE FROM sessions WHERE uid IN (SELECT uid FROM password_credentials WHERE salt=?)",
        salt,
      ),
      query(
        "UPDATE users SET job=NULL,job_until=NULL WHERE id IN (SELECT uid FROM password_credentials WHERE salt=?)",
        salt,
      ),
    ]);
    if (!updated.results.length)
      fail(400, "تحقق من البريد ورمز الاستعادة أو اطلب رمزًا جديدًا من المالك.");
    return issueSession(updated.results[0].uid, false, salt);
  }
  if (p === "/api/pair" && post) {
    await limit("pair:" + ip, 30, 300);
    const row = await query(
      "DELETE FROM sessions WHERE kind='pair' AND token=? AND expires>? RETURNING uid",
      await digest(compact(body.code)),
      now(),
    ).first();
    if (!row) fail(401, "رمز الربط غير صحيح أو منتهي");
    const key = secret();
    const ok = await query(
      "INSERT INTO sessions SELECT ?,id,'device',? FROM users WHERE id=? AND blocked=0 RETURNING uid",
      await digest(key),
      now() + 86400 * 60,
      row.uid,
    ).first();
    if (!ok) fail(403, "الحساب متوقف");
    return json({ token: key });
  }
  const bearer = r.headers
    .get("authorization")
    ?.match(/^Bearer ([0-9a-f]{64})$/)?.[1];
  const presented = bearer || readCookie(r, "session") || "";
  const key = await tokenHash(presented);
  const kind = bearer ? "device" : "web";
  const user = await query(
    "SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=? AND s.kind=? AND s.expires>?",
    key,
    kind,
    now(),
  ).first();
  if (!user && p === "/api/me" && kind === "web")
    return json({ error: "سجّل الدخول", methods: { password: true } }, 401);
  if (!user) fail(401, "سجّل الدخول واربط جهازك من 7lm.online");
  if (user.blocked) fail(403, "الحساب موقوف");
  const stamp = now();
  const admin = !!owner && user.email === owner;
  if (
    admin &&
    kind === "web" &&
    (!presented.startsWith("owner.") || !env.OWNER_PASSWORD)
  )
    fail(401, "سجّل الدخول مجددًا");
  const plan = await query(
    "SELECT starts,ends FROM memberships WHERE uid=? AND claimed IS NOT NULL AND starts<=? AND ends>? ORDER BY ends DESC LIMIT 1",
    user.id,
    stamp,
    stamp,
  ).first();
  const paid = !!user.paid || admin || !!plan;
  if (kind === "web" && post && r.headers.get("origin") !== origin)
    fail(403, "تعذّر التحقق من الطلب");
  if (p === "/api/me")
    return json({
      serverTime: stamp,
      email: user.email,
      owner: admin && kind === "web",
      paid,
      used: !!user.used,
      periods: (
        await query(
          `SELECT starts, ends, claimed AS activated FROM memberships
          WHERE uid=? AND claimed IS NOT NULL
          ORDER BY CASE WHEN starts<=? AND ends>? THEN 0 WHEN starts>? THEN 1 ELSE 2 END,
          CASE WHEN starts>? THEN starts ELSE -ends END, claimed DESC LIMIT 50`,
          user.id,
          stamp,
          stamp,
          stamp,
          stamp,
        ).all()
      ).results,
      lifetime: !!user.paid || admin,
      store:
        (await query("SELECT value FROM settings WHERE key='store'").first())
          ?.value || "",
      payment:
        (await query("SELECT value FROM settings WHERE key='payment'").first())
          ?.value || "",
    });
  if (!post) fail(405, "طريقة غير متاحة");
  if (p === "/api/logout") {
    await query("DELETE FROM sessions WHERE token=?", key).run();
    return json({ ok: true }, 200, { "set-cookie": cookie("session", "", 0) });
  }
  if (kind === "device") {
    if (p === "/api/begin") {
      if (!paid && user.used)
        fail(402, "تحتاج إلى اشتراك ساري. أدخل كود التفعيل في 7lm.online");
      if (!paid && body.preview)
        fail(
          402,
          "المعاينة القصيرة للمفعّلين. استخدم التصدير الكامل لمرة مجانية.",
        );
      const job = secret(16);
      const ok = await query(
        "UPDATE users SET job=?,job_until=? WHERE id=? AND blocked=0 AND (job IS NULL OR job_until<?) AND ((used=0 AND ?=0) OR paid=1 OR email=? OR " +
          currentPlan +
          ") RETURNING id",
        job,
        now() + 86400,
        user.id,
        stamp,
        +!!body.preview,
        owner,
        stamp,
        stamp,
      ).first();
      if (!ok) fail(409, "توجد معالجة جارية على حسابك");
      return json({ job });
    }
    if (p === "/api/finish" || p === "/api/cancel") {
      if (!/^[0-9a-f]{32}$/.test(body.job)) fail(400, "بيانات غير صالحة");
      const done = p === "/api/finish";
      if (done && user.completed === body.job) return json({ ok: true });
      if (done && user.used && !paid)
        fail(402, "انتهى الاشتراك قبل اعتماد التصدير");
      const ok = await query(
        "UPDATE users SET job=NULL,job_until=NULL,used=CASE WHEN ? AND paid=0 AND email<>? THEN 1 ELSE used END,completed=CASE WHEN ? THEN job ELSE completed END WHERE id=? AND blocked=0 AND job=? AND job_until>=? RETURNING id",
        +done,
        owner,
        +done,
        user.id,
        body.job,
        now(),
      ).first();
      if (!ok) fail(409, "انتهى التفويض");
      return json({ ok: true });
    }
    fail(403, "هذا الإجراء من الموقع فقط");
  }
  if (p === "/api/link") {
    await limit("link:" + user.id, 15, 300);
    const code = secret(8);
    await db.batch([
      query("DELETE FROM sessions WHERE uid=? AND kind='pair'", user.id),
      query(
        "INSERT INTO sessions VALUES(?,?,'pair',?)",
        await digest(code),
        user.id,
        now() + 300,
      ),
    ]);
    return json({ code });
  }
  if (p === "/api/unlink") {
    await db.batch([
      query("DELETE FROM sessions WHERE uid=? AND kind!='web'", user.id),
      query("UPDATE users SET job=NULL,job_until=NULL WHERE id=?", user.id),
    ]);
    return json({ ok: true });
  }
  if (p === "/api/activate") {
    await limit("redeem:" + user.id, 12, 600);
    const hash = await digest(compact(body.code));
    const voucher = await query(
      "SELECT amount,unit FROM store_codes WHERE hash=?",
      hash,
    ).first();
    if (voucher) {
      if (admin || user.paid) fail(409, "الحساب مفعّل بشكل دائم");
      const ends = termEnd(stamp, voucher.amount, voucher.unit);
      // Only the transaction that writes this unique receipt can create the membership.
      // A later subscription revocation must never make the code reusable.
      const receipt = secret(16);
      const [, inserted] = await db.batch([
        query(
          "UPDATE store_codes SET uid=?,claimed=?,receipt=? WHERE hash=? AND claimed IS NULL AND revoked IS NULL AND claim_until>? AND EXISTS (SELECT 1 FROM users WHERE id=? AND blocked=0 AND paid=0)",
          user.id,
          stamp,
          receipt,
          hash,
          stamp,
          user.id,
        ),
        query(
          "INSERT INTO memberships (voucher,uid,starts,ends,claim_until,claimed,issued) SELECT hash,uid,claimed,?,MIN(claim_until,?),claimed,issued FROM store_codes WHERE receipt=? RETURNING starts,ends",
          ends,
          ends,
          receipt,
        ),
        query(
          "UPDATE users SET used=1 WHERE id=? AND EXISTS(SELECT 1 FROM store_codes WHERE receipt=?)",
          user.id,
          receipt,
        ),
        query(
          "INSERT INTO events(uid,kind,at) SELECT uid,'activate',claimed FROM store_codes WHERE receipt=?",
          receipt,
        ),
      ]);
      if (!inserted.results.length)
        fail(400, "الرمز منتهي أو ملغى أو سبق استخدامه");
      return json({ ok: true, plan: inserted.results[0] });
    }
    const [redeemed, a] = await db.batch([
      query(
        "UPDATE memberships SET claimed=? WHERE uid=? AND voucher=? AND claimed IS NULL AND claim_until>? AND ends>? AND EXISTS(SELECT 1 FROM users WHERE id=? AND blocked=0) RETURNING starts,ends",
        stamp,
        user.id,
        hash,
        stamp,
        stamp,
        user.id,
      ),

      query(
        "UPDATE users SET paid=1 WHERE id=? AND blocked=0 AND EXISTS(SELECT 1 FROM codes WHERE uid=? AND hash=? AND expires>?) RETURNING id",
        user.id,
        user.id,
        hash,
        now(),
      ),
      query("DELETE FROM codes WHERE hash=? AND uid=?", hash, user.id),
      query(
        "UPDATE users SET used=1 WHERE id=? AND EXISTS(SELECT 1 FROM memberships WHERE uid=? AND voucher=? AND claimed IS NOT NULL)",
        user.id,
        user.id,
        hash,
      ),
    ]);
    if (!a.results.length && !redeemed.results.length)
      fail(400, "الكود غير صالح لهذا البريد أو سبق استخدامه");
    await event(user.id, "activate").run();
    return json({ ok: true, plan: redeemed.results[0] || null });
  }
  if (!admin) fail(403, "للمالك فقط");
  if (upload) {
    if (r.headers.get("x-frame-remove") === "1") {
      await db.batch([
        query("DELETE FROM cover WHERE id=1"),
        query("DELETE FROM cover_before WHERE id=1"),
      ]);
      return json({ ok: true });
    }
    const pair = r.headers
      .get("content-type")
      ?.startsWith("multipart/form-data");
    const form = pair ? await r.formData().catch(() => null) : null;
    const version = secret(8);
    const operations = [];
    for (const name of pair ? ["after", "before"] : ["after"]) {
      const source = pair ? form?.get(name) : r;
      if (!source || typeof source.arrayBuffer !== "function")
        fail(400, "اختر صورتين للمقارنة");
      const input = await source.arrayBuffer();
      if (input.byteLength > 1900000 || input.byteLength < 32)
        fail(400, "الحد الأقصى لكل صورة 1.9 ميغابايت");
      const mime = pictureMime(input);
      operations.push(
        query(
          name === "before"
            ? "INSERT OR REPLACE INTO cover_before VALUES (1,?,?,?)"
            : "INSERT OR REPLACE INTO cover VALUES (1,?,?,?)",
          mime,
          input,
          version,
        ),
      );
    }
    await db.batch(operations);
    return json({ ok: true });
  }
  if (p === "/api/issue") {
    const email = norm(body.email);
    if (
      !/^[^\s<>@,;]+@[^\s<>@,;]+\.[a-z]{2,}$/i.test(email) ||
      email.length > 254 ||
      email === owner
    )
      fail(400, "أدخل بريد العميل");
    period(body);
    await query(
      "INSERT OR IGNORE INTO users (id,email,created) VALUES(?,?,?)",
      secret(16),
      email,
      stamp,
    ).run();
    body.id = (
      await query("SELECT id FROM users WHERE email=?", email).first()
    ).id;
    body.action = "issue";
  }
  if (p === "/api/store") {
    const value = storeUrl(body.url);
    await query(
      "INSERT OR REPLACE INTO settings VALUES('store',?)",
      value,
    ).run();
    return json({ url: value });
  }
  if (p === "/api/voucher") {
    const { amount, unit, validDays } = body;
    const limits = { days: 3650, months: 120, years: 10 };
    if (
      typeof unit !== "string" ||
      !Object.hasOwn(limits, unit) ||
      !Number.isInteger(amount) ||
      amount < 1 ||
      amount > limits[unit] ||
      !Number.isInteger(validDays) ||
      validDays < 1 ||
      validDays > 3650
    )
      fail(400, "تحقق من مدة الاشتراك ومهلة الاسترداد");
    const code = makeCode(),
      ref = secret(8),
      claimUntil = stamp + validDays * 86400;
    await query(
      "INSERT INTO store_codes (hash,ref,issued,claim_until,amount,unit) VALUES(?,?,?,?,?,?)",
      await digest(compact(code)),
      ref,
      stamp,
      claimUntil,
      amount,
      unit,
    ).run();
    return json({ code, ref, claimUntil, unit, amount });
  }
  if (p === "/api/vouchers") {
    const offset =
      Number.isSafeInteger(body.page) && body.page >= 0 && body.page < 1000000
        ? body.page * 20
        : 0;
    const { results } = await query(
      "SELECT v.ref,v.issued,v.claim_until,v.amount,v.unit,v.claimed,v.revoked,u.email FROM store_codes v LEFT JOIN users u ON v.uid=u.id ORDER BY v.issued DESC,v.rowid DESC LIMIT 21 OFFSET ?",
      offset,
    ).all();
    return json({ rows: results.slice(0, 20), more: results.length > 20 });
  }
  if (p === "/api/void-voucher") {
    const row = await query(
      "UPDATE store_codes SET revoked=? WHERE ref=? AND claimed IS NULL AND revoked IS NULL AND claim_until>? RETURNING ref",
      stamp,
      String(body.ref || ""),
      stamp,
    ).first();
    if (!row) fail(409, "الرمز غير متاح للإلغاء");
    return json({ ok: true });
  }
  if (p === "/api/payment") {
    const value = String(body.text || "").trim();
    if (value.length > 500) fail(400, "الحد الأقصى 500 حرف");
    await query(
      "INSERT OR REPLACE INTO settings VALUES('payment',?)",
      value,
    ).run();
    return json({ ok: true });
  }
  if (p === "/api/users") {
    const search = norm(body.search).slice(0, 254),
      offset = Math.max(0, Math.floor(Number(body.page) || 0)) * 40;
    const rows = await query(
      `SELECT id,email,blocked,used,paid,created,
      (SELECT COUNT(*) FROM sessions WHERE uid=users.id AND kind='device' AND expires>?) device_count,
      (SELECT MAX(claimed) FROM memberships WHERE uid=users.id AND claimed IS NOT NULL) activated,
      (SELECT MAX(ends) FROM memberships WHERE uid=users.id AND claimed IS NOT NULL AND starts<=?) active_end,
      (SELECT MIN(starts) FROM memberships WHERE uid=users.id AND claimed IS NOT NULL AND starts>?) scheduled,
      (SELECT MAX(ends) FROM memberships WHERE uid=users.id AND claimed IS NOT NULL) last_end,
      (SELECT claim_until FROM memberships WHERE uid=users.id AND claimed IS NULL AND claim_until>?) code_until,
      (SELECT starts FROM memberships WHERE uid=users.id AND claimed IS NULL AND claim_until>?) code_start,
      (SELECT ends FROM memberships WHERE uid=users.id AND claimed IS NULL AND claim_until>?) code_end
      FROM users WHERE email<>? AND instr(email,?)>0 ORDER BY created DESC,id LIMIT 41 OFFSET ?`,
      stamp,
      stamp,
      stamp,
      stamp,
      stamp,
      stamp,
      owner,
      search,
      offset,
    ).all();
    return json({
      stats: await query(
        "SELECT count(*) total,count(*) FILTER(WHERE blocked=1) blocked,count(*) FILTER(WHERE blocked=0 AND (paid=1 OR " +
          currentPlan +
          ")) active,count(*) FILTER(WHERE EXISTS(SELECT 1 FROM memberships m WHERE m.uid=users.id AND m.claimed IS NULL AND m.claim_until>?)) pending FROM users WHERE email<>?",
        stamp,
        stamp,
        stamp,
        owner,
      ).first(),
      rows: rows.results.slice(0, 40),
      more: rows.results.length > 40,
    });
  }
  if (p === "/api/manage" || p === "/api/issue") {
    const uid = body.id,
      action = body.action;
    const target = await query(
      "SELECT * FROM users WHERE id=? AND email<>?",
      uid,
      owner,
    ).first();
    if (!target) fail(404, "الحساب غير متاح");
    let commands = [],
      code;
    if (action === "password") {
      if (target.blocked) fail(409, "أعد تنشيط الحساب أولًا");
      const recovery = makeCode();
      await db.batch([
        query(
          "INSERT OR REPLACE INTO password_resets(uid,code_hash,expires) VALUES(?,?,?)",
          uid,
          await digest(compact(recovery)),
          stamp + 900,
        ),
        event(uid, "password-recovery-issued"),
      ]);
      return json({ code: recovery, expires: stamp + 900 });
    }
    if (action === "issue") {
      if (target.blocked || target.paid)
        fail(409, "الحساب موقوف أو لديه تفعيل دائم");
      const { starts, ends, claimUntil } = period(body);
      code = makeCode();
      commands.push(
        query("DELETE FROM codes WHERE uid=?", uid),
        query("DELETE FROM memberships WHERE uid=? AND claimed IS NULL", uid),
        query(
          "INSERT INTO memberships(voucher,uid,starts,ends,claim_until,issued) VALUES(?,?,?,?,?,?)",
          await digest(compact(code)),
          uid,
          starts,
          ends,
          claimUntil,
          stamp,
        ),
      );
    } else if (
      ["block", "resume", "revoke", "reset", "disconnect", "void"].includes(
        action,
      )
    ) {
      const sql = {
        block: "blocked=1",
        resume: "blocked=0",
        revoke: "paid=0,used=1",
        reset: "used=0",
        disconnect: "job=NULL",
        void: "id=id",
      };
      if (action !== "void")
        commands.push(
          query(
            "UPDATE users SET " +
              sql[action] +
              ",job=NULL,job_until=NULL WHERE id=?",
            uid,
          ),
        );
      if (["block", "disconnect", "revoke"].includes(action))
        commands.push(query("DELETE FROM password_resets WHERE uid=?", uid));
      if (["block", "disconnect", "revoke"].includes(action))
        commands.push(query("DELETE FROM sessions WHERE uid=?", uid));
      if (action === "revoke")
        commands.push(query("DELETE FROM memberships WHERE uid=?", uid));
      if (["block", "void"].includes(action))
        commands.push(
          query("DELETE FROM memberships WHERE uid=? AND claimed IS NULL", uid),
        );
      if (["block", "revoke", "void"].includes(action))
        commands.push(query("DELETE FROM codes WHERE uid=?", uid));
    } else fail(400, "إجراء غير متاح");
    await db.batch([...commands, event(uid, action)]);
    return json({ ok: true, code, ...(code ? period(body) : {}) });
  }
  fail(404, "غير موجود");
}
export default {
  async fetch(r, env) {
    try {
      return await route(r, env);
    } catch (e) {
      return e instanceof Response
        ? e
        : json({ error: "تعذر الاتصال بالخدمة" }, 503);
    }
  },
  async scheduled(_, env) {
    await ensureDB(env.DB);
    await env.DB.batch(
      [
        "DELETE FROM sessions WHERE expires<?",
        "DELETE FROM otp WHERE expires<?",
        "DELETE FROM password_resets WHERE expires<?",
        "DELETE FROM codes WHERE expires<?",
        "DELETE FROM memberships WHERE claimed IS NULL AND claim_until<?",
        "DELETE FROM limits WHERE until_at<?",
      ].map((s) => env.DB.prepare(s).bind(now())),
    );
  },
};

// Embedded for single-file web upgrades. Regenerate from public/account.js.
const accountClient =
  '(() => {\n  const $ = (id) => document.getElementById(id),\n    modal = $("account"),\n    panel = $("panel");\n  let current = null,\n    page = 0,\n    search = "",\n    active = false;\n  const notice = (t) => ($("message").textContent = t);\n  const show = (title, wide = false) => {\n    $("title").textContent = title;\n    panel.replaceChildren();\n    notice("");\n    modal.classList.toggle("wide", wide);\n    modal.scrollTop = 0;\n    if (!modal.open) modal.showModal();\n  };\n  function add(tag, text = "", cls = "", parent = panel) {\n    const item = document.createElement(tag);\n    item.className = cls;\n    item.textContent = text;\n    parent.appendChild(item);\n    return item;\n  }\n  async function api(path, data) {\n    const req =\n      data === undefined\n        ? {}\n        : {\n            method: "POST",\n            headers: { "Content-Type": "application/json" },\n            body: JSON.stringify(data),\n          };\n    const response = await fetch("/api/" + path, {\n      ...req,\n      cache: "no-store",\n      credentials: "same-origin",\n    });\n    const body = await response.json();\n    if (!response.ok)\n      throw Object.assign(new Error(body.error || "تعذّر إتمام الطلب"), {\n        status: response.status,\n      });\n    return body;\n  }\n  async function run(fn) {\n    if (active) return;\n    active = true;\n    notice("لحظة…");\n    try {\n      await fn();\n      if ($("message").textContent === "لحظة…") notice("");\n    } catch (e) {\n      if (e.status === 401 && current) {\n        current = null;\n        login();\n      }\n      notice(e.status ? e.message : "تعذّر الوصول إلى الخدمة. حاول لاحقًا.");\n    } finally {\n      active = false;\n    }\n  }\n  function button(text, fn, cls = "btn outline", parent = panel) {\n    const btn = add("button", text, cls, parent);\n    btn.type = "button";\n    btn.onclick = () => run(fn);\n    return btn;\n  }\n  function form(\n    label,\n    submit,\n    fn,\n    {\n      type = "text",\n      placeholder = "",\n      value = "",\n      maxLength = 254,\n      autocomplete = "off",\n      required = true,\n    } = {},\n  ) {\n    const f = add("form"),\n      id = "field" + panel.children.length;\n    add("label", label, "", f).htmlFor = id;\n    const input = add("input", "", "", f);\n    Object.assign(input, {\n      id,\n      placeholder,\n      type,\n      value,\n      required,\n      maxLength,\n      autocomplete,\n    });\n    if (autocomplete === "one-time-code") input.inputMode = "numeric";\n    add("button", submit, "btn primary", f).type = "submit";\n    f.onsubmit = (e) => {\n      e.preventDefault();\n      run(() => fn(input.value.trim()));\n    };\n    return input;\n  }\n  function login(mode = "login", previousEmail = "") {\n    const register = mode === "register",\n      recovery = mode === "reset-password";\n    show(\n      register ? "إنشاء حساب" : recovery ? "استعادة الحساب" : "تسجيل الدخول",\n    );\n    $("loginText").textContent = "تسجيل الدخول";\n    if (location.protocol === "file:") {\n      const link = add("a", "فتح الحساب على الموقع", "btn primary");\n      link.href = "https://7lm.online/account";\n      return;\n    }\n    const modes = add("div", "", "authModes");\n    for (const [key, label] of [\n      ["login", "تسجيل الدخول"],\n      ["register", "إنشاء حساب"],\n    ]) {\n      const b = button(\n        label,\n        () => login(key, email.value.trim()),\n        key === mode ? "chosen" : "",\n        modes,\n      );\n      b.setAttribute("aria-pressed", String(key === mode));\n    }\n    if (recovery)\n      add(\n        "p",\n        "لحسابك السابق أو إذا نسيت كلمة المرور، اطلب من المالك رمز استعادة بعد إثبات ملكيتك للحساب. الرمز صالح لمدة 15 دقيقة.",\n      );\n    if (register)\n      add(\n        "p",\n        "لك تصدير واحد مجانًا داخل التطبيق. حسابك مشترك بين ويندوز وأندرويد.",\n      );\n    const f = add("form", "", "identity");\n    const input = (title, type, auto, id) => {\n      const label = add("label", title, "", f);\n      const field = add("input", "", "", f);\n      label.htmlFor = id;\n      Object.assign(field, {\n        id,\n        name: id,\n        type,\n        required: true,\n        autocomplete: auto,\n        dir: "ltr",\n        maxLength: type === "email" ? 254 : 128,\n      });\n      field.setAttribute("autocapitalize", "none");\n      field.setAttribute("spellcheck", "false");\n      return field;\n    };\n    const email = input(\n      "البريد الإلكتروني",\n      "email",\n      "username",\n      "identityEmail",\n    );\n    email.placeholder = "name@example.com";\n    email.value = previousEmail;\n    const restore = recovery\n      ? input("رمز الاستعادة", "text", "one-time-code", "recoveryCode")\n      : null;\n    const pass = input(\n      recovery ? "كلمة المرور الجديدة" : "كلمة المرور",\n      "password",\n      mode === "login" ? "current-password" : "new-password",\n      "identityPassword",\n    );\n    const again =\n      mode === "login"\n        ? null\n        : input(\n            "تأكيد كلمة المرور",\n            "password",\n            "new-password",\n            "identityAgain",\n          );\n    if (again) {\n      pass.minLength = again.minLength = 12;\n      add(\n        "p",\n        "استخدم 12 حرفًا أو أكثر. لا تشارك كلمة مرورك مع أي شخص.",\n        "hint",\n        f,\n      );\n    }\n    const toggle = add("button", "إظهار كلمة المرور", "plain seePassword", f);\n    toggle.type = "button";\n    toggle.onclick = () => {\n      const next = pass.type === "password" ? "text" : "password";\n      pass.type = next;\n      if (again) again.type = next;\n      toggle.textContent =\n        next === "text" ? "إخفاء كلمة المرور" : "إظهار كلمة المرور";\n    };\n    const submit = add(\n      "button",\n      register ? "إنشاء الحساب" : recovery ? "حفظ كلمة المرور" : "دخول",\n      "btn primary",\n      f,\n    );\n    submit.type = "submit";\n    f.onsubmit = (e) => {\n      e.preventDefault();\n      if (again && pass.value !== again.value) {\n        notice("كلمتا المرور غير متطابقتين.");\n        again.focus();\n        return;\n      }\n      run(async () => {\n        submit.disabled = true;\n        try {\n          await api(mode, {\n            email: email.value.trim(),\n            password: pass.value,\n            ...(restore ? { code: restore.value.trim() } : {}),\n          });\n          pass.value = "";\n          if (again) again.value = "";\n          await account();\n          if (current?.owner && location.pathname === "/owner") await users(0);\n        } finally {\n          submit.disabled = false;\n        }\n      });\n    };\n    if (!recovery)\n      button(\n        "نسيت كلمة المرور أو لدي حساب سابق",\n        () => login("reset-password", email.value.trim()),\n        "plain",\n      );\n  }\n  function ticket(code, caption) {\n    panel.querySelector(".ticket")?.remove();\n    const box = add("div", "", "ticket");\n    panel.prepend(box);\n    add("p", caption, "", box);\n    add("code", code, "", box);\n    button(\n      "نسخ الرمز",\n      async () => {\n        try {\n          await navigator.clipboard.writeText(code);\n          notice("تم النسخ");\n        } catch {\n          notice("حدّد الرمز وانسخه يدويًا");\n        }\n      },\n      "plain",\n      box,\n    );\n    box.scrollIntoView({ block: "nearest" });\n  }\n  const when = (sec) =>\n    new Date((sec + 10800) * 1000).toISOString().slice(0, 10);\n  const clock = () => Math.floor(Date.now() / 1000);\n  const exact = (sec) =>\n    new Date((sec + 10800) * 1000).toISOString().slice(0, 19).replace("T", " ");\n  const termName = (amount, unit) => {\n    const one = { days: "يوم", months: "شهر", years: "سنة" };\n    const many = { days: "أيام", months: "أشهر", years: "سنوات" };\n    return amount === 1\n      ? one[unit]\n      : amount + " " + (amount >= 3 && amount <= 10 ? many : one)[unit];\n  };\n  function group(name, open = false) {\n    const d = add("details");\n    d.open = open;\n    add("summary", name, "", d);\n    return d;\n  }\n  async function account() {\n    if (location.protocol === "file:") return login();\n    try {\n      current = await api("me");\n    } catch (e) {\n      if (e.status === 401) {\n        current = null;\n        return login(location.pathname === "/register" ? "register" : "login");\n      }\n      throw e;\n    }\n    const u = current;\n    $("loginText").textContent = "حسابي";\n    show(u.owner ? "حساب المالك" : "اشتراكي");\n    const timestamp = u.serverTime || clock();\n    if (["/login", "/register"].includes(location.pathname))\n      history.replaceState({}, "", "/dashboard");\n    const plans = u.periods || [];\n    const live = plans.find((p) => p.starts <= timestamp && p.ends > timestamp);\n    const next = plans.find((p) => p.starts > timestamp);\n    const selected = u.lifetime ? null : live || next || plans[0];\n    const role = u.lifetime\n      ? "دائم"\n      : live\n        ? "ساري"\n        : next\n          ? "مجدول"\n          : selected\n            ? "منتهٍ"\n            : "غير مفعّل";\n    const card = add("section", "", "planCard");\n    const top = add("div", "", "planHead", card);\n    add("b", "تفاصيل الاشتراك", "", top);\n    add("span", role, "planTag" + (u.paid ? " valid" : ""), top);\n    add("bdi", u.email, "planEmail", card).dir = "ltr";\n    const facts = (p, root) => {\n      const info = add("dl", "", "planFacts", root);\n      for (const [label, value] of [\n        ["وقت التفعيل", p.activated],\n        ["بداية الاشتراك", p.starts],\n        ["نهاية الاشتراك", p.ends],\n      ]) {\n        if (value == null) continue;\n        const pair = add("div", "", "", info);\n        add("dt", label, "", pair);\n        const time = add("time", exact(value), "", add("dd", "", "", pair));\n        time.dateTime = new Date(value * 1000).toISOString();\n        time.dir = "ltr";\n      }\n    };\n    const duration = (s) => {\n      if (s < 60) return "أقل من دقيقة";\n      const days = Math.floor(s / 86400),\n        hours = Math.floor((s % 86400) / 3600),\n        mins = Math.floor((s % 3600) / 60);\n      const unit = (count, single, dual, many) =>\n        count === 1\n          ? single\n          : count === 2\n            ? dual\n            : count + " " + (count <= 10 ? many : single);\n      return [\n        days && termName(days, "days"),\n        hours && unit(hours, "ساعة", "ساعتان", "ساعات"),\n        !days && mins && unit(mins, "دقيقة", "دقيقتان", "دقائق"),\n      ]\n        .filter(Boolean)\n        .join(" و");\n    };\n    if (selected) {\n      if (live || next) {\n        const remain = live ? live.ends - timestamp : next.starts - timestamp;\n        add(\n          "p",\n          (live ? "المتبقي " : "يبدأ بعد ") + duration(remain),\n          "planRemaining",\n          card,\n        );\n        if (live) {\n          const meter = add("progress", "", "planMeter", card);\n          meter.max = live.ends - live.starts;\n          meter.value = remain;\n          meter.setAttribute("aria-label", "المدة المتبقية من الاشتراك");\n        }\n      }\n      facts(selected, card);\n      add("small", "جميع المواعيد بتوقيت الرياض", "planZone", card);\n    } else {\n      add(\n        "p",\n        u.lifetime\n          ? "اشتراك دائم دون تاريخ انتهاء."\n          : u.used\n            ? "تحتاج إلى اشتراك لمواصلة التصدير."\n            : "لك تصدير مجاني واحد داخل التطبيق.",\n        "planHint",\n        card,\n      );\n    }\n    if (live && next)\n      add(\n        "p",\n        "الاشتراك القادم يبدأ في " + when(next.starts),\n        "planHint",\n        card,\n      );\n    const others = plans.filter((p) => p !== selected);\n    if (others.length) {\n      const list = group("فترات الاشتراك الأخرى");\n      list.className = "planList";\n      for (const p of others) {\n        add(\n          "b",\n          p.starts > timestamp\n            ? "مجدول"\n            : p.ends <= timestamp\n              ? "منتهٍ"\n              : "ساري",\n          "",\n          list,\n        );\n        facts(p, list);\n      }\n    }\n    if (u.owner)\n      button("إدارة العملاء والاشتراكات", () => users(0), "btn primary");\n    if (!u.lifetime) {\n      const activation = add("section", "", "activationBox");\n      add("h3", u.paid ? "تجديد الاشتراك" : "تفعيل الاشتراك", "", activation);\n      const codeInput = form(\n        "رمز الاشتراك",\n        u.paid ? "تفعيل رمز التجديد" : "تفعيل الاشتراك",\n        async (code) => {\n          if (!code.trim()) return notice("أدخل رمز الاشتراك.");\n          const r = await api("activate", { code });\n          codeInput.value = "";\n          await account();\n          notice(\n            r.plan?.starts > (current?.serverTime || clock())\n              ? "تم حفظ الرمز. يبدأ اشتراكك في " + when(r.plan.starts)\n              : "تم تفعيل اشتراكك بنجاح.",\n          );\n        },\n        { maxLength: 64, placeholder: "أدخل رمز التفعيل هنا" },\n      );\n      codeInput.dir = "ltr";\n      codeInput.name = "activationCode";\n      codeInput.setAttribute("autocapitalize", "characters");\n      codeInput.spellcheck = false;\n      if (codeInput.form) activation.appendChild(codeInput.form);\n      if (u.payment) add("p", u.payment, "payment", activation);\n      if (u.store && /^https:\\/\\//i.test(u.store)) {\n        const store = add("a", "شراء رمز الاشتراك ↗", "planStore", activation);\n        Object.assign(store, {\n          href: u.store,\n          target: "_blank",\n          rel: "noopener noreferrer",\n        });\n      }\n    }\n    const tools = add("div", "", "memberTools");\n    button(\n      "إنشاء رمز ربط الجهاز",\n      async () =>\n        ticket(\n          (await api("link", {})).code,\n          "أدخله في «ربط الجهاز» داخل التطبيق خلال خمس دقائق. يُستخدم مرة واحدة.",\n        ),\n      "btn outline",\n      tools,\n    );\n    const actions = add("div", "", "memberActions", tools);\n    button("تحديث الحالة", account, "plain", actions);\n    button(\n      "فصل كل الأجهزة",\n      async () => {\n        if (\n          confirm(\n            "سيتم إلغاء أي تصدير جارٍ وستحتاج إلى إعادة الربط. هل تريد المتابعة؟",\n          )\n        ) {\n          await api("unlink", {});\n          notice("فُصلت الأجهزة");\n        }\n      },\n      "plain",\n      actions,\n    );\n    button(\n      "تسجيل الخروج",\n      async () => {\n        await api("logout", {});\n        current = null;\n        search = "";\n        modal.close();\n        $("loginText").textContent = "تسجيل الدخول";\n      },\n      "plain",\n      actions,\n    );\n  }\n  function subscriptionForm() {\n    const section = group("إصدار رمز اشتراك أو تجديد");\n    const f = add("form", "", "", section);\n    function field(name, label, type, value = "", parent = f) {\n      const el = add("label", label, "", parent);\n      const box = add("input", "", "", el);\n      Object.assign(box, {\n        type,\n        required: true,\n        value,\n        name,\n        autocomplete: "off",\n      });\n      return box;\n    }\n    const email = field("customer", "بريد العميل", "email");\n    email.placeholder = "name@example.com";\n    const dates = add("div", "", "dates", f);\n    const start = field(\n      "start",\n      "أول يوم للاشتراك",\n      "date",\n      when(clock()),\n      dates,\n    );\n    const end = field(\n      "end",\n      "آخر يوم للاشتراك",\n      "date",\n      when(clock() + 29 * 86400),\n      dates,\n    );\n    const redeem = field(\n      "redeemBy",\n      "آخر يوم لاسترداد الرمز",\n      "date",\n      end.value,\n      dates,\n    );\n    function limits() {\n      end.min = start.value > when(clock()) ? start.value : when(clock());\n      if (end.value && end.value < end.min) end.value = end.min;\n      redeem.min = when(clock());\n      redeem.max = end.value;\n      if (redeem.value > redeem.max || !redeem.dataset.custom)\n        redeem.value = end.value;\n    }\n    start.onchange = end.onchange = limits;\n    redeem.onchange = () => (redeem.dataset.custom = "1");\n    limits();\n    add(\n      "p",\n      "بتوقيت الرياض، ويشمل الاشتراك يوم النهاية كاملًا. يمكن استرداد الرمز مسبقًا، ويبدأ الاشتراك في التاريخ المحدد.",\n      "",\n      f,\n    );\n    const b = add("button", "إنشاء رمز بعد استلام المبلغ", "btn primary", f);\n    b.type = "submit";\n    f.onsubmit = (e) => {\n      e.preventDefault();\n      const customer = email.value.trim().toLowerCase();\n      if (\n        !confirm(\n          "تأكيد استلام المبلغ وإصدار رمز لـ " +\n            customer +\n            "؟\\nسيُلغى الرمز السابق غير المستخدم لهذا البريد.",\n        )\n      )\n        return;\n      run(async () => {\n        const r = await api("issue", {\n          email: customer,\n          start: start.value,\n          end: end.value,\n          redeemBy: redeem.value,\n        });\n        const title =\n          "رمز " +\n          customer +\n          " من " +\n          when(r.starts) +\n          " حتى " +\n          when(r.ends - 1) +\n          "، وآخر يوم للاسترداد " +\n          when(r.claimUntil - 1) +\n          ". يظهر الرمز مرة واحدة.";\n        try {\n          search = customer;\n          await users(0);\n        } finally {\n          ticket(r.code, title);\n          modal.scrollTop = 0;\n        }\n      });\n    };\n    return (user) => {\n      section.open = true;\n      email.value = user.email;\n      start.value = when(Math.max(clock(), user.last_end || 0));\n      end.value = when(Math.max(clock(), user.last_end || 0) + 29 * 86400);\n      delete redeem.dataset.custom;\n      limits();\n      email.focus();\n      section.scrollIntoView({ block: "start" });\n    };\n  }\n  function storePanel() {\n    const section = group("رابط شراء الاشتراك");\n    const link = form(\n      "رابط متجرك أو صفحة الدفع",\n      "حفظ الرابط",\n      async (url) => {\n        const saved = await api("store", { url });\n        link.value = current.store = saved.url;\n        notice(saved.url ? "تم حفظ رابط المتجر" : "تم إخفاء رابط المتجر");\n      },\n      {\n        type: "url",\n        maxLength: 2048,\n        placeholder: "https://",\n        value: current.store || "",\n        required: false,\n      },\n    );\n    section.appendChild(link.form);\n    add(\n      "p",\n      "يظهر للعملاء في صفحة الاشتراك. اترك الحقل فارغًا لإخفائه.",\n      "",\n      section,\n    );\n  }\n  function voucherPanel() {\n    const section = group("رموز المتجر • تبدأ عند التفعيل");\n    const f = add("form", "", "", section);\n    const number = (label, value, max) => {\n      const el = add("input", "", "", add("label", label, "", f));\n      Object.assign(el, {\n        type: "number",\n        required: true,\n        min: 1,\n        max,\n        step: 1,\n        value,\n        inputMode: "numeric",\n      });\n      return el;\n    };\n    const valid = number("مهلة استرداد الرمز بالأيام", 7, 3650);\n    const amount = number("مدة الاشتراك من لحظة التفعيل", 1, 10);\n    const unit = add("select", "", "", add("label", "وحدة المدة", "", f));\n    for (const [key, text] of [\n      ["years", "سنة"],\n      ["months", "شهر"],\n      ["days", "يوم"],\n    ])\n      add("option", text, "", unit).value = key;\n    const summary = add("p", "", "kicker", f);\n    const update = () => {\n      amount.max = { years: 10, months: 120, days: 3650 }[unit.value];\n      summary.textContent =\n        "مهلة الاسترداد " +\n        termName(+valid.value, "days") +\n        " من الإصدار. يبدأ الاشتراك عند التفعيل ويستمر لمدة " +\n        termName(+amount.value, unit.value) +\n        ".";\n    };\n    f.oninput = update;\n    update();\n    add(\n      "p",\n      "كل رمز سرّي من 32 خانة. يستخدمه أول حساب يفعّله، ويظهر لك مرة واحدة فقط.",\n      "",\n      f,\n    );\n    add("button", "إنشاء رمز سرّي", "btn primary", f).type = "submit";\n    f.onsubmit = (e) => {\n      e.preventDefault();\n      run(async () => {\n        const r = await api("voucher", {\n          validDays: +valid.value,\n          amount: +amount.value,\n          unit: unit.value,\n        });\n        ticket(\n          r.code,\n          "انسخ الرمز الآن. المرجع " +\n            r.ref +\n            " • صالح للاسترداد قبل " +\n            exact(r.claimUntil) +\n            " بتوقيت الرياض. مدة الاشتراك " +\n            termName(r.amount, r.unit) +\n            " من التفعيل.",\n        );\n        modal.scrollTop = 0;\n        list.replaceChildren();\n      });\n    };\n    const list = add("div", "", "", section);\n    async function historyPage(page) {\n      const data = await api("vouchers", { page });\n      list.replaceChildren();\n      if (!data.rows.length) add("p", "لم تصدر رموزًا بعد.", "", list);\n      for (const v of data.rows) {\n        const row = add("div", "", "userrow", list);\n        add("bdi", v.ref, "", row).dir = "ltr";\n        add(\n          "p",\n          termName(v.amount, v.unit) +\n            " من التفعيل • " +\n            (v.revoked\n              ? "ملغى"\n              : v.claimed\n                ? "فعّله " + v.email + " يوم " + exact(v.claimed)\n                : v.claim_until <= clock()\n                  ? "انتهت المهلة"\n                  : "متاح حتى " + exact(v.claim_until) + " بتوقيت الرياض"),\n          "",\n          row,\n        );\n        if (!v.claimed && !v.revoked && v.claim_until > clock())\n          button(\n            "إلغاء الرمز",\n            async () => {\n              if (confirm("إلغاء الرمز غير المستخدم؟")) {\n                await api("void-voucher", { ref: v.ref });\n                await historyPage(page);\n              }\n            },\n            "plain",\n            row,\n          );\n      }\n      if (page) button("السابق", () => historyPage(page - 1), "plain", list);\n      if (data.more)\n        button("التالي", () => historyPage(page + 1), "plain", list);\n    }\n    button("عرض سجل الرموز", () => historyPage(0), "btn outline", section);\n  }\n  function coverPanel() {\n    const section = group("صورتا المقارنة في واجهة الموقع");\n    const f = add("form", "", "", section);\n    f.id = "coverForm";\n    add(\n      "p",\n      "اختر نفس اللقطة قبل التحسين وبعده، بنفس النسب. نقبل JPG أو PNG أو WebP حتى 1.9 ميغابايت لكل صورة. تُنشر الملفات مع بياناتها الأصلية.",\n      "",\n      f,\n    );\n    const fields = [\n      ["before", "قبل • الأقل دقة على اليسار"],\n      ["after", "بعد • الأعلى دقة على اليمين"],\n    ].map(([name, caption]) => {\n      const label = add("label", caption, "", f),\n        input = add("input", "", "", label),\n        preview = add("img", "", "", f);\n      Object.assign(input, {\n        required: true,\n        type: "file",\n        name,\n        accept: "image/jpeg,image/png,image/webp",\n      });\n      preview.alt = caption;\n      preview.hidden = true;\n      input.onchange = () => {\n        if (preview.src.startsWith("blob:")) URL.revokeObjectURL(preview.src);\n        preview.hidden = true;\n        const file = input.files[0];\n        if (!file) return;\n        if (file.size > 1900000) {\n          input.value = "";\n          notice("الحد الأقصى لكل صورة 1.9 ميغابايت");\n          return;\n        }\n        preview.src = URL.createObjectURL(file);\n        preview.hidden = false;\n      };\n      return { input, preview };\n    });\n    async function publish(remove) {\n      const res = await fetch("/api/cover", {\n        method: "POST",\n        headers: remove ? { "X-Frame-Remove": "1" } : {},\n        body: remove ? null : new FormData(f),\n      });\n      const r = await res.json();\n      if (!res.ok) throw Object.assign(Error(r.error), { status: res.status });\n      f.reset();\n      fields.forEach((x) => x.input.onchange());\n      window.dispatchEvent(new Event("cover-changed"));\n      notice(remove ? "تمت استعادة صورتي النشر" : "تم نشر الصورتين");\n    }\n    add("button", "نشر المقارنة", "btn primary", f).type = "submit";\n    f.onsubmit = (e) => {\n      e.preventDefault();\n      run(async () => {\n        await Promise.all(fields.map((x) => x.preview.decode()));\n        const [a, b] = fields.map(\n          (x) => x.preview.naturalWidth / x.preview.naturalHeight,\n        );\n        if (Math.abs(a / b - 1) > 0.015) {\n          notice("اختر صورتين بنفس نسبة العرض إلى الارتفاع");\n          return;\n        }\n        if (confirm("نشر الصورتين على الموقع؟")) await publish(false);\n      });\n    };\n    button(\n      "استعادة صورتي النشر",\n      async () => {\n        if (confirm("إزالة الصورتين والرجوع للنسخة المرفقة؟"))\n          await publish(true);\n      },\n      "plain",\n      section,\n    );\n  }\n  async function users(n) {\n    const data = await api("users", { search, page: n });\n    page = n;\n    show("لوحة المالك", true);\n    button("حسابي", account, "plain");\n    button("تحديث", () => users(page), "plain");\n    const metrics = add("div", "", "metrics");\n    for (const [label, key] of [\n      ["العملاء", "total"],\n      ["اشتراكات سارية", "active"],\n      ["رموز معلّقة", "pending"],\n      ["موقوفون", "blocked"],\n    ]) {\n      add(\n        "b",\n        String(data.stats[key]),\n        "",\n        add("div", label, "metric", metrics),\n      );\n    }\n    storePanel();\n    voucherPanel();\n    const issue = subscriptionForm();\n    const pay = group("تعليمات الدفع والتواصل");\n    const payment = form(\n      "السعر ووسيلة التواصل التي تظهر للعملاء",\n      "حفظ التعليمات",\n      async (text) => {\n        await api("payment", { text });\n        current.payment = text;\n        notice("تم حفظ تعليمات الدفع");\n      },\n      { value: current.payment, maxLength: 500, required: false },\n    );\n    pay.appendChild(payment.form);\n    payment.style.direction = "rtl";\n    coverPanel();\n    const query = form(\n      "البحث ببريد العميل",\n      "بحث",\n      (v) => {\n        search = v;\n        return users(0);\n      },\n      { value: search, required: false },\n    );\n    query.form.className = "search";\n    if (search)\n      button(\n        "عرض الكل",\n        () => {\n          search = "";\n          return users(0);\n        },\n        "plain",\n      );\n    if (!data.rows.length) add("p", "لا توجد حسابات مطابقة");\n    for (const u of data.rows) {\n      const row = add("div", "", "userrow"),\n        head = add("div", "", "row-head", row);\n      add("b", u.email, "", head).dir = "ltr";\n      const live = u.active_end > clock();\n      add(\n        "span",\n        u.blocked\n          ? "موقوف"\n          : u.paid\n            ? "دائم"\n            : live\n              ? "ساري حتى " + when(u.active_end - 1)\n              : u.scheduled\n                ? "مجدول"\n                : u.last_end\n                  ? "منتهٍ"\n                  : u.used\n                    ? "استخدم فرصته المجانية"\n                    : "استخدام مجاني متاح",\n        u.blocked ? "state stopped" : "state",\n        head,\n      );\n      if (u.created)\n        add(\n          "p",\n          "تاريخ التسجيل " +\n            when(u.created) +\n            "   ·   الأجهزة المتصلة " +\n            (u.device_count || 0),\n          "",\n          row,\n        );\n      if (u.activated)\n        add("p", "آخر تفعيل " + exact(u.activated) + " بتوقيت الرياض", "", row);\n      if (u.scheduled)\n        add("p", "الاشتراك القادم يبدأ في " + when(u.scheduled), "", row);\n      if (u.code_until)\n        add(\n          "p",\n          "رمز معلّق من " +\n            when(u.code_start) +\n            " إلى " +\n            when(u.code_end - 1) +\n            "، آخر يوم للاسترداد " +\n            when(u.code_until - 1),\n          "",\n          row,\n        );\n      function action(label, action) {\n        button(\n          label,\n          async () => {\n            if (!confirm(label + "\\n" + u.email + "؟")) return;\n            await api("manage", { id: u.id, action });\n            await users(page);\n            notice("تم حفظ التغيير");\n          },\n          "",\n          row,\n        );\n      }\n      if (!u.blocked && !u.paid)\n        button(\n          live || u.scheduled ? "إصدار تجديد" : "إصدار رمز",\n          () => issue(u),\n          "",\n          row,\n        );\n      if (!u.blocked)\n        button(\n          "استعادة كلمة المرور",\n          async () => {\n            if (\n              !confirm(\n                "تحقّق من هوية صاحب البريد قبل تسليمه الرمز. يتيح الرمز تعيين كلمة مرور جديدة للحساب " +\n                  u.email +\n                  ". متابعة؟",\n              )\n            )\n              return;\n            const result = await api("manage", {\n              id: u.id,\n              action: "password",\n            });\n            ticket(\n              result.code,\n              "رمز استعادة " +\n                u.email +\n                " لمرة واحدة، صالح 15 دقيقة. يختار العميل استعادة الحساب من نافذة الدخول.",\n            );\n          },\n          "",\n          row,\n        );\n      if (u.code_until) action("إلغاء الرمز", "void");\n      action(\n        u.blocked ? "إعادة الحساب" : "إيقاف الحساب",\n        u.blocked ? "resume" : "block",\n      );\n      if (u.paid || live || u.scheduled)\n        action("إلغاء كل الاشتراكات", "revoke");\n      if (u.used && !u.paid && !live && !u.scheduled)\n        action("إرجاع الاستخدام المجاني", "reset");\n      action("فصل الجلسات", "disconnect");\n    }\n    if (page) button("السابق", () => users(page - 1));\n    if (data.more) button("التالي", () => users(page + 1));\n    modal.scrollTop = 0;\n  }\n  const accountRoutes = [\n    "/account",\n    "/login",\n    "/register",\n    "/dashboard",\n    "/subscription",\n    "/activate",\n    "/owner",\n  ];\n  const open = () => {\n    modal.classList.toggle(\n      "accountPage",\n      accountRoutes.includes(location.pathname),\n    );\n    show("حساب FRAME");\n    run(async () => {\n      await account();\n      if (current?.owner && location.pathname === "/owner") await users(0);\n    });\n  };\n  $("close").onclick = () => modal.close();\n  modal.addEventListener("close", () => {\n    for (const img of panel.querySelectorAll("#coverForm img"))\n      if (img?.src.startsWith("blob:")) URL.revokeObjectURL(img.src);\n    panel.replaceChildren();\n    if (accountRoutes.includes(location.pathname))\n      history.replaceState({}, "", "/");\n  });\n  document\n    .querySelectorAll("[data-account]")\n    .forEach((b) => (b.onclick = open));\n  // Native links keep working without JavaScript and don\'t depend on login.\n  const platforms = document.querySelectorAll(".platform");\n  platforms.forEach((a) => {\n    const windows = a.getAttribute("href") === "/get/windows";\n    if (location.protocol === "file:")\n      a.href = "https://7lm.online" + a.getAttribute("href");\n    a.download = windows ? "FRAME-Vision-Windows.zip" : "FRAME-Vision.apk";\n  });\n  // For unreliable connections retrieve verified pieces, retry smaller ranges,\n  // and write to disk progressively when the browser offers a file picker.\n  if (\n    platforms.length &&\n    $("downloadStatus") &&\n    location.protocol !== "file:"\n  ) {\n    const status = $("downloadStatus");\n    const alt = add(\n      "button",\n      "انقطع تنزيل ويندوز؟ نزّله على دفعات",\n      "plain segmented",\n      status.parentElement,\n    );\n    alt.type = "button";\n    const release = {\n      filename: "FRAME-Vision-Windows.zip",\n      size: 242658286,\n      hash: "8deebd72231d93012968eeed56f98cba97ce8aa91fa9f8c19ea780ecfdd48ad1",\n      partSize: 20000000,\n      parts: [\n        "a9c4b7309297ee4e0b5a1a3803eb337215d415064e851d152d2fd4fbf9201041",\n        "7bdf41f1894963c0fa1e884906b65691ba0e5bdcee45f72fc08cdfb2f36f948b",\n        "a8e9bee13c081b97a5f7a4148fa244c3807b2a8461e103283c978615c16ead31",\n        "23147421574b75d48ef1ca4a74ecd58a13269747dc12c70eda1e0e1afa88b35b",\n        "dc5a7b43d69adc48493897bb15d21da8e3ee70a134b8e7fa38b7b01a80338ba5",\n        "40544a8b9bdafd65ffb14504346e983ae7a6d0792b88cb7388f95ac7ab87b53d",\n        "065f24f68afd2cb84d2092250ad167a0df2004634457a9c244abe50a60989a37",\n        "d6ff6fc8c980eee408817f6f04e6a64909b57c390701910b5044ade3e8d1b7d3",\n        "9ff14b74fab7c2e32751c86631a97176a6c23bb25486aeee1503921f2a4ddc2a",\n        "477bbc17f9cef77d1bfa62beef9462ca1536d95b897f727386f4c007a6a7d5c7",\n        "d6ae7869ee8c3c96c433e2c6f3865b2d706dc3a2ad31e31fc6cc9252a9dea80d",\n        "e7cb7b1011e1569fb6b04f57aafb0d5012a7dd36fe37f601ea12cbb1d835caba",\n        "b4714bf0615f6ac664dc27f78359de33c2e20efe38c04894ee4f420a062a08cd",\n      ],\n    };\n    const hex = (buf) =>\n      Array.from(new Uint8Array(buf), (v) =>\n        v.toString(16).padStart(2, "0"),\n      ).join("");\n    async function bytes(a, b) {\n      const ctrl = new AbortController();\n      const timeout = setTimeout(() => ctrl.abort(), 45000);\n      try {\n        const r = await fetch("/get/windows", {\n          headers: { range: "bytes=" + a + "-" + b },\n          signal: ctrl.signal,\n          cache: "no-store",\n        });\n        if (\n          r.status !== 206 ||\n          r.headers.get("content-range") !==\n            "bytes " + a + "-" + b + "/" + release.size ||\n          r.headers.get("x-checksum-sha256") !== release.hash\n        ) {\n          await r.body?.cancel();\n          throw Error("range");\n        }\n        const data = new Uint8Array(await r.arrayBuffer());\n        if (data.length !== b - a + 1) throw Error("size");\n        return data;\n      } finally {\n        clearTimeout(timeout);\n      }\n    }\n    alt.onclick = async () => {\n      if (alt.disabled) return;\n      alt.disabled = true;\n      let writer = null;\n      try {\n        if (window.showSaveFilePicker) {\n          const handle = await window.showSaveFilePicker({\n            suggestedName: release.filename,\n            types: [\n              { description: "ZIP", accept: { "application/zip": [".zip"] } },\n            ],\n          });\n          writer = await handle.createWritable();\n        }\n        const parts = [];\n        let cursor = 0,\n          chunkSize = 2000000;\n        for (const digest of release.parts) {\n          const part = new Uint8Array(\n            Math.min(20000000, release.size - cursor),\n          );\n          let pos = 0,\n            tries = 0;\n          while (pos < part.length) {\n            status.textContent =\n              "تنزيل ويندوز • " +\n              Math.floor((100 * cursor) / release.size) +\n              "٪";\n            try {\n              const next = await bytes(\n                cursor,\n                cursor + Math.min(chunkSize, part.length - pos) - 1,\n              );\n              part.set(next, pos);\n              pos += next.length;\n              cursor += next.length;\n              tries = 0;\n            } catch (e) {\n              if (++tries > 4) throw e;\n              chunkSize = Math.max(250000, Math.floor(chunkSize / 2));\n              await new Promise((resolve) => setTimeout(resolve, tries * 450));\n            }\n          }\n          if (hex(await crypto.subtle.digest("SHA-256", part)) !== digest)\n            throw Error("checksum");\n          if (writer) await writer.write(part);\n          else parts.push(new Blob([part]));\n        }\n        if (cursor !== release.size) throw Error("incomplete");\n        if (writer) {\n          await writer.close();\n          writer = null;\n        } else {\n          const a = document.createElement("a");\n          a.href = URL.createObjectURL(\n            new Blob(parts, { type: "application/zip" }),\n          );\n          a.download = release.filename;\n          document.body.appendChild(a);\n          a.click();\n          a.remove();\n          setTimeout(() => URL.revokeObjectURL(a.href), 120000);\n        }\n        status.textContent = "اكتمل التحقق من جميع أجزاء ويندوز.";\n      } catch (e) {\n        if (writer) await writer.abort().catch(() => {});\n        status.textContent =\n          e.name === "AbortError"\n            ? "أُلغي التنزيل."\n            : "تعذّر إكمال الملف. تحقق من الاتصال وحاول مجددًا.";\n      } finally {\n        alt.disabled = false;\n      }\n    };\n  }\n  function enter() {\n    if (accountRoutes.includes(location.pathname)) open();\n    if (location.pathname === "/download") $("download").scrollIntoView();\n  }\n  const gate = $("trialNotice");\n  let accepted = false;\n  try {\n    accepted = sessionStorage.getItem("frame-terms-1") === "yes";\n  } catch {}\n  if (gate && !accepted) {\n    const terms = $("trialText"),\n      ack = $("trialRead"),\n      proceed = $("trialAccept");\n    function check() {\n      if (terms.scrollTop + terms.clientHeight >= terms.scrollHeight - 2) {\n        ack.disabled = false;\n        $("trialHint").textContent = "أكّد اطلاعك على الشروط للمتابعة.";\n      }\n    }\n    gate.addEventListener("cancel", (e) => e.preventDefault());\n    terms.addEventListener("scroll", check, { passive: true });\n    const observer = new ResizeObserver(check);\n    gate.showModal();\n    observer.observe(terms);\n    terms.focus();\n    check();\n    ack.onchange = () => {\n      proceed.disabled = ack.disabled || !ack.checked;\n    };\n    proceed.onclick = () => {\n      if (!ack.checked || ack.disabled) return;\n      try {\n        sessionStorage.setItem("frame-terms-1", "yes");\n      } catch {}\n      observer.disconnect();\n      gate.close();\n      enter();\n    };\n  } else enter();\n})();\n';
const accountCss =
  '#panel .authModes {\n  display: grid;\n  grid-template-columns: 1fr 1fr;\n  margin: 12px 0 20px;\n  gap: 4px;\n  padding: 4px;\n  border-radius: 15px;\n  background: #070907;\n  border: 1px solid #30372e;\n}\n#panel .authModes button {\n  min-height: 46px;\n  font-size: 0.91rem;\n  padding: 6px 4px;\n  border: 0;\n  border-radius: 11px;\n  background: transparent;\n  color: var(--dim);\n  font-weight: 700;\n}\n#panel .authModes button.chosen {\n  color: var(--lime);\n  background: #212b16;\n}\n#panel .identity input {\n  margin: 4px 0 14px;\n  font-size: 16px;\n}\n#panel .identity label {\n  font-size: 0.93rem;\n}\n#panel .identity .hint {\n  font-size: 0.82rem;\n  margin: 0 0 6px;\n}\n#panel .identity .seePassword {\n  margin: 0;\n  padding: 4px 0 12px;\n  min-height: 42px;\n  color: var(--lime);\n  font-size: 0.85rem;\n}\n#panel .identity .btn:disabled {\n  opacity: 0.6;\n}\n#download .segmented {\n  grid-column: 1/-1;\n  text-align: center;\n  font-size: 0.9rem;\n  color: var(--dim);\n  padding: 10px 0;\n  min-height: 44px;\n}\n#download .segmented:hover {\n  color: var(--lime);\n}\n#download .segmented:disabled {\n  cursor: wait;\n}\n#downloadStatus {\n  overflow-wrap: anywhere;\n}\n#panel .ticket code {\n  overflow-wrap: anywhere;\n  white-space: normal;\n}\n\n#account {\n  overscroll-behavior: contain;\n  scrollbar-width: thin;\n}\n#account.accountPage::backdrop {\n  background: #060806;\n  backdrop-filter: none;\n}\n#account.accountPage:not(.wide) {\n  max-height: 96dvh;\n  width: min(96vw, 560px);\n  padding: clamp(17px, 4.8vw, 32px);\n  border-color: #283125;\n}\n#account.accountPage h2:before {\n  content: "FRAME";\n  display: block;\n  color: var(--lime);\n  font: 800 12px/1 Arial;\n  letter-spacing: 0.18em;\n  margin-bottom: 13px;\n}\n#account.accountPage h2 {\n  margin: 0 0 14px;\n}\n#panel .planCard {\n  margin: 16px 0 20px;\n  background: linear-gradient(145deg, #192116, #0c100e 76%);\n  padding: 17px 18px;\n  border: 1px solid #354032;\n  border-radius: 18px;\n}\n#panel .planHead,\n#panel .planFacts > div,\n.memberActions {\n  display: flex;\n  justify-content: space-between;\n  align-items: center;\n  gap: 6px 12px;\n  flex-wrap: wrap;\n}\n#panel .planHead b {\n  font-size: 0.99rem;\n}\n#panel .planTag {\n  border-radius: 30px;\n  padding: 2px 10px;\n  background: #303331;\n  color: #e1e5df;\n  font-size: 0.79rem;\n  white-space: nowrap;\n}\n#panel .planTag.valid {\n  color: var(--lime);\n  background: #243419;\n}\n#panel .planEmail {\n  display: block;\n  overflow-wrap: anywhere;\n  color: #b1b9ab;\n  font:\n    500 0.9rem/1.6 Arial,\n    sans-serif;\n  text-align: right;\n  margin: 6px 0;\n}\n#panel .planRemaining {\n  font-weight: 700;\n  color: var(--lime);\n  font-size: 1.08rem;\n  margin: 13px 0 6px;\n}\n#panel .planMeter {\n  display: block;\n  height: 5px;\n  width: 100%;\n  margin: 6px 0 15px;\n  border: 0;\n  appearance: none;\n  border-radius: 8px;\n  background: #30372d;\n  accent-color: var(--lime);\n  overflow: hidden;\n}\n.planMeter::-webkit-progress-bar {\n  background: #30372d;\n}\n.planMeter::-webkit-progress-value {\n  background: var(--lime);\n  border-radius: 8px;\n}\n#panel .planHint,\n#panel .activationBox p {\n  font-size: 0.88rem;\n  line-height: 1.8;\n  margin: 8px 0 0;\n  color: #d4dcd0;\n}\n#panel .planFacts {\n  margin: 12px 0 7px;\n  padding: 9px 0 0;\n  border-top: 1px solid #313a31;\n  font-size: 0.82rem;\n}\n#panel .planFacts > div {\n  min-height: 32px;\n  gap: 2px 8px;\n}\n#panel .planFacts dt {\n  color: #c1c8bf;\n}\n#panel .planFacts dd {\n  margin: 0;\n  direction: ltr;\n  font: 500 0.84rem/1.65 Arial;\n  font-variant-numeric: tabular-nums;\n}\n#panel .planZone {\n  display: block;\n  color: var(--dim);\n  font-size: 0.74rem;\n}\n#panel .planList {\n  font-size: 0.88rem;\n  margin: 0 0 14px;\n  padding: 0 0 12px;\n  border-top: none;\n}\n#panel .planList summary {\n  font-size: 0.92rem;\n  padding: 9px 0;\n  margin-bottom: 5px;\n}\n#panel .activationBox h3 {\n  font-size: 1.04rem;\n  margin: 0 0 6px;\n}\n#panel .activationBox label {\n  position: absolute;\n  clip-path: inset(50%);\n  height: 1px;\n  width: 1px;\n  overflow: hidden;\n}\n#panel .activationBox input {\n  font-size: 16px;\n  font-family: ui-monospace, monospace;\n  margin: 3px 0 6px;\n  border-color: #41493e;\n}\n#panel .activationBox input::placeholder {\n  font-family: Alex, Arial;\n  text-align: right;\n  direction: rtl;\n  color: #a3aaa1;\n  font-size: 0.9rem;\n}\n#panel .activationBox input:focus {\n  outline: 2px solid var(--lime);\n  outline-offset: 1px;\n}\n#panel .activationBox .btn,\n#panel .memberTools .btn {\n  min-height: 50px;\n  padding: 12px;\n}\n#panel .planStore {\n  display: block;\n  color: var(--lime);\n  text-decoration: underline;\n  text-underline-offset: 5px;\n  font-size: 0.87rem;\n  text-align: center;\n  padding: 9px 0;\n}\n#panel .memberTools {\n  padding-top: 10px;\n  border-top: 1px solid var(--line);\n  margin-top: 14px;\n}\n#panel .memberActions {\n  margin-top: 3px;\n  gap: 0 12px;\n}\n#panel .memberActions button {\n  margin: 0;\n  font-size: 0.8rem;\n  min-height: 44px;\n  color: #c2c7c2;\n}\n#panel .memberActions button:hover {\n  color: var(--lime);\n}\n#account #message:not(:empty) {\n  background: #24321b;\n  z-index: 3;\n}\n@media (max-width: 420px) {\n  #panel .planCard {\n    padding: 14px;\n  }\n  #panel .planFacts dd {\n    font-size: 0.79rem;\n  }\n  #panel .planFacts dt {\n    font-size: 0.76rem;\n  }\n  #panel .memberActions button {\n    font-size: 0.74rem;\n  }\n}\n';
