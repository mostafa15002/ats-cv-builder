"use strict";
/*
 * ATS CV Builder + Published CVs server.
 * - Node.js built-in HTTP server (no framework).
 * - Postgres when DATABASE_URL is set (Render). Otherwise a local JSON file
 *   store for development/testing only (data/dev-cvs.json, git-ignored).
 * - Owner passwords are never stored, logged, or returned in plaintext:
 *   scrypt hash + per-CV random salt, timingSafeEqual verification.
 */
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const MAX_BODY = 512 * 1024;
const GENERIC_AUTH_ERROR = "كلمة المرور غير صحيحة.";

/* ---------------- password hashing (scrypt, per-CV salt) ---------------- */
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return { salt: salt.toString("hex"), hash: hash.toString("hex") };
}
function verifyPassword(password, saltHex, hashHex) {
  try {
    const expected = Buffer.from(hashHex, "hex");
    const actual = crypto.scryptSync(password, Buffer.from(saltHex, "hex"), expected.length, { N: 16384, r: 8, p: 1 });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

/* ---------------- rate limiting (failed password attempts) ---------------- */
const attempts = new Map(); // key -> {count, firstAt}
const RATE_MAX = 5;
const RATE_WINDOW_MS = 15 * 60 * 1000;
function rateLimited(key) {
  const rec = attempts.get(key);
  if (!rec) return false;
  if (Date.now() - rec.firstAt > RATE_WINDOW_MS) { attempts.delete(key); return false; }
  return rec.count >= RATE_MAX;
}
function recordFailure(key) {
  const now = Date.now();
  const rec = attempts.get(key);
  if (!rec || now - rec.firstAt > RATE_WINDOW_MS) attempts.set(key, { count: 1, firstAt: now });
  else rec.count += 1;
}
function clearFailures(key) { attempts.delete(key); }

/* ---------------- storage ---------------- */
function buildSearchText(cv) {
  const parts = [];
  const p = (cv && cv.personal) || {};
  parts.push(p.name, p.title, p.location, cv && cv.summary);
  for (const list of ["experience", "skills", "education", "projects", "certifications", "languages", "custom"]) {
    for (const item of (cv && cv[list]) || []) {
      if (item && typeof item === "object") parts.push(...Object.values(item).filter((v) => typeof v === "string"));
    }
  }
  return parts.filter(Boolean).join(" ").toLowerCase().slice(0, 20000);
}

class FileStore {
  // DEV ONLY fallback when DATABASE_URL is not set. Never used on Render.
  constructor() {
    this.file = path.join(__dirname, "data", "dev-cvs.json");
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    this.rows = [];
    try { this.rows = JSON.parse(fs.readFileSync(this.file, "utf8")); } catch { this.rows = []; }
  }
  save() { fs.writeFileSync(this.file, JSON.stringify(this.rows)); }
  async list(q) {
    const needle = (q || "").trim().toLowerCase();
    return this.rows
      .filter((r) => !needle || r.search_text.includes(needle))
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at))
      .slice(0, 200);
  }
  async get(id) { return this.rows.find((r) => r.id === id) || null; }
  async insert(row) { this.rows.push(row); this.save(); }
  async update(row) {
    const i = this.rows.findIndex((r) => r.id === row.id);
    if (i >= 0) this.rows[i] = row;
    this.save();
  }
  async remove(id) { this.rows = this.rows.filter((r) => r.id !== id); this.save(); }
}

class PgStore {
  constructor(url) {
    const { Pool } = require("pg");
    this.pool = new Pool({
      connectionString: url,
      ssl: /sslmode=require/.test(url) ? { rejectUnauthorized: false } : undefined,
    });
  }
  async init() {
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS cvs (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        title TEXT NOT NULL DEFAULT '',
        search_text TEXT NOT NULL DEFAULT '',
        cv JSONB NOT NULL,
        options JSONB NOT NULL DEFAULT '{}'::jsonb,
        pw_salt TEXT NOT NULL,
        pw_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
  }
  async list(q) {
    const needle = (q || "").trim().toLowerCase();
    const { rows } = needle
      ? await this.pool.query(
          "SELECT * FROM cvs WHERE search_text LIKE $1 ORDER BY updated_at DESC LIMIT 200",
          ["%" + needle.replace(/[%_\\]/g, "\\$&") + "%"])
      : await this.pool.query("SELECT * FROM cvs ORDER BY updated_at DESC LIMIT 200");
    return rows.map(normalizeRow);
  }
  async get(id) {
    const { rows } = await this.pool.query("SELECT * FROM cvs WHERE id = $1", [id]);
    return rows[0] ? normalizeRow(rows[0]) : null;
  }
  async insert(r) {
    await this.pool.query(
      `INSERT INTO cvs (id,name,title,search_text,cv,options,pw_salt,pw_hash,created_at,updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [r.id, r.name, r.title, r.search_text, JSON.stringify(r.cv), JSON.stringify(r.options),
       r.pw_salt, r.pw_hash, r.created_at, r.updated_at]);
  }
  async update(r) {
    await this.pool.query(
      `UPDATE cvs SET name=$2,title=$3,search_text=$4,cv=$5,options=$6,pw_salt=$7,pw_hash=$8,updated_at=$9 WHERE id=$1`,
      [r.id, r.name, r.title, r.search_text, JSON.stringify(r.cv), JSON.stringify(r.options),
       r.pw_salt, r.pw_hash, r.updated_at]);
  }
  async remove(id) { await this.pool.query("DELETE FROM cvs WHERE id = $1", [id]); }
}
function normalizeRow(r) {
  return {
    ...r,
    cv: typeof r.cv === "string" ? JSON.parse(r.cv) : r.cv,
    options: typeof r.options === "string" ? JSON.parse(r.options) : (r.options || {}),
    created_at: new Date(r.created_at).toISOString(),
    updated_at: new Date(r.updated_at).toISOString(),
  };
}

let store;
let storeReady;
if (process.env.DATABASE_URL) {
  store = new PgStore(process.env.DATABASE_URL);
  storeReady = store.init();
} else {
  console.log("DATABASE_URL not set: using DEV-ONLY local file store (data/dev-cvs.json).");
  store = new FileStore();
  storeReady = Promise.resolve();
}

/* ---------------- helpers ---------------- */
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error("too_large")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); }
      catch { reject(new Error("bad_json")); }
    });
    req.on("error", reject);
  });
}
function cleanOptions(o) {
  o = o && typeof o === "object" ? o : {};
  return {
    phone: o.phone === true,           // hidden by default
    email: o.email !== false,
    links: o.links !== false,
    available: o.available === true,
    downloads: o.downloads !== false,
  };
}
function publicCv(row) {
  // Strip contact fields the owner chose to hide BEFORE sending anything out.
  const cv = JSON.parse(JSON.stringify(row.cv));
  const o = cleanOptions(row.options);
  cv.personal = cv.personal || {};
  if (!o.phone) cv.personal.phone = "";
  if (!o.email) cv.personal.email = "";
  if (!o.links) { cv.personal.linkedin = ""; cv.personal.website = ""; cv.personal.extraLink = ""; }
  return { id: row.id, cv, options: o, updated_at: row.updated_at };
}
function listItem(row) {
  const o = cleanOptions(row.options);
  return {
    id: row.id,
    name: row.name,
    title: row.title,
    location: (row.cv.personal && row.cv.personal.location) || "",
    available: o.available,
    updated_at: row.updated_at,
  };
}
function validCv(cv) {
  return cv && typeof cv === "object" && cv.personal && typeof cv.personal === "object" &&
    typeof cv.personal.name === "string" && cv.personal.name.trim().length > 0 &&
    JSON.stringify(cv).length <= 256 * 1024;
}
function clientIp(req) {
  return String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
}

/* ---------------- API ---------------- */
async function handleApi(req, res, url) {
  const parts = url.pathname.split("/").filter(Boolean); // ["api","cvs", id?, action?]
  if (parts[1] !== "cvs") return sendJson(res, 404, { error: "غير موجود." });

  // GET /api/cvs?q=
  if (req.method === "GET" && parts.length === 2) {
    const rows = await store.list(url.searchParams.get("q") || "");
    return sendJson(res, 200, { cvs: rows.map(listItem) });
  }
  // POST /api/cvs  {cv, options, password}
  if (req.method === "POST" && parts.length === 2) {
    const body = await readBody(req);
    if (!validCv(body.cv)) return sendJson(res, 400, { error: "بيانات السيرة ناقصة: الاسم مطلوب." });
    if (typeof body.password !== "string" || body.password.length < 8)
      return sendJson(res, 400, { error: "كلمة المرور لازم تكون ٨ حروف أو أرقام على الأقل." });
    const { salt, hash } = hashPassword(body.password);
    const now = new Date().toISOString();
    const row = {
      id: crypto.randomUUID(),
      name: body.cv.personal.name.trim(),
      title: String(body.cv.personal.title || "").trim(),
      search_text: buildSearchText(body.cv),
      cv: body.cv,
      options: cleanOptions(body.options),
      pw_salt: salt, pw_hash: hash,
      created_at: now, updated_at: now,
    };
    await store.insert(row);
    return sendJson(res, 201, { id: row.id });
  }

  const id = parts[2];
  if (!id) return sendJson(res, 404, { error: "غير موجود." });

  // GET /api/cvs/:id  (public view, hidden contact fields stripped)
  if (req.method === "GET" && parts.length === 3) {
    const row = await store.get(id);
    if (!row) return sendJson(res, 404, { error: "السيرة غير موجودة." });
    return sendJson(res, 200, publicCv(row));
  }

  // Authenticated owner actions: verify / update / delete.
  const isVerify = req.method === "POST" && parts[3] === "verify";
  const isUpdate = req.method === "PUT" && parts.length === 3;
  const isDelete = req.method === "DELETE" && parts.length === 3;
  if (isVerify || isUpdate || isDelete) {
    const key = clientIp(req) + "|" + id;
    if (rateLimited(key))
      return sendJson(res, 429, { error: "محاولات كتير غلط. استنى شوية وحاول تاني." });
    const body = await readBody(req);
    const row = await store.get(id);
    const password = typeof body.password === "string" ? body.password : "";
    if (!row || !password || !verifyPassword(password, row.pw_salt, row.pw_hash)) {
      recordFailure(key);
      return sendJson(res, 401, { error: GENERIC_AUTH_ERROR });
    }
    clearFailures(key);
    if (isVerify) {
      // Owner gets the full CV (including hidden fields) to edit it.
      return sendJson(res, 200, { id: row.id, cv: row.cv, options: cleanOptions(row.options) });
    }
    if (isDelete) {
      await store.remove(id);
      return sendJson(res, 200, { ok: true });
    }
    // update
    if (!validCv(body.cv)) return sendJson(res, 400, { error: "بيانات السيرة ناقصة: الاسم مطلوب." });
    row.cv = body.cv;
    row.options = cleanOptions(body.options);
    row.name = body.cv.personal.name.trim();
    row.title = String(body.cv.personal.title || "").trim();
    row.search_text = buildSearchText(body.cv);
    row.updated_at = new Date().toISOString();
    if (typeof body.newPassword === "string" && body.newPassword.length > 0) {
      if (body.newPassword.length < 8)
        return sendJson(res, 400, { error: "كلمة المرور الجديدة لازم تكون ٨ حروف أو أرقام على الأقل." });
      const { salt, hash } = hashPassword(body.newPassword);
      row.pw_salt = salt; row.pw_hash = hash;
    }
    await store.update(row);
    return sendJson(res, 200, { ok: true, id: row.id });
  }

  return sendJson(res, 405, { error: "طريقة غير مدعومة." });
}

/* ---------------- static files ---------------- */
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png", ".jpg": "image/jpeg", ".svg": "image/svg+xml",
  ".ico": "image/x-icon", ".txt": "text/plain; charset=utf-8",
};
function serveStatic(req, res, url) {
  let pathname = decodeURIComponent(url.pathname);
  if (pathname === "/") pathname = "/index.html";
  const filePath = path.normalize(path.join(PUBLIC_DIR, pathname));
  if (!filePath.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end("Forbidden"); }
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" }); return res.end("غير موجود"); }
    res.writeHead(200, {
      "Content-Type": MIME[path.extname(filePath)] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  // Log method + path only (no query string, never any body/password).
  res.on("finish", () => console.log(req.method, url.pathname, res.statusCode));
  try {
    await storeReady;
    if (url.pathname === "/healthz") return sendJson(res, 200, { ok: true });
    if (url.pathname.startsWith("/api/")) return await handleApi(req, res, url);
    return serveStatic(req, res, url);
  } catch (err) {
    if (err && err.message === "too_large") return sendJson(res, 413, { error: "الحجم كبير زيادة." });
    if (err && err.message === "bad_json") return sendJson(res, 400, { error: "بيانات غير صالحة." });
    console.error("server error:", err && err.message);
    if (!res.headersSent) sendJson(res, 500, { error: "حصل خطأ في الخادم. حاول تاني." });
  }
});

server.listen(PORT, () => console.log("Listening on port", PORT));
