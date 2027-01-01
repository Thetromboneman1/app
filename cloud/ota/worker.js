// neofreebird-ota: over-the-air install page for this fork's signed X builds.
//
// Deployed and fed by cloud/scripts/ota_publish.py from the "Build, sign and
// publish X" workflow (copied from Thetromboneman1/Apollo-Reborn's apollo-ota).
// Same design as the facebook-ota worker:
//   GET  /install                      the install page; Cloudflare Access must
//                                      have signed the visitor in (checked here
//                                      too, not just at the edge)
//   GET  /d/<token>/<slug>/manifest.plist   itms-services manifest
//   GET  /d/<token>/<slug>/app.ipa          the IPA, streamed from KV chunks
//        <token> is an HMAC-signed expiry, minted by the page, valid 2 hours.
//        iOS fetches these without cookies, so they sit outside Access.
//   PUT  /u/<slug>/chunk/<buildId>/<n> upload one chunk   (x-upload-token)
//   PUT  /u/<slug>/meta                publish a build   (x-upload-token)
// Each build's chunks are keyed by its buildId, so an install that starts
// while a new build uploads keeps reading the old one. Publishing a build
// deletes the chunks of the build it replaces.
//
// Bindings: KV (namespace), APPS ("x"), TOKEN_SHA (sha256 of the upload
// token), DOWNLOAD_NAME (optional: also offer the IPA as a file), TEAM (https://<team>.cloudflareaccess.com), AUD (Access app aud).

const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const b64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const TTL = 7200;
const SLUG = /^[a-z0-9-]{1,32}$/;
const BUILD = /^[A-Za-z0-9._-]{1,64}$/;
let certs = null;
let certsAt = 0;

async function accessOK(req, env) {
  try {
    const t = req.headers.get("cf-access-jwt-assertion");
    if (!t) return false;
    const [h, p, s] = t.split(".");
    if (!s) return false;
    const hdr = JSON.parse(new TextDecoder().decode(b64u(h)));
    const pl = JSON.parse(new TextDecoder().decode(b64u(p)));
    const aud = Array.isArray(pl.aud) ? pl.aud : [pl.aud];
    if (pl.iss !== env.TEAM || !aud.includes(env.AUD) || !(pl.exp > Date.now() / 1000)) return false;
    if (!certs || Date.now() - certsAt > 3600e3) {
      certs = await (await fetch(env.TEAM + "/cdn-cgi/access/certs")).json();
      certsAt = Date.now();
    }
    const jwk = certs.keys.find((k) => k.kid === hdr.kid);
    if (!jwk) return false;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(s), enc.encode(h + "." + p));
  } catch {
    return false;
  }
}

async function hmacKey(env) {
  let k = await env.KV.get("signkey");
  if (!k) {
    k = hex(crypto.getRandomValues(new Uint8Array(32)));
    await env.KV.put("signkey", k);
  }
  return crypto.subtle.importKey("raw", enc.encode(k), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

const sig = async (env, exp) => hex(await crypto.subtle.sign("HMAC", await hmacKey(env), enc.encode("dl." + exp)));

async function sameSecret(a, b) {
  const x = enc.encode(a);
  const y = enc.encode(b);
  return x.length === y.length && crypto.subtle.timingSafeEqual(x, y);
}

async function tokenOK(env, tok) {
  const m = /^(\d+)-([0-9a-f]{64})$/.exec(tok || "");
  if (!m || Number(m[1]) < Date.now() / 1000) return false;
  return sameSecret(await sig(env, m[1]), m[2]);
}

async function uploaderOK(req, env) {
  const h = hex(await crypto.subtle.digest("SHA-256", enc.encode(req.headers.get("x-upload-token") || "")));
  return !!env.TOKEN_SHA && sameSecret(h, env.TOKEN_SHA);
}

const apps = (env) => String(env.APPS || "").split(",").map((s) => s.trim()).filter((s) => SLUG.test(s));
const getMeta = async (env, slug) => JSON.parse((await env.KV.get("meta:" + slug)) || "null");
const chunkKey = (slug, build, i) => "chunk:" + slug + ":" + build + ":" + i;
const nf = () => new Response("Not found", { status: 404 });

function validMeta(m) {
  return m && typeof m === "object" && BUILD.test(String(m.buildId || "")) && Number.isInteger(m.size) && m.size > 0
    && Number.isInteger(m.chunks) && m.chunks > 0 && typeof m.bundleId === "string" && m.bundleId.length > 0;
}

async function upload(req, env, parts) {
  if (req.method !== "PUT" || !(await uploaderOK(req, env))) return nf();
  const slug = parts[1];
  if (!apps(env).includes(slug)) return nf();
  if (parts[2] === "chunk" && parts.length === 5 && BUILD.test(parts[3]) && /^\d{1,4}$/.test(parts[4])) {
    await env.KV.put(chunkKey(slug, parts[3], parts[4]), await req.arrayBuffer());
    return new Response("ok");
  }
  if (parts[2] === "meta" && parts.length === 3) {
    let meta;
    try {
      meta = JSON.parse(await req.text());
    } catch {
      return new Response("bad meta", { status: 400 });
    }
    if (!validMeta(meta)) return new Response("bad meta", { status: 400 });
    const have = new Set((await env.KV.list({ prefix: "chunk:" + slug + ":" + meta.buildId + ":" })).keys.map((k) => k.name));
    for (let i = 0; i < meta.chunks; i++) {
      if (!have.has(chunkKey(slug, meta.buildId, i))) return new Response("missing chunk " + i, { status: 409 });
    }
    const old = await getMeta(env, slug);
    meta.publishedAt = new Date().toISOString();
    await env.KV.put("meta:" + slug, JSON.stringify(meta));
    if (old && old.buildId && old.buildId !== meta.buildId) {
      // Old links stay valid for TTL seconds; let in-flight installs finish.
      await env.KV.put("retire:" + slug + ":" + old.buildId, JSON.stringify(old), { expirationTtl: TTL + 600 });
    }
    // Sweep builds whose retirement window has passed.
    const live = new Set([meta.buildId]);
    for (const k of (await env.KV.list({ prefix: "retire:" + slug + ":" })).keys) live.add(k.name.split(":")[2]);
    for (const k of (await env.KV.list({ prefix: "chunk:" + slug + ":" })).keys) {
      if (!live.has(k.name.split(":")[2])) await env.KV.delete(k.name);
    }
    return new Response("ok");
  }
  return nf();
}

async function download(req, env, parts, base) {
  const [, tok, slug, file] = parts;
  if (!(await tokenOK(env, tok))) return new Response("Link expired. Reload the install page.", { status: 403 });
  if (!apps(env).includes(slug) || parts.length !== 4) return nf();
  const meta = await getMeta(env, slug);
  if (!meta) return new Response("Not ready", { status: 503 });
  const dl = base + "/d/" + tok + "/" + slug;
  if (file === "manifest.plist") {
    const x = '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>items</key><array><dict><key>assets</key><array><dict><key>kind</key><string>software-package</string><key>url</key><string>' + esc(dl) + '/app.ipa</string></dict></array><key>metadata</key><dict><key>bundle-identifier</key><string>' + esc(meta.bundleId) + '</string><key>bundle-version</key><string>' + esc(meta.bundleVersion || meta.version || "1") + '</string><key>kind</key><string>software</string><key>title</key><string>' + esc(meta.title || "X") + "</string></dict></dict></array></dict></plist>";
    return new Response(x, { headers: { "content-type": "application/xml", "cache-control": "no-store" } });
  }
  if (file === "app.ipa") {
    const headers = { "content-type": "application/octet-stream", "content-length": String(meta.size), "cache-control": "no-store" };
    if (env.DOWNLOAD_NAME && new URL(req.url).searchParams.has("save")) headers["content-disposition"] = 'attachment; filename="' + env.DOWNLOAD_NAME + '"';
    if (req.method === "HEAD") return new Response(null, { headers });
    const { readable, writable } = new FixedLengthStream(meta.size);
    (async () => {
      const w = writable.getWriter();
      try {
        for (let i = 0; i < meta.chunks; i++) {
          const c = await env.KV.get(chunkKey(slug, meta.buildId, i), "arrayBuffer");
          if (!c) throw new Error("missing chunk " + i);
          await w.write(new Uint8Array(c));
        }
        await w.close();
      } catch (e) {
        await w.abort(e);
      }
    })();
    return new Response(readable, { headers });
  }
  return nf();
}

async function page(req, env, base) {
  if (!(await accessOK(req, env))) return new Response("Forbidden", { status: 403 });
  const exp = Math.floor(Date.now() / 1000) + TTL;
  const tok = exp + "-" + (await sig(env, String(exp)));
  let rows = "";
  for (const slug of apps(env)) {
    const meta = await getMeta(env, slug);
    if (!meta) continue;
    const link = "itms-services://?action=download-manifest&url=" + encodeURIComponent(base + "/d/" + tok + "/" + slug + "/manifest.plist");
    const when = meta.publishedAt ? new Date(meta.publishedAt).toUTCString().replace(" GMT", " UTC") : "";
    rows += "<section><h2>" + esc(meta.title || slug) + "</h2><p>Version " + esc(meta.version || "?") + " (" + esc(meta.build || "?") + ")"
      + (when ? "<br>Built " + esc(when) : "") + (meta.note ? "<br>" + esc(meta.note) : "")
      + "</p>" + (env.DOWNLOAD_NAME ? '<a href="' + esc(base + "/d/" + tok + "/" + slug + "/app.ipa?save=1") + '">Download IPA</a><br>' : "")
      + '<a href="' + link + '">Install ' + esc(meta.title || slug) + "</a></section>";
  }
  const html = '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Install ' + esc(env.PAGE_TITLE || "X") + "</title>"
    + "<style>body{font:17px -apple-system,system-ui;margin:0;padding:32px 16px;text-align:center;background:#fff;color:#111}@media(prefers-color-scheme:dark){body{background:#000;color:#eee}}section{margin:0 auto 36px;max-width:420px}h2{margin-bottom:4px}a{display:inline-block;margin-top:12px;padding:14px 28px;border-radius:12px;background:#ff4500;color:#fff;text-decoration:none;font-weight:600}p{color:#888;margin:4px 0}</style>"
    + (rows || "<p>Nothing uploaded yet.</p>") + "<p>" + (env.PAGE_TIP ? esc(env.PAGE_TIP) : "Delete the installed copy first: iOS stops the download when one is there.<br>Deleting it signs you out and erases its settings.") + "<br>Buttons work for 2 hours; reload the page for fresh ones.</p>";
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer" } });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const parts = url.pathname.split("/").filter(Boolean);
    const base = url.origin;
    if (parts[0] === "u") return upload(req, env, parts);
    if (req.method !== "GET" && req.method !== "HEAD") return nf();
    if (parts[0] === "d") return download(req, env, parts, base);
    if (parts[0] === "install" && parts.length === 1) return page(req, env, base);
    return nf();
  },
};
