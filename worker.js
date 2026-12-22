// Guild Chat server. Secrets (set in Cloudflare): BOT_TOKEN, GROUP_ID
const MAX_LEN = 500, KEEP = 500, SESSION_DAYS = 7;
const enc = new TextEncoder();
let ready = false, jwks = null;

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const fail = (error, status) => json({ error }, status);
const now = () => Math.floor(Date.now() / 1000);
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const unjson = s => JSON.parse(new TextDecoder().decode(unb64(s)));

async function sign(env, text) {
  const key = await crypto.subtle.importKey("raw", enc.encode(env.BOT_TOKEN), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64(await crypto.subtle.sign("HMAC", key, enc.encode(text)));
}
const same = (a, b) => {
  if (typeof a !== "string" || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
};

async function tg(env, method, body) {
  const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return r.json();
}
async function isAdmin(env, uid) {
  if (!env.GROUP_ID) return false;
  const r = await tg(env, "getChatMember", { chat_id: env.GROUP_ID, user_id: Number(uid) });
  return r.ok && ["creator", "administrator"].includes(r.result.status);
}

async function setup(db) {
  if (ready) return;
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, tg_id INTEGER UNIQUE, uid TEXT, name TEXT, text TEXT, reply_id INTEGER, web INTEGER, deleted INTEGER DEFAULT 0, at INTEGER)"),
    db.prepare("CREATE INDEX IF NOT EXISTS by_user ON messages(uid, at)"),
    db.prepare("CREATE TABLE IF NOT EXISTS bans(uid TEXT PRIMARY KEY, at INTEGER)")
  ]);
  for (const col of ["kind", "file_id", "send_id", "send_type", "cap"])
    await db.prepare(`ALTER TABLE messages ADD COLUMN ${col} TEXT`).run().catch(() => {});
  // animated stickers saved earlier as still pictures
  await db.prepare("UPDATE messages SET kind='tgs', file_id=send_id WHERE send_type='sticker' AND kind='img' AND file_id IS NOT send_id").run();
  ready = true;
}
const banned = async (db, uid) => !!(await db.prepare("SELECT 1 FROM bans WHERE uid=?").bind(uid).first());
const trim = db => db.prepare("DELETE FROM messages WHERE id <= (SELECT MAX(id) FROM messages) - ?").bind(KEEP).run();

// ---------- Login ----------
async function newNonce(env) {
  const t = `${now()}.${crypto.randomUUID()}`;
  return `${t}.${await sign(env, "nonce." + t)}`;
}
async function goodNonce(env, n) {
  const [at, rand, sig] = String(n).split(".");
  return now() - Number(at) < 1800 && same(sig, await sign(env, `nonce.${at}.${rand}`));
}
async function verifyIdToken(env, token) {
  const [h, p, s] = String(token).split(".");
  const head = unjson(h), claims = unjson(p);
  if (head.alg !== "RS256") throw new Error("bad alg");
  let jwk = jwks?.find(k => k.kid === head.kid);
  if (!jwk) {
    jwks = (await (await fetch("https://oauth.telegram.org/.well-known/jwks.json")).json()).keys;
    jwk = jwks.find(k => k.kid === head.kid);
  }
  if (!jwk) throw new Error("unknown key");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, unb64(s), enc.encode(`${h}.${p}`))) throw new Error("bad signature");
  if (claims.iss !== "https://oauth.telegram.org") throw new Error("bad issuer");
  if (![].concat(claims.aud).map(String).includes(env.CLIENT_ID)) throw new Error("bad audience");
  if (!(claims.exp > now())) throw new Error("expired");
  if (!await goodNonce(env, claims.nonce)) throw new Error("bad nonce");
  if (!claims.id) throw new Error("no user id");
  return claims;
}
async function session(env, request) {
  const [body, sig] = (request.headers.get("authorization") || "").replace("Bearer ", "").split(".");
  if (!body || !same(sig, await sign(env, "session." + body))) return null;
  const s = unjson(body);
  return s.exp > now() ? s : null;
}

// ---------- Stickers, GIFs, photos ----------
// Signed link: the bot token never reaches the visitor. Changes once a day, so phones can cache it.
async function fileUrl(env, id) {
  const exp = (Math.floor(now() / 86400) + 2) * 86400;
  return `/api/file?m=${id}&e=${exp}&s=${await sign(env, `file.${id}.${exp}`)}`;
}
async function file(request, env, url) {
  const id = url.searchParams.get("m"), exp = url.searchParams.get("e");
  if (!(Number(exp) > now()) || !same(url.searchParams.get("s"), await sign(env, `file.${id}.${exp}`))) return fail("no", 403);
  const row = await env.DB.prepare("SELECT file_id FROM messages WHERE id=? AND deleted=0").bind(Number(id)).first();
  if (!row?.file_id) return fail("Not found.", 404);
  const info = await tg(env, "getFile", { file_id: row.file_id });
  if (!info.ok) return fail("File unavailable.", 404);
  const range = request.headers.get("range");
  const r = await fetch(`https://api.telegram.org/file/bot${env.BOT_TOKEN}/${info.result.file_path}`, { headers: range ? { range } : {} });
  if (!r.ok) return fail("File unavailable.", 404);
  const ext = info.result.file_path.split(".").pop().toLowerCase();
  const headers = new Headers({
    "content-type": { webp: "image/webp", webm: "video/webm", mp4: "video/mp4", jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png" }[ext] || "application/octet-stream",
    "cache-control": "private, max-age=86400", "x-content-type-options": "nosniff", "accept-ranges": "bytes" });
  for (const h of ["content-range", "content-length"]) if (r.headers.get(h)) headers.set(h, r.headers.get(h));
  return new Response(r.body, { status: r.status, headers });
}
function media(m) {
  const s = m.sticker;
  if (s) {
    return { kind: s.is_video ? "video" : s.is_animated ? "tgs" : "img", file_id: s.file_id,
      send_id: s.file_id, send_type: "sticker", label: `Sticker ${s.emoji || ""}`.trim() };
  }
  if (m.animation) return { kind: "video", file_id: m.animation.file_id, send_id: m.animation.file_id, send_type: "gif", label: "GIF" };
  if (m.photo) return { kind: "img", file_id: m.photo.at(-1).file_id, label: "Photo" };
  return null;
}

// ---------- Website API ----------
async function api(request, env, url) {
  const db = env.DB, path = url.pathname, post = request.method === "POST";
  if (!env.BOT_TOKEN) return fail("Chat is not set up yet.", 503);

  if (path === "/api/config") return json({ clientId: Number(env.CLIENT_ID), nonce: await newNonce(env) });

  if (path === "/api/setup") {
    const r = await tg(env, "setWebhook", {
      url: `${url.origin}/api/telegram`,
      secret_token: await sign(env, "webhook"),
      allowed_updates: ["message", "edited_message"] });
    return json({ webhook: r.ok ? "connected" : r.description, group: env.GROUP_ID ? "set" : "not set yet" });
  }

  if (path === "/api/telegram" && post) {
    if (!same(request.headers.get("x-telegram-bot-api-secret-token"), await sign(env, "webhook"))) return fail("no", 403);
    await onTelegram(env, await request.json());
    return json({ ok: true });
  }

  if (path === "/api/login" && post) {
    let c;
    try { c = await verifyIdToken(env, (await request.json()).id_token); }
    catch { return fail("Login could not be verified. Try again.", 401); }
    const uid = String(c.id);
    if (await banned(db, uid)) return fail("You are banned from this chat.", 403);
    const body = b64(enc.encode(JSON.stringify({
      uid, name: String(c.name || c.preferred_username || "Member").slice(0, 64), exp: now() + SESSION_DAYS * 86400 })));
    return json({ token: `${body}.${await sign(env, "session." + body)}`, admin: await isAdmin(env, uid) });
  }

  if (path === "/api/file" && !post) return file(request, env, url);

  // Everything below needs a logged-in, not banned visitor
  const me = await session(env, request);
  if (!me) return fail("Please log in.", 401);
  if (await banned(db, me.uid)) return fail("You are banned from this chat.", 403);
  if (!env.GROUP_ID) return fail("Chat is not set up yet.", 503);

  if (path === "/api/messages" && !post) {
    const { results } = await db.prepare(
      "SELECT m.id, m.uid, m.name, m.text, m.web, m.at, m.kind, m.file_id, m.send_type, m.cap, r.name AS rname, r.text AS rtext FROM messages m " +
      "LEFT JOIN messages r ON r.id = m.reply_id AND r.deleted = 0 WHERE m.deleted = 0 ORDER BY m.id DESC LIMIT 50").all();
    const messages = await Promise.all(results.reverse().map(async ({ uid, file_id, ...m }) => (
      { ...m, mine: uid === me.uid, url: file_id ? await fileUrl(env, m.id) : null })));
    return json({ messages });
  }

  // Stickers and GIFs already shared in the group, to send again
  if (path === "/api/tray" && !post) {
    const { results } = await db.prepare(
      "SELECT MAX(id) AS id, kind, send_type FROM messages WHERE deleted=0 AND send_type IS NOT NULL AND file_id IS NOT NULL " +
      "GROUP BY send_id ORDER BY id DESC LIMIT 24").all();
    return json({ items: await Promise.all(results.map(async m => ({ ...m, url: await fileUrl(env, m.id) }))) });
  }

  if (path === "/api/send" && post) {
    const input = await request.json().catch(() => ({}));
    const src = input.sticker ? await db.prepare("SELECT text, kind, file_id, send_id, send_type FROM messages WHERE id=? AND deleted=0 AND send_type IS NOT NULL").bind(Number(input.sticker)).first() : null;
    if (input.sticker && !src) return fail("That sticker is gone.", 404);
    const text = src ? src.text : String(input.text || "").trim();
    if (!text || text.length > MAX_LEN) return fail(`Write 1 to ${MAX_LEN} characters.`, 400);
    if (!src && /(https?:\/\/|www\.|t\.me\/)/i.test(text) && !await isAdmin(env, me.uid)) return fail("Links are not allowed.", 400);
    const parent = input.reply ? await db.prepare("SELECT id, tg_id FROM messages WHERE id=? AND deleted=0").bind(Number(input.reply)).first() : null;
    const t = now();
    // One statement, so two fast taps cannot slip past the limits
    const added = await db.prepare(
      "INSERT INTO messages(uid, name, text, reply_id, web, at, kind, file_id, send_id, send_type) SELECT ?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9 WHERE " +
      "NOT EXISTS(SELECT 1 FROM messages WHERE uid=?1 AND at > ?5-3) AND " +
      "(SELECT COUNT(*) FROM messages WHERE uid=?1 AND at > ?5-60) < 8 AND " +
      "(SELECT COUNT(*) FROM messages WHERE web=1 AND at > ?5-60) < 18 AND " +
      "NOT EXISTS(SELECT 1 FROM messages WHERE uid=?1 AND text=?3 AND send_id IS ?8 AND at > ?5-60)")
      .bind(me.uid, me.name, text, parent?.id ?? null, t, src?.kind ?? null, src?.file_id ?? null, src?.send_id ?? null, src?.send_type ?? null).run();
    if (!added.meta.changes) return fail("Slow down. Wait a moment and don't repeat messages.", 429);
    const id = added.meta.last_row_id;
    const replyTo = parent?.tg_id ? { reply_parameters: { message_id: parent.tg_id, allow_sending_without_reply: true } } : {};
    const who = `${me.name} (web)`;
    // Stickers have no caption, so the sender's name goes on a label under the sticker
    const sent = !src ? await tg(env, "sendMessage", { chat_id: env.GROUP_ID, text: `${who}:\n${text}`, link_preview_options: { is_disabled: true }, ...replyTo })
      : src.send_type === "gif" ? await tg(env, "sendAnimation", { chat_id: env.GROUP_ID, animation: src.send_id, caption: who, ...replyTo })
      : await tg(env, "sendSticker", { chat_id: env.GROUP_ID, sticker: src.send_id, reply_markup: { inline_keyboard: [[{ text: who, callback_data: "x" }]] }, ...replyTo });
    if (!sent.ok) {
      await db.prepare("DELETE FROM messages WHERE id=?").bind(id).run();
      return fail("Telegram did not accept the message. Try again.", 502);
    }
    await db.prepare("UPDATE messages SET tg_id=? WHERE id=?").bind(sent.result.message_id, id).run();
    await trim(db);
    return json({ ok: true });
  }

  if ((path === "/api/delete" || path === "/api/ban") && post) {
    if (!await isAdmin(env, me.uid)) return fail("Admins only.", 403);
    const { id } = await request.json().catch(() => ({}));
    const m = await db.prepare("SELECT id, tg_id, uid FROM messages WHERE id=?").bind(Number(id)).first();
    if (!m) return fail("Message not found.", 404);
    if (path === "/api/delete") {
      await db.prepare("UPDATE messages SET deleted=1 WHERE id=?").bind(m.id).run();
      const r = m.tg_id ? await tg(env, "deleteMessage", { chat_id: env.GROUP_ID, message_id: m.tg_id }) : { ok: true };
      return json({ ok: true, inGroup: r.ok });
    }
    if (!m.uid || await isAdmin(env, m.uid)) return fail("This sender cannot be banned.", 400);
    await ban(env, m.uid);
    await tg(env, "sendMessage", { chat_id: env.GROUP_ID, text: `Banned a member from the website. To undo: /unban ${m.uid}` });
    return json({ ok: true });
  }
  return fail("Not found.", 404);
}

async function ban(env, uid) {
  await env.DB.prepare("INSERT OR IGNORE INTO bans(uid, at) VALUES(?, ?)").bind(uid, now()).run();
  await tg(env, "banChatMember", { chat_id: env.GROUP_ID, user_id: Number(uid) });
}

// ---------- Telegram group -> website ----------
async function onTelegram(env, update) {
  const m = update.message || update.edited_message;
  if (!m) return;
  const db = env.DB, chat = m.chat.id;
  const say = text => tg(env, "sendMessage", { chat_id: chat, text });
  const [cmd, arg] = (m.text || "").split(/\s+/);
  const command = cmd?.startsWith("/") ? cmd.split("@")[0] : null;

  if (!env.GROUP_ID) {
    if (command === "/id") await say(`Group ID: ${chat}`);
    return;
  }
  if (String(chat) !== String(env.GROUP_ID)) return;

  const anonymous = m.sender_chat?.id === chat;
  if (["/id", "/del", "/ban", "/unban"].includes(command)) {
    if (!anonymous && !await isAdmin(env, m.from.id)) return;
    if (command === "/id") return void await say(`Group ID: ${chat}`);
    if (command === "/unban") {
      if (!/^\d+$/.test(arg || "")) return void await say("Use: /unban USER_ID");
      await db.prepare("DELETE FROM bans WHERE uid=?").bind(arg).run();
      await tg(env, "unbanChatMember", { chat_id: chat, user_id: Number(arg), only_if_banned: true });
      return void await say("Unbanned.");
    }
    const target = m.reply_to_message;
    if (!target) return void await say(`Reply to a message with ${command}`);
    const row = await db.prepare("SELECT id, uid, web FROM messages WHERE tg_id=?").bind(target.message_id).first();
    if (command === "/del") {
      if (row) await db.prepare("UPDATE messages SET deleted=1 WHERE id=?").bind(row.id).run();
      await tg(env, "deleteMessage", { chat_id: chat, message_id: target.message_id });
      await tg(env, "deleteMessage", { chat_id: chat, message_id: m.message_id });
      return;
    }
    const uid = row?.web ? row.uid : (target.from && !target.from.is_bot ? String(target.from.id) : null);
    if (!uid || await isAdmin(env, uid)) return void await say("This sender cannot be banned.");
    await ban(env, uid);
    return void await say(`Banned. To undo: /unban ${uid}`);
  }
  if (command) return;

  const md = media(m);
  const other = ["video", "video_note", "voice", "audio", "document", "poll"].find(k => m[k]);
  const text = (md?.label || m.text || [other && `[${other}]`, m.caption].filter(Boolean).join(" ")).slice(0, 2000);
  if (!text) return;

  if (update.edited_message) {
    await db.prepare("UPDATE messages SET text=?, cap=? WHERE tg_id=? AND web=0").bind(text, m.caption ?? null, m.message_id).run();
    return;
  }
  const name = anonymous ? m.chat.title : [m.from.first_name, m.from.last_name].filter(Boolean).join(" ");
  const parent = m.reply_to_message ? await db.prepare("SELECT id FROM messages WHERE tg_id=?").bind(m.reply_to_message.message_id).first() : null;
  await db.prepare("INSERT OR IGNORE INTO messages(tg_id, uid, name, text, reply_id, web, at, kind, file_id, send_id, send_type, cap) VALUES(?,?,?,?,?,0,?,?,?,?,?,?)")
    .bind(m.message_id, anonymous ? null : String(m.from.id), name, text, parent?.id ?? null, m.date,
      md?.kind ?? null, md?.file_id ?? null, md?.send_id ?? null, md?.send_type ?? null, m.caption ?? null).run();
  await trim(db);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      await setup(env.DB);
      return await api(request, env, url);
    } catch (e) {
      console.error(e.message);
      return fail("Something went wrong.", 500);
    }
  }
};
