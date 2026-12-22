// Guild Chat server. Secrets (set in Cloudflare): BOT_TOKEN, GROUP_ID
const MAX_LEN = 500, KEEP = 500, SESSION_DAYS = 7, MAX_FILE = 20 * 1024 * 1024, MAX_PACKS = 20;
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
  const form = body instanceof FormData;
  const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST", headers: form ? {} : { "content-type": "application/json" }, body: form ? body : JSON.stringify(body) });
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
    db.prepare("CREATE TABLE IF NOT EXISTS packs(name TEXT PRIMARY KEY, title TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS stickers(id INTEGER PRIMARY KEY AUTOINCREMENT, pack TEXT, file_id TEXT, thumb TEXT, kind TEXT, emoji TEXT)"),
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

// ---------- Stickers, GIFs, photos, files ----------
// Signed link: the bot token never reaches the visitor. Changes once a day, so phones can cache it.
async function fileUrl(env, key) {
  const exp = (Math.floor(now() / 86400) + 2) * 86400;
  return `/api/file?k=${key}&e=${exp}&s=${await sign(env, `file.${key}.${exp}`)}`;
}
// key: m5 = chat message 5, p5 = pack sticker 5, t5 = its small preview
async function file(request, env, url) {
  const key = url.searchParams.get("k") || "", exp = url.searchParams.get("e"), id = Number(key.slice(1));
  if (!(Number(exp) > now()) || !same(url.searchParams.get("s"), await sign(env, `file.${key}.${exp}`))) return fail("no", 403);
  if (key === "g0") {
    const chat = await tg(env, "getChat", { chat_id: env.GROUP_ID });
    return sendFile(request, env, chat.result?.photo?.big_file_id);
  }
  const sql = key[0] === "m" ? "SELECT file_id FROM messages WHERE id=? AND deleted=0"
    : `SELECT ${key[0] === "t" ? "COALESCE(thumb, file_id)" : "file_id"} AS file_id FROM stickers WHERE id=?`;
  const row = await env.DB.prepare(sql).bind(id).first();
  return sendFile(request, env, row?.file_id);
}
async function sendFile(request, env, fileId) {
  if (!fileId) return fail("Not found.", 404);
  const info = await tg(env, "getFile", { file_id: fileId });
  if (!info.ok) return fail("File unavailable.", 404);
  const range = request.headers.get("range");
  const r = await fetch(`https://api.telegram.org/file/bot${env.BOT_TOKEN}/${info.result.file_path}`, { headers: range ? { range } : {} });
  if (!r.ok) return fail("File unavailable.", 404);
  const ext = info.result.file_path.split(".").pop().toLowerCase();
  const type = { webp: "image/webp", webm: "video/webm", mp4: "video/mp4", jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png",
    oga: "audio/ogg", ogg: "audio/ogg", mp3: "audio/mpeg", m4a: "audio/mp4" }[ext];
  const headers = new Headers({ "content-type": type || "application/octet-stream",
    "cache-control": "private, max-age=86400", "x-content-type-options": "nosniff", "accept-ranges": "bytes" });
  if (!type) headers.set("content-disposition", "attachment");   // never open unknown files inside the site
  for (const h of ["content-range", "content-length"]) if (r.headers.get(h)) headers.set(h, r.headers.get(h));
  return new Response(r.body, { status: r.status, headers });
}
// What a Telegram message contains, in the shape the website needs
function media(m) {
  const s = m.sticker;
  if (s) return { kind: s.is_video ? "video" : s.is_animated ? "tgs" : "img", file_id: s.file_id,
    send_id: s.file_id, send_type: "sticker", label: `Sticker ${s.emoji || ""}`.trim() };
  const pick = (f, kind, label, extra = {}) => ({ kind, label, file_id: f.file_size > MAX_FILE ? null : f.file_id, ...extra });
  if (m.animation) return pick(m.animation, "video", "GIF", { send_id: m.animation.file_id, send_type: "gif" });
  if (m.photo) return pick(m.photo.at(-1), "img", "Photo");
  if (m.video) return pick(m.video, "vid", "Video");
  if (m.video_note) return pick(m.video_note, "round", "Video message");
  if (m.voice) return pick(m.voice, "audio", "Voice message");
  if (m.audio) return pick(m.audio, "audio", `Audio ${m.audio.file_name || ""}`.trim());
  if (m.document) return pick(m.document, "doc", `📎 ${m.document.file_name || "File"}`);
  return null;
}

// A whole sticker pack, added when an admin sends one of its stickers in the group
async function addPack(env, name) {
  const db = env.DB;
  if (await db.prepare("SELECT 1 FROM packs WHERE name=?").bind(name).first()) return;
  if ((await db.prepare("SELECT COUNT(*) AS n FROM packs").first()).n >= MAX_PACKS) return;
  const set = await tg(env, "getStickerSet", { name });
  if (!set.ok) return;
  const rows = set.result.stickers.slice(0, 120).map(x => [x.file_id, x.thumbnail?.file_id ?? null, x.is_video ? "video" : x.is_animated ? "tgs" : "img", x.emoji || ""]);
  // one query for the whole pack, to stay inside the free plan's limits
  await db.batch([
    db.prepare("INSERT OR IGNORE INTO packs(name, title) VALUES(?, ?)").bind(name, set.result.title),
    db.prepare("INSERT INTO stickers(pack, file_id, thumb, kind, emoji) SELECT ?1, json_extract(value,'$[0]'), json_extract(value,'$[1]'), json_extract(value,'$[2]'), json_extract(value,'$[3]') FROM json_each(?2)").bind(name, JSON.stringify(rows))
  ]);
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
      { ...m, mine: uid === me.uid, url: file_id ? await fileUrl(env, "m" + m.id) : null })));
    return json({ messages });
  }

  // Sticker packs plus GIFs and stickers already shared in the group
  if (path === "/api/tray" && !post) {
    const packs = (await db.prepare("SELECT name, title FROM packs").all()).results;
    const all = (await db.prepare("SELECT id, pack, kind, thumb, emoji FROM stickers ORDER BY id").all()).results;
    const shared = (await db.prepare(
      "SELECT MAX(id) AS id, kind, send_type, text FROM messages WHERE deleted=0 AND send_type IS NOT NULL AND file_id IS NOT NULL " +
      "GROUP BY send_id ORDER BY id DESC LIMIT 40").all()).results;
    const sticker = async x => ({ id: "p" + x.id, kind: x.kind, text: x.emoji, url: await fileUrl(env, "p" + x.id),
      preview: x.thumb ? await fileUrl(env, "t" + x.id) : null });
    const old = async m => ({ id: "m" + m.id, kind: m.kind, text: m.text, url: await fileUrl(env, "m" + m.id) });
    return json({
      packs: await Promise.all(packs.map(async k => ({ title: k.title, items: await Promise.all(all.filter(x => x.pack === k.name).map(sticker)) }))),
      stickers: await Promise.all(shared.filter(m => m.send_type === "sticker").map(old)),
      gifs: await Promise.all(shared.filter(m => m.send_type === "gif").map(old)) });
  }

  if (path === "/api/info" && !post) {
    const [chat, count] = await Promise.all([tg(env, "getChat", { chat_id: env.GROUP_ID }), tg(env, "getChatMemberCount", { chat_id: env.GROUP_ID })]);
    const rows = async where => (await db.prepare(`SELECT id, name, text, at, kind, file_id FROM messages WHERE deleted=0 AND ${where} ORDER BY id DESC LIMIT 60`).all()).results;
    const shape = async list => Promise.all(list.map(async ({ file_id, ...m }) => ({ ...m, url: file_id ? await fileUrl(env, "m" + m.id) : null })));
    // Bots cannot list a group's members, so this shows people who have written
    const members = (await db.prepare("SELECT name, MAX(at) AS at FROM messages WHERE uid IS NOT NULL GROUP BY uid ORDER BY at DESC LIMIT 100").all()).results;
    return json({
      title: chat.result?.title || "Guild Chat", about: chat.result?.description || "",
      link: chat.result?.username ? `https://t.me/${chat.result.username}` : null,
      photo: chat.result?.photo ? await fileUrl(env, "g0") : null,
      count: count.ok ? count.result : null, members,
      media: await shape(await rows("kind IN ('img','vid','video','round') AND send_type IS NOT 'sticker'")),
      files: await shape(await rows("kind IN ('doc','audio')")),
      links: await shape(await rows("text LIKE '%http%'")) });
  }

  // Admins add a sticker pack from its t.me/addstickers link
  if (path === "/api/pack" && post) {
    if (!await isAdmin(env, me.uid)) return fail("Only admins can add packs.", 403);
    const { link } = await request.json().catch(() => ({}));
    const name = String(link || "").trim().match(/^(?:(?:https?:\/\/)?t\.me\/addstickers\/)?([A-Za-z0-9_]{1,64})\/?$/)?.[1];
    if (!name) return fail("Paste a link like t.me/addstickers/PackName", 400);
    await addPack(env, name);
    if (!await db.prepare("SELECT 1 FROM packs WHERE name=?").bind(name).first()) return fail("Pack not found, or you already have 20 packs.", 404);
    return json({ ok: true });
  }

  if (path === "/api/send" && post) {
    const upload = (request.headers.get("content-type") || "").startsWith("multipart/");
    if (upload && Number(request.headers.get("content-length")) > MAX_FILE + 100000) return fail("The file must be under 20 MB.", 413);
    const input = upload ? Object.fromEntries(await request.formData()) : await request.json().catch(() => ({}));
    const up = upload ? input.file : null;
    if (upload && (!up?.size || up.size > MAX_FILE)) return fail("The file must be under 20 MB.", 413);
    let src = null;
    if (input.sticker) {
      const key = String(input.sticker), id = Number(key.slice(1));
      src = key[0] === "p"
        ? await db.prepare("SELECT kind, file_id, file_id AS send_id, 'sticker' AS send_type, TRIM('Sticker ' || emoji) AS text FROM stickers WHERE id=?").bind(id).first()
        : await db.prepare("SELECT text, kind, file_id, send_id, send_type FROM messages WHERE id=? AND deleted=0 AND send_type IS NOT NULL").bind(id).first();
      if (!src) return fail("That sticker is gone.", 404);
    }
    const typed = !src && !up;
    const text = up ? `upload ${up.name} ${up.size}` : src ? src.text : String(input.text || "").trim();
    if (typed && (!text || text.length > MAX_LEN)) return fail(`Write 1 to ${MAX_LEN} characters.`, 400);
    if (typed && /(https?:\/\/|www\.|t\.me\/)/i.test(text) && !await isAdmin(env, me.uid)) return fail("Links are not allowed.", 400);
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

    const who = `${me.name} (web)`;
    const extra = {};
    if (parent?.tg_id) extra.reply_parameters = { message_id: parent.tg_id, allow_sending_without_reply: true };
    // Stickers and round videos have no caption, so the sender's name goes on a label underneath
    const label = { inline_keyboard: [[{ text: who, callback_data: "x" }]] };
    let sent;
    if (up) {
      const type = up.type.split(";")[0];
      const [method, field] =
        input.as === "round" && type === "video/mp4" ? ["sendVideoNote", "video_note"]
        : input.as === "voice" && ["audio/mp4", "audio/ogg", "audio/mpeg"].includes(type) ? ["sendVoice", "voice"]
        : input.as ? ["sendDocument", "document"]
        : type === "image/gif" ? ["sendAnimation", "animation"]
        : ["image/jpeg", "image/png", "image/webp"].includes(type) && up.size < 10e6 ? ["sendPhoto", "photo"]
        : type === "video/mp4" ? ["sendVideo", "video"]
        : ["audio/mpeg", "audio/mp4"].includes(type) ? ["sendAudio", "audio"]
        : ["sendDocument", "document"];
      const form = new FormData();
      form.set("chat_id", env.GROUP_ID);
      form.set(field, up, up.name);
      if (method === "sendVideoNote") form.set("reply_markup", JSON.stringify(label));
      else form.set("caption", who);
      if (extra.reply_parameters) form.set("reply_parameters", JSON.stringify(extra.reply_parameters));
      sent = await tg(env, method, form);
    } else if (typed && /^\/\w+/.test(text) && await isAdmin(env, me.uid))
      sent = await tg(env, "sendMessage", { chat_id: env.GROUP_ID, text, ...extra });   // no name in front, so bots can read the command
    else if (!src) sent = await tg(env, "sendMessage", { chat_id: env.GROUP_ID, text: `${who}:\n${text}`, link_preview_options: { is_disabled: true }, ...extra });
    else if (src.send_type === "gif") sent = await tg(env, "sendAnimation", { chat_id: env.GROUP_ID, animation: src.send_id, caption: who, ...extra });
    else sent = await tg(env, "sendSticker", { chat_id: env.GROUP_ID, sticker: src.send_id, reply_markup: label, ...extra });

    if (!sent.ok) {
      await db.prepare("DELETE FROM messages WHERE id=?").bind(id).run();
      return fail("Telegram did not accept the message. Try again.", 502);
    }
    const md = up ? media(sent.result) : null;
    await db.prepare("UPDATE messages SET tg_id=?1, text=COALESCE(?2, text), kind=COALESCE(?3, kind), file_id=COALESCE(?4, file_id), send_id=COALESCE(?5, send_id), send_type=COALESCE(?6, send_type) WHERE id=?7")
      .bind(sent.result.message_id, md?.label ?? null, md?.kind ?? null, md?.file_id ?? null, md?.send_id ?? null, md?.send_type ?? null, id).run();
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
  if (["/id", "/del", "/ban", "/unban", "/delpack"].includes(command)) {
    if (!anonymous && !await isAdmin(env, m.from.id)) return;
    if (command === "/id") return void await say(`Group ID: ${chat}`);
    if (command === "/unban") {
      if (!/^\d+$/.test(arg || "")) return void await say("Use: /unban USER_ID");
      await db.prepare("DELETE FROM bans WHERE uid=?").bind(arg).run();
      await tg(env, "unbanChatMember", { chat_id: chat, user_id: Number(arg), only_if_banned: true });
      return void await say("Unbanned.");
    }
    const target = m.reply_to_message;
    if (command === "/delpack") {
      const name = target?.sticker?.set_name;
      if (!name) return void await say("Reply to a sticker with /delpack");
      await db.batch([db.prepare("DELETE FROM stickers WHERE pack=?").bind(name), db.prepare("DELETE FROM packs WHERE name=?").bind(name)]);
      return void await say("Pack removed.");
    }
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

  if (m.sticker?.set_name && !update.edited_message && (anonymous || await isAdmin(env, m.from.id))) await addPack(env, m.sticker.set_name);

  const md = media(m);
  const text = (md?.label || m.text || (m.poll ? `Poll: ${m.poll.question}` : "")).slice(0, 2000);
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
