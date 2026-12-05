import express from "express";
import cookieParser from "cookie-parser";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";
import crypto from "node:crypto";
import { uvPath } from "@titaniumnetwork-dev/ultraviolet";
import { epoxyPath } from "@mercuryworkshop/epoxy-transport";
import { baremuxPath } from "@mercuryworkshop/bare-mux/node";
import { server as wisp } from "@mercuryworkshop/wisp-js/server";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 8080;
const DATA_FILE = path.join(__dirname, "data.json");

/* ---------- saved settings (survive restarts) ---------- */
let data = { adminHash: null, bans: [], defaults: { limitMB: 0, limitMinutes: 0 } };
try { Object.assign(data, JSON.parse(fs.readFileSync(DATA_FILE, "utf8"))); } catch {}
const save = () => { try { fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2)); } catch {} };

// Free hosts (like Render) wipe files when the site restarts. Setting ADMIN_PASSWORD in the
// host's Environment settings keeps your dev password no matter what.
if (process.env.ADMIN_PASSWORD && !data.adminHash) {
  const salt = crypto.randomBytes(16).toString("hex");
  data.adminHash = salt + ":" + crypto.scryptSync(process.env.ADMIN_PASSWORD, salt, 64).toString("hex");
}

// One-time code so nobody else can claim the dev page before you do.
const SETUP_CODE = process.env.SETUP_CODE || crypto.randomBytes(4).toString("hex");
if (!data.adminHash) {
  console.log(`\n  DEV SETUP CODE: ${SETUP_CODE}\n  Open /dev and use it to create your password.\n`);
}

/* ---------- password helpers ---------- */
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  return salt + ":" + crypto.scryptSync(pw, salt, 64).toString("hex");
}
function checkPassword(pw, stored) {
  if (!stored) return false;
  const [salt, hash] = stored.split(":");
  return crypto.timingSafeEqual(crypto.scryptSync(pw, salt, 64), Buffer.from(hash, "hex"));
}

/* ---------- live users ---------- */
const users = new Map();       // session id -> user
const adminTokens = new Set();
const loginFails = new Map();  // ip -> { count, until }

// Use the LAST x-forwarded-for entry: it's the one your host adds, so visitors can't fake it to dodge an IP ban.
// cf-connecting-ip is set by Cloudflare (which Render sits behind) and can't be faked by visitors.
const ipOf = (req) =>
  (req.headers["cf-connecting-ip"] || req.headers["x-forwarded-for"]?.split(",").pop() ||
   req.socket.remoteAddress || "").trim();
const findBan = (name, ip) =>
  data.bans.find((b) => (b.name && name && b.name.toLowerCase() === name.toLowerCase()) || (b.ip && b.ip === ip));
const bytesUsed = (u) =>
  [...u.sockets].reduce((t, s) => t + s.bytesRead + s.bytesWritten, u.closedBytes);
const limitsOf = (u) => ({
  limitMB: u.limitMB ?? data.defaults.limitMB,
  limitMinutes: u.limitMinutes ?? data.defaults.limitMinutes,
});
function overLimit(u) {
  const { limitMB, limitMinutes } = limitsOf(u);
  if (limitMB > 0 && bytesUsed(u) >= limitMB * 1048576) return true;
  if (limitMinutes > 0 && Date.now() - u.start >= limitMinutes * 60000) return true;
  return false;
}
function cutOff(u, status) {
  u.status = status;
  for (const s of u.sockets) s.destroy(); // instantly drops all their proxy traffic
}
const byId = (id) => [...users.entries()].find(([, u]) => u.id === id);
const num = (v) => (v === "" || v == null ? null : Math.max(0, Number(v) || 0));

// Enforce limits and clean up idle sessions every few seconds.
setInterval(() => {
  const now = Date.now();
  for (const [sid, u] of users) {
    if (u.status === "active" && overLimit(u)) cutOff(u, "limited");
    if (u.status === "limited") continue; // kept so a re-join doesn't reset their limit
    if (u.sockets.size === 0 && now - u.lastSeen > 3 * 60000) users.delete(sid);
  }
}, 3000);

/* ---------- app ---------- */
const app = express();
app.use(express.json());
app.use(cookieParser());

// Visitor: enter name
app.post("/api/join", (req, res) => {
  const name = String(req.body?.name || "").trim();
  const ip = ipOf(req);
  if (!/^[\p{L}\p{N} _.'-]{1,24}$/u.test(name))
    return res.status(400).json({ error: "Use 1–24 letters, numbers or spaces." });
  if (findBan(name, ip)) return res.status(403).json({ error: "You are banned from this site." });
  for (const u of users.values()) {
    if (u.name.toLowerCase() !== name.toLowerCase()) continue;
    if (u.status === "limited" && u.ip === ip)
      return res.status(403).json({ error: "You've reached your usage limit." });
    if (u.status === "active" && u.ip !== ip)
      return res.status(409).json({ error: "That name is already being used." });
  }
  const sid = crypto.randomBytes(24).toString("hex");
  users.set(sid, {
    id: crypto.randomBytes(6).toString("hex"), name, ip,
    start: Date.now(), lastSeen: Date.now(), status: "active",
    sockets: new Set(), closedBytes: 0, limitMB: null, limitMinutes: null,
  });
  res.cookie("sid", sid, { httpOnly: true, sameSite: "lax" });
  res.json({ ok: true, name });
});

app.get("/api/me", (req, res) => {
  const u = users.get(req.cookies.sid);
  if (!u) return res.json({ status: "none" });
  u.lastSeen = Date.now();
  if (u.status === "active" && findBan(u.name, u.ip)) cutOff(u, "banned");
  res.json({ status: u.status, name: u.name });
});

app.post("/api/leave", (req, res) => {
  const u = users.get(req.cookies.sid);
  if (u) { cutOff(u, "left"); users.delete(req.cookies.sid); }
  res.clearCookie("sid");
  res.json({ ok: true });
});

/* ---------- dev page ---------- */
const isAdmin = (req) => adminTokens.has(req.cookies.dev);
const requireAdmin = (req, res, next) =>
  isAdmin(req) ? next() : res.status(401).json({ error: "Not logged in." });
const tooMany = (ip) => { const f = loginFails.get(ip); return f && f.count >= 5 && Date.now() < f.until; };
const fail = (ip) => {
  const f = loginFails.get(ip) || { count: 0, until: 0 };
  f.count++; f.until = Date.now() + 10 * 60000; loginFails.set(ip, f);
};
function startAdmin(res) {
  const t = crypto.randomBytes(32).toString("hex");
  adminTokens.add(t);
  res.cookie("dev", t, { httpOnly: true, sameSite: "strict" });
  res.json({ ok: true });
}

app.get("/api/dev/status", (req, res) =>
  res.json({ hasPassword: !!data.adminHash, loggedIn: isAdmin(req) }));

app.post("/api/dev/setup", (req, res) => {
  const ip = ipOf(req);
  if (data.adminHash) return res.status(400).json({ error: "Password is already set." });
  if (tooMany(ip)) return res.status(429).json({ error: "Too many tries. Wait 10 minutes." });
  const { code, password } = req.body || {};
  if (code !== SETUP_CODE) { fail(ip); return res.status(403).json({ error: "Wrong setup code." }); }
  if (!password || password.length < 8)
    return res.status(400).json({ error: "Password must be at least 8 characters." });
  data.adminHash = hashPassword(password); save();
  startAdmin(res);
});

app.post("/api/dev/login", (req, res) => {
  const ip = ipOf(req);
  if (tooMany(ip)) return res.status(429).json({ error: "Too many tries. Wait 10 minutes." });
  if (!checkPassword(String(req.body?.password || ""), data.adminHash)) {
    fail(ip); return res.status(403).json({ error: "Wrong password." });
  }
  loginFails.delete(ip);
  startAdmin(res);
});

app.post("/api/dev/logout", (req, res) => {
  adminTokens.delete(req.cookies.dev); res.clearCookie("dev"); res.json({ ok: true });
});

app.post("/api/dev/password", requireAdmin, (req, res) => {
  const { current, next } = req.body || {};
  if (!checkPassword(String(current || ""), data.adminHash))
    return res.status(403).json({ error: "Current password is wrong." });
  if (!next || next.length < 8) return res.status(400).json({ error: "New password must be at least 8 characters." });
  data.adminHash = hashPassword(next); save();
  res.json({ ok: true });
});

app.get("/api/dev/users", requireAdmin, (req, res) => {
  const now = Date.now();
  res.json({
    defaults: data.defaults,
    bans: data.bans,
    users: [...users.values()].map((u) => ({
      id: u.id, name: u.name, ip: u.ip, status: u.status,
      minutes: Math.floor((now - u.start) / 60000),
      mb: +(bytesUsed(u) / 1048576).toFixed(1),
      connections: u.sockets.size,
      online: u.sockets.size > 0 || now - u.lastSeen < 60000,
      limitMB: u.limitMB, limitMinutes: u.limitMinutes,
    })),
  });
});

app.post("/api/dev/kick", requireAdmin, (req, res) => {
  const e = byId(req.body?.id); if (e) cutOff(e[1], "kicked"); res.json({ ok: true });
});

app.post("/api/dev/ban", requireAdmin, (req, res) => {
  const e = byId(req.body?.id);
  if (e) {
    data.bans.push({ name: e[1].name, ip: e[1].ip, date: new Date().toISOString() });
    cutOff(e[1], "banned");
  } else if (req.body?.name) {
    data.bans.push({ name: String(req.body.name).trim(), ip: null, date: new Date().toISOString() });
    for (const u of users.values()) if (findBan(u.name, u.ip)) cutOff(u, "banned");
  } else return res.status(404).json({ error: "User not found." });
  save(); res.json({ ok: true });
});

app.post("/api/dev/unban", requireAdmin, (req, res) => {
  data.bans.splice(Number(req.body?.index), 1); save(); res.json({ ok: true });
});

app.post("/api/dev/remove", requireAdmin, (req, res) => {
  const e = byId(req.body?.id);
  if (e) { cutOff(e[1], "removed"); users.delete(e[0]); }
  res.json({ ok: true });
});

app.post("/api/dev/limit", requireAdmin, (req, res) => {
  const e = byId(req.body?.id);
  if (!e) return res.status(404).json({ error: "User not found." });
  const u = e[1];
  u.limitMB = num(req.body.limitMB);
  u.limitMinutes = num(req.body.limitMinutes);
  if (u.status === "limited" && !overLimit(u)) u.status = "active";
  res.json({ ok: true });
});

app.post("/api/dev/defaults", requireAdmin, (req, res) => {
  data.defaults = { limitMB: num(req.body?.limitMB) || 0, limitMinutes: num(req.body?.limitMinutes) || 0 };
  save(); res.json({ ok: true });
});

/* ---------- static files + proxy engine ---------- */
app.get("/dev", (req, res) => res.sendFile(path.join(__dirname, "public", "dev.html")));
app.use(express.static(path.join(__dirname, "public"))); // our uv.config.js / sw.js override the defaults
app.use("/uv/", express.static(uvPath));
app.use("/epoxy/", express.static(epoxyPath));
app.use("/baremux/", express.static(baremuxPath));
app.use("/uv/service/", (req, res) => res.redirect("/")); // only reached if the service worker isn't running yet

const server = createServer(app);

function parseCookies(str = "") {
  return Object.fromEntries(
    str.split(";").map((c) => c.trim().split("=")).filter((p) => p[0])
      .map(([k, ...v]) => [k, decodeURIComponent(v.join("="))]));
}

// All proxied traffic flows through this socket, so this is where we gate, meter and cut people off.
server.on("upgrade", (req, socket, head) => {
  if (!req.url.startsWith("/wisp/")) return socket.destroy();
  const u = users.get(parseCookies(req.headers.cookie).sid);
  if (!u || u.status !== "active" || findBan(u.name, u.ip) || overLimit(u)) {
    socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
    return socket.destroy();
  }
  u.sockets.add(socket);
  socket.on("close", () => {
    u.closedBytes += socket.bytesRead + socket.bytesWritten;
    u.sockets.delete(socket);
  });
  wisp.routeRequest(req, socket, head);
});

server.listen(PORT, () => console.log(`Portal running at http://localhost:${PORT}`));
