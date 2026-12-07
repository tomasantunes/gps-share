'use strict';

require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ---------------------------------------------------------------------------
// Configuração (.env)
// ---------------------------------------------------------------------------
const {
  ADMIN_USER,
  ADMIN_PASS,
  SESSION_SECRET,
  INGEST_TOKEN,
  PORT = '3000',
  PUBLIC_PRECISION = '3',
  STALE_MINUTES = '30',
  TRUST_PROXY = '0',
} = process.env;

const problems = [];
if (!ADMIN_USER) problems.push('ADMIN_USER em falta');
if (!ADMIN_PASS || ADMIN_PASS.length < 8) problems.push('ADMIN_PASS em falta ou com menos de 8 caracteres');
if (!SESSION_SECRET || SESSION_SECRET.length < 32) problems.push('SESSION_SECRET em falta ou com menos de 32 caracteres');
if (!INGEST_TOKEN || INGEST_TOKEN.length < 16) problems.push('INGEST_TOKEN em falta ou com menos de 16 caracteres');
if (problems.length) {
  console.error('Configuração inválida no .env:\n - ' + problems.join('\n - '));
  process.exit(1);
}

const precision = Math.min(6, Math.max(0, parseInt(PUBLIC_PRECISION, 10) || 3));
const staleMs = (parseInt(STALE_MINUTES, 10) || 30) * 60 * 1000;
const SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000; // 7 dias

// ---------------------------------------------------------------------------
// Estado persistido em data/state.json
// ---------------------------------------------------------------------------
const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'state.json');
let state = { sharing: true, location: null };

try {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(DATA_FILE)) {
    state = { ...state, ...JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) };
  }
} catch (err) {
  console.warn('Não foi possível ler data/state.json, a começar do zero:', err.message);
}

function saveState() {
  fs.writeFile(DATA_FILE, JSON.stringify(state, null, 2), (err) => {
    if (err) console.error('Erro a gravar estado:', err.message);
  });
}

// ---------------------------------------------------------------------------
// Utilitários de segurança
// ---------------------------------------------------------------------------
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function sign(value) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('base64url');
}

function makeSessionToken() {
  const payload = String(Date.now() + SESSION_MAX_AGE_MS);
  return `${payload}.${sign(payload)}`;
}

function isValidSessionToken(token) {
  if (!token || typeof token !== 'string') return false;
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return false;
  if (!safeEqual(signature, sign(payload))) return false;
  return Number(payload) > Date.now();
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i > -1) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function isAuthenticated(req) {
  return isValidSessionToken(parseCookies(req).sid);
}

function requireAuth(req, res, next) {
  if (isAuthenticated(req)) return next();
  res.status(401).json({ error: 'não autenticado' });
}

// Limite simples de tentativas de login: 5 falhas por IP em 15 minutos
const loginFailures = new Map();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILS = 5;

function tooManyFailures(ip) {
  const entry = loginFailures.get(ip);
  if (!entry) return false;
  if (Date.now() - entry.first > LOGIN_WINDOW_MS) {
    loginFailures.delete(ip);
    return false;
  }
  return entry.count >= LOGIN_MAX_FAILS;
}

function registerFailure(ip) {
  const entry = loginFailures.get(ip);
  if (!entry || Date.now() - entry.first > LOGIN_WINDOW_MS) {
    loginFailures.set(ip, { first: Date.now(), count: 1 });
  } else {
    entry.count += 1;
  }
}

// ---------------------------------------------------------------------------
// Normalização de posições vindas do browser ou de apps Android
// ---------------------------------------------------------------------------
function num(v) {
  if (v === undefined || v === null || v === '') return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}

function parseTimestamp(v) {
  if (v === undefined || v === null || v === '') return Date.now();
  const n = Number(v);
  if (Number.isFinite(n)) return n < 1e12 ? n * 1000 : n; // segundos ou milissegundos
  const d = Date.parse(v);
  return Number.isFinite(d) ? d : Date.now();
}

function normalizeLocation(src, source) {
  const lat = num(src.lat ?? src.latitude);
  const lon = num(src.lon ?? src.lng ?? src.longitude);
  if (lat === undefined || lon === undefined) return null;
  if (lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;

  let ts = parseTimestamp(src.tst ?? src.time ?? src.timestamp ?? src.ts);
  if (ts > Date.now() + 5 * 60 * 1000) ts = Date.now(); // relógio do telemóvel adiantado

  return {
    lat,
    lon,
    accuracy: num(src.acc ?? src.accuracy),
    speed: num(src.speed ?? src.vel),
    battery: num(src.batt ?? src.battery),
    timestamp: ts,
    receivedAt: Date.now(),
    source,
  };
}

function storeLocation(loc) {
  // Ignora posições mais antigas do que a atual (ex.: fila de envios atrasados)
  if (state.location && loc.timestamp < state.location.timestamp) return false;
  state.location = loc;
  saveState();
  return true;
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------
const app = express();
app.disable('x-powered-by');
if (TRUST_PROXY === '1' || TRUST_PROXY === 'true') app.set('trust proxy', 1);

app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('X-Frame-Options', 'DENY');
  res.set('Referrer-Policy', 'strict-origin-when-cross-origin'); // o OpenStreetMap exige Referer nos pedidos de tiles
  next();
});

app.use(express.json({ limit: '20kb' }));
app.use(express.urlencoded({ extended: false, limit: '20kb' }));
app.use('/static', express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));

const view = (name) => path.join(__dirname, 'views', name);

// --- Páginas ---------------------------------------------------------------
app.get('/', (req, res) => res.redirect('/home'));
app.get('/home', (req, res) => res.sendFile(view('home.html')));

app.get('/admin', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.sendFile(view(isAuthenticated(req) ? 'admin.html' : 'login.html'));
});

app.post('/admin/login', (req, res) => {
  const ip = req.ip;
  if (tooManyFailures(ip)) return res.redirect('/admin?erro=bloqueado');

  const { username = '', password = '' } = req.body || {};
  const ok = safeEqual(username, ADMIN_USER) & safeEqual(password, ADMIN_PASS); // & evita curto-circuito
  if (!ok) {
    registerFailure(ip);
    return res.redirect('/admin?erro=1');
  }

  loginFailures.delete(ip);
  const secure = req.secure ? '; Secure' : '';
  res.set(
    'Set-Cookie',
    `sid=${makeSessionToken()}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MAX_AGE_MS / 1000}${secure}`
  );
  res.redirect('/admin');
});

app.post('/admin/logout', (req, res) => {
  res.set('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
  res.redirect('/admin');
});

// --- API do painel (autenticada) --------------------------------------------
app.get('/api/admin/state', requireAuth, (req, res) => {
  res.set('Cache-Control', 'no-store');
  const base = `${req.protocol}://${req.get('host')}`;
  res.json({
    sharing: state.sharing,
    location: state.location,
    precision,
    ingestUrl: `${base}/api/ingest?token=${encodeURIComponent(INGEST_TOKEN)}`,
    secureContext: req.secure || ['localhost', '127.0.0.1'].includes(req.hostname),
  });
});

app.post('/api/admin/location', requireAuth, (req, res) => {
  const loc = normalizeLocation(req.body || {}, 'browser');
  if (!loc) return res.status(400).json({ error: 'coordenadas inválidas' });
  const stored = storeLocation(loc);
  res.json({ ok: true, stored });
});

app.post('/api/admin/sharing', requireAuth, (req, res) => {
  state.sharing = Boolean(req.body && req.body.sharing);
  saveState();
  res.json({ ok: true, sharing: state.sharing });
});

app.post('/api/admin/clear', requireAuth, (req, res) => {
  state.location = null;
  saveState();
  res.json({ ok: true });
});

// --- Receção de apps Android (OwnTracks, GPSLogger, Traccar Client) ---------
function ingestTokenFrom(req) {
  if (req.query.token) return String(req.query.token);
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7);
  if (auth.startsWith('Basic ')) {
    // OwnTracks: utilizador qualquer, password = INGEST_TOKEN
    const decoded = Buffer.from(auth.slice(6), 'base64').toString('utf8');
    return decoded.slice(decoded.indexOf(':') + 1);
  }
  return '';
}

function ingest(req, res) {
  if (!safeEqual(ingestTokenFrom(req), INGEST_TOKEN)) {
    return res.status(401).json({ error: 'token inválido' });
  }

  const body = req.body && typeof req.body === 'object' ? req.body : {};

  // OwnTracks envia vários tipos de mensagem; só nos interessa "location"
  if (body._type && body._type !== 'location') return res.json([]);

  // Traccar Client (versões recentes) envia JSON com { location: { coords: {...} } }
  const coords = body.location && body.location.coords;
  const merged = coords
    ? { ...coords, timestamp: body.location.timestamp, battery: body.location.battery?.level }
    : { ...req.query, ...body };

  const loc = normalizeLocation(merged, body._type ? 'owntracks' : 'app');
  if (!loc) return res.status(400).json({ error: 'coordenadas inválidas' });

  storeLocation(loc);
  // OwnTracks espera um array JSON como resposta
  res.json([]);
}

app.get('/api/ingest', ingest);
app.post('/api/ingest', ingest);

// --- API pública ------------------------------------------------------------
app.get('/api/public', (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!state.sharing || !state.location) return res.json({ available: false });

  const factor = 10 ** precision;
  const round = (v) => Math.round(v * factor) / factor;
  // Precisão mínima mostrada ≈ metade da célula da grelha arredondada
  const gridMeters = 111320 / factor / 2;
  const loc = state.location;

  res.json({
    available: true,
    lat: round(loc.lat),
    lon: round(loc.lon),
    accuracy: Math.round(Math.max(loc.accuracy || 0, gridMeters)),
    updatedAt: loc.timestamp,
    stale: Date.now() - loc.timestamp > staleMs,
  });
});

app.use((req, res) => res.status(404).send('Página não encontrada'));

app.listen(Number(PORT), () => {
  console.log(`gps-share a correr em http://localhost:${PORT}`);
  console.log(`  Público: http://localhost:${PORT}/home`);
  console.log(`  Admin:   http://localhost:${PORT}/admin`);
});
