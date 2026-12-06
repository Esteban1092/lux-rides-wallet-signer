// Firmador de pases Google Wallet para Lux Rides — versión Vercel (serverless).
// Misma lógica que server.js (que NO se toca: se queda como está por si Render se reactiva).
// GET -> {"ok":true} · POST -> firma el JWT RS256 y devuelve {saveUrl}.
// Llave solo desde WALLET_KEY_JSON o WALLET_KEY_FILE (variables de entorno de Vercel).
// Sin dependencias nuevas: solo módulos built-in de Node (fs, crypto).
// Único cambio respecto a server.js: el barcode del pase de huésped apunta a
// demo-lux-rides-tablet/#escanear (el hash #asignado ya no existe).
const fs = require('fs');
const crypto = require('crypto');
const ISSUER_ID = '3388000000023255722';
const HOTEL = { latitude: 19.42763, longitude: -99.17939 };
function loadKey() {
  try {
    if (process.env.WALLET_KEY_FILE) {
      return JSON.parse(fs.readFileSync(process.env.WALLET_KEY_FILE, 'utf8'));
    }
  } catch (e) {}
  try {
    return JSON.parse(process.env.WALLET_KEY_JSON || '');
  } catch (e) {
    return null;
  }
}
const KEY = loadKey();
function b64url(str) {
  return Buffer.from(str).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function textValue(value) {
  return { defaultValue: { language: 'es', value: String(value) } };
}
function buildDriverObject(b) {
  const suffix = 'driver-' + (b.id || Date.now());
  return {
    id: ISSUER_ID + '.' + suffix, classId: ISSUER_ID + '.driver-pass', genericType: 'GENERIC_TYPE_UNSPECIFIED', hexBackgroundColor: '#101418',
    cardTitle: textValue('Lux Rides — Chofer'), subheader: textValue(b.name || 'Carlos Mendoza'), header: textValue(b.car || 'Nissan Versa 2023'),
    textModulesData: [
      { id: 'placas', header: 'Placas', body: b.plates || 'ABC-123-A' },
      { id: 'color', header: 'Color', body: b.color || 'Gris Oxford' },
      { id: 'lugar', header: 'Lugar en el rol', body: b.place || '#1 de 7' }
    ],
    barcode: { type: 'QR_CODE', value: 'https://esteban1092.github.io/demo-lux-rides-choferes/#registro', alternateText: 'Escanea para registrarte' }
  };
}
function buildGuestObject(b) {
  const suffix = 'guest-' + (b.id || Date.now());
  return {
    id: ISSUER_ID + '.' + suffix, classId: ISSUER_ID + '.guest-pass', genericType: 'GENERIC_TYPE_UNSPECIFIED', hexBackgroundColor: '#101418',
    cardTitle: textValue('Camino Real Polanco — Transporte Ejecutivo'), subheader: textValue('Tu chofer: ' + (b.name || 'Fernando Ruiz')), header: textValue('Lugar ' + (b.place || '#5 de 7')),
    textModulesData: [
      { id: 'carro', header: 'Carro', body: b.car || 'Volkswagen Virtus 2022' },
      { id: 'placas', header: 'Placas', body: b.plates || 'MNO-567-E' },
      { id: 'color', header: 'Color', body: b.color || 'Azul Marino' }
    ],
    barcode: { type: 'QR_CODE', value: 'https://esteban1092.github.io/demo-lux-rides-tablet/#escanear', alternateText: 'Tu chofer asignado' },
    locations: [HOTEL]
  };
}
function signJwt(payload) {
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify(payload));
  const data = header + '.' + body;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(data);
  const sig = signer.sign(KEY.private_key, 'base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return data + '.' + sig;
}
function handleSign(req, res, rawBody) {
  if (!KEY || !KEY.private_key || !KEY.client_email) {
    res.writeHead(500, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'Llave de la cuenta de servicio no configurada' }));
  }
  try {
    const b = rawBody ? JSON.parse(rawBody) : {};
    const isGuest = b.type === 'guest';
    const object = isGuest ? buildGuestObject(b) : buildDriverObject(b);
    const classSuffix = isGuest ? 'guest-pass' : 'driver-pass';
    const now = Math.floor(Date.now() / 1000);
    const jwt = signJwt({
      iss: KEY.client_email, aud: 'google', typ: 'savetowallet', origins: ['https://esteban1092.github.io'], iat: now, exp: now + 3600,
      payload: { genericClasses: [{ id: ISSUER_ID + '.' + classSuffix }], genericObjects: [object] }
    });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ saveUrl: 'https://pay.google.com/gp/v/save/' + jwt }));
  } catch (e) {
    res.writeHead(500, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'No se pudo firmar el pase' }));
  }
}
module.exports = (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  if (req.method === 'GET') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ ok: true })); }
  if (req.method === 'POST') {
    const raw = typeof req.body === 'string' ? req.body : (req.body ? JSON.stringify(req.body) : '');
    return handleSign(req, res, raw);
  }
  res.writeHead(405, { 'Content-Type': 'application/json' });
  return res.end(JSON.stringify({ error: 'Usa POST' }));
};
