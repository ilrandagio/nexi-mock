'use strict';
/**
 * mock-server.js — servizio MOCK di Nexi per testare le Genesys Cloud Function.
 *
 * Comportamento (coerente con lo swagger e con le specifiche concordate):
 *   - riceve la richiesta come COMPACT JWE nel body (Content-Type application/jose)
 *   - decifra con la chiave PRIVATA di Nexi (NEXI_PRIVATE_KEY)   [RSA-OAEP-256 / A256GCM]
 *   - costruisce la risposta di business dagli esempi dello swagger
 *   - CIFRA la risposta come JWE verso la chiave PUBBLICA del client (CLIENT_PUBLIC_KEY)
 *     con kid = CLIENT_KID  (la Function la decifra con clientPrivateKey)
 *   - /api/v1/health risponde in CHIARO (endpoint pubblico, nessun JWE)
 *
 * Ascolta in HTTP: mettilo dietro un tunnel/endpoint HTTPS valido
 * (ngrok, cloudflared, un reverse proxy) perché le data action lo raggiungano.
 *
 * Config via env (con default che leggono ./keys/ di genkeys.js):
 *   PORT=8080
 *   NEXI_PRIVATE_KEY_FILE=keys/nexi.key.pem
 *   CLIENT_PUBLIC_KEY_FILE=keys/client.pub.pem
 *   CLIENT_KID=client-test-1
 *   ENCRYPT_RESPONSE=true           (metti false per rispondere in chiaro, utile in debug)
 *   REQUIRE_BEARER=                 (se valorizzato, pretende Authorization: Bearer <questo>)
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const { encryptJwe, decryptJwe } = require('./jwe');

const crypto = require('crypto');
const PORT = Number(process.env.PORT || 8080);
const CLIENT_KID = process.env.CLIENT_KID || 'client-test-1';
const SERVER_KID = process.env.SERVER_KID || 'nexi-test-1';
const ENCRYPT_RESPONSE = String(process.env.ENCRYPT_RESPONSE || 'true') === 'true';
const REQUIRE_BEARER = process.env.REQUIRE_BEARER || '';
const REVEAL_TOKEN = process.env.REVEAL_TOKEN || '';

const nowIso = () => new Date().toISOString();

// ---- risoluzione chiavi: env (PEM o file) -> file keys/ -> auto-generazione ----
function pemFromEnv(v) { return v ? v.replace(/\\n/g, '\n') : undefined; }
function tryFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return undefined; } }

// Materiale che il mock POSSIEDE: la privata di Nexi (decifra la richiesta) e la
// pubblica del client (cifra la risposta). In modalità "bootstrap" genera tutte e
// quattro le chiavi in memoria e le espone una volta via GET /__provision.
let NEXI_PRIVATE_KEY = pemFromEnv(process.env.NEXI_PRIVATE_KEY)
  || tryFile(process.env.NEXI_PRIVATE_KEY_FILE || path.join(__dirname, 'keys/nexi.key.pem'));
let CLIENT_PUBLIC_KEY = pemFromEnv(process.env.CLIENT_PUBLIC_KEY)
  || tryFile(process.env.CLIENT_PUBLIC_KEY_FILE || path.join(__dirname, 'keys/client.pub.pem'));

// chiavi "dell'altra parte" (vanno nella Function): note solo in bootstrap
let BOOT = null;
if (!NEXI_PRIVATE_KEY || !CLIENT_PUBLIC_KEY) {
  const nexi = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const client = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  NEXI_PRIVATE_KEY = nexi.privateKey.export({ type: 'pkcs8', format: 'pem' });
  CLIENT_PUBLIC_KEY = client.publicKey.export({ type: 'spki', format: 'pem' });
  BOOT = {
    serverPublicKey: nexi.publicKey.export({ type: 'spki', format: 'pem' }),  // -> Function
    clientPrivateKey: client.privateKey.export({ type: 'pkcs8', format: 'pem' }), // -> Function
    nexiPrivateKey: NEXI_PRIVATE_KEY,     // -> mock env (per rendere stabili le chiavi)
    clientPublicKey: CLIENT_PUBLIC_KEY,   // -> mock env
  };
}

// ---- risposte di business (dagli esempi dello swagger) ----
function health() {
  return { status: 'UP', service: 'cti-card-api', version: '0.1.0-draft', timestamp: nowIso() };
}

function clientInfo(req) {
  const oib = req.oib;
  if (!oib) return err('INVALID_REQUEST', 'oib is mandatory', req.requestId, 400);
  // "not found" simulato per un OIB speciale
  if (oib === '00000000000') {
    return ok(req.requestId, 'CLIENT_INFO_NOT_FOUND', 'No client info matched the provided OIB.', { clientInfo: null });
  }
  return ok(req.requestId, 'CLIENT_INFO_FOUND', 'Client info retrieved successfully.', {
    clientInfo: {
      externalId: `CardOIB_${oib}`, firstName: 'IVAN', lastName: 'HORVAT', oib,
      phones: [{ type: 'mobile', value: '+385912345678', normalizedValue: '+385912345678', isPrimary: true }],
      emails: [{ type: 'personal', value: 'ivan.horvat@gmail.com', isPrimary: true }],
      homeAddress: { line1: 'ZAGREB, SLAVONSKA AVENIJA 1A', city: 'ZAGREB', postalCode: '10000', countryCode: 'HR', formattedAddress: 'ZAGREB, SLAVONSKA AVENIJA 1A, 10000 ZAGREB' },
      status: 'active',
    },
  });
}

function clientProfile(req) {
  if (!req.pan && !req.oib) return err('INVALID_REQUEST', 'provide pan and/or oib', req.requestId, 400);
  return ok(req.requestId, 'PROFILE_FOUND', 'Customer profile retrieved successfully.', {
    profile: {
      matchedBy: req.pan ? 'pan' : 'oib', firstName: 'IVAN', lastName: 'HORVAT', oib: req.oib || '12819815080', jmbg: '310981391836',
      phones: [{ type: 'mobile', value: '+3859123456789', normalizedValue: '+3859123456789', isPrimary: true }],
      emails: [{ type: 'personal', value: 'ivan.horvat@gmail.com', isPrimary: true }],
      homeAddress: { line1: 'Zagreb, Slavonska avenija 1A', city: 'ZAGREB', postalCode: '10000', countryCode: 'HR', formattedAddress: 'ZAGREB, SLAVONSKA AVENIJA 1A, 10000 ZAGREB' },
      activeCards: [
        { panMasked: '************1234', role: 'primary', status: 'active' },
        { panMasked: '************5678', role: 'secondary', status: 'active' },
      ],
    },
  });
}

function checkPan(req) {
  if (!req.pan) return err('INVALID_REQUEST', 'pan is mandatory', req.requestId, 400);
  const valid = /^\d{12,19}$/.test(req.pan);
  return ok(req.requestId, valid ? 'PAN_VALID' : 'PAN_INVALID', valid ? 'PAN is valid.' : 'PAN is not valid.', { validPan: valid });
}

function ivrData(req) {
  if (!req.pan || !req.type) return err('INVALID_REQUEST', 'pan and type are mandatory', req.requestId, 400);
  if (req.type === 'client' && !req.ani) {
    return ok(req.requestId, 'ANI_MISMATCH', 'PAN and ANI combination not found or card is not eligible.', {
      panFound: true, basicCard: true, productCategory: null, productCode: null, financialData: null,
    });
  }
  return ok(req.requestId, 'ELIGIBLE', 'Customer is eligible for financial data retrieval.', {
    panFound: true, basicCard: true, productCategory: 'charge', productCode: 'P3',
    financialData: {
      currency: 'EUR',
      lastStatementAmount: { amount: '125.50', asOfDate: '2026-06-15' },
      paymentDueDate: '2026-07-01',
      receivedPaymentAmount: { amount: '50.00', asOfDate: '2026-06-20' },
      nextStatementOrInvoiceDate: '2026-07-15',
      unbilledAmount: { amount: '220.10', asOfDate: '2026-06-30' },
      rewardPointsBalance: 3200,
    },
  });
}

function ok(requestId, resultCode, resultMessage, extra) {
  return { requestId, timestamp: nowIso(), success: true, resultCode, resultMessage, ...extra };
}
function err(resultCode, resultMessage, requestId, status) {
  return { __status: status || 400, requestId: requestId || null, timestamp: nowIso(), success: false, resultCode, resultMessage };
}

const ROUTES = {
  'POST /api/v1/card/clientInfo': clientInfo,
  'POST /api/v1/card/clientProfile': clientProfile,
  'POST /api/v1/card/checkPan': checkPan,
  'POST /api/v1/card/ivrData': ivrData,
};

const server = http.createServer((req, res) => {
  const key = `${req.method} ${req.url.split('?')[0]}`;

  // health: GET, in chiaro
  if (req.method === 'GET' && req.url.split('?')[0] === '/api/v1/health') {
    return sendPlain(res, 200, health());
  }

  // provisioning delle chiavi (solo bootstrap + token): mostra i PEM da copiare
  if (req.method === 'GET' && req.url.split('?')[0] === '/__provision') {
    const token = new URL(req.url, 'http://x').searchParams.get('token');
    if (!REVEAL_TOKEN) return sendPlain(res, 403, { error: 'Set REVEAL_TOKEN env to enable /__provision' });
    if (token !== REVEAL_TOKEN) return sendPlain(res, 401, { error: 'bad token' });
    if (!BOOT) return sendPlain(res, 409, { error: 'Keys came from env/files; nothing to provision. Reveal works only in auto-generated bootstrap mode.' });
    return sendPlain(res, 200, {
      note: 'Copia una volta. Poi imposta mock_env come variabili del mock (chiavi stabili) e function_config nella Genesys Function.',
      function_config: {
        serverPublicKey: BOOT.serverPublicKey,
        clientPrivateKey: BOOT.clientPrivateKey,
        serverKid: SERVER_KID, clientKid: CLIENT_KID,
        alg: 'RSA-OAEP-256', enc: 'A256GCM', decryptResponse: 'true', mediaType: 'application/jose',
      },
      mock_env: {
        NEXI_PRIVATE_KEY: BOOT.nexiPrivateKey,
        CLIENT_PUBLIC_KEY: BOOT.clientPublicKey,
        CLIENT_KID, SERVER_KID,
      },
    });
  }

  const handler = ROUTES[key];
  if (!handler) return sendPlain(res, 404, { success: false, resultCode: 'NOT_FOUND', resultMessage: `No route ${key}` });

  // auth opzionale
  if (REQUIRE_BEARER) {
    const auth = req.headers['authorization'] || '';
    if (auth !== `Bearer ${REQUIRE_BEARER}`) {
      return respond(res, { __status: 401, success: false, resultCode: 'UNAUTHORIZED', resultMessage: 'Authentication failed.', timestamp: nowIso() });
    }
  }

  const chunks = [];
  req.on('data', (d) => chunks.push(d));
  req.on('end', () => {
    const raw = Buffer.concat(chunks).toString('utf8');
    let reqObj;
    try {
      const { plaintext } = decryptJwe(raw, { fallbackPrivateKey: NEXI_PRIVATE_KEY });
      reqObj = JSON.parse(plaintext);
      console.log(`[mock] ${key}  requestId=${reqObj.requestId}  body=${plaintext}`);
    } catch (e) {
      console.error(`[mock] ${key}  JWE decrypt error: ${e.message}`);
      return respond(res, { __status: 400, success: false, resultCode: 'DECRYPT_ERROR', resultMessage: e.message, timestamp: nowIso() });
    }
    respond(res, handler(reqObj));
  });
});

// risposta cifrata (JWE) per gli endpoint sensibili, in chiaro per gli errori di trasporto
function respond(res, obj) {
  const status = obj.__status || 200;
  delete obj.__status;
  if (!ENCRYPT_RESPONSE) return sendPlain(res, status, obj);
  const jwe = encryptJwe(obj, {
    algorithm: 'RSA-OAEP-256', encryption: 'A256GCM',
    publicKey: CLIENT_PUBLIC_KEY, kid: CLIENT_KID, contentType: 'application/json',
  });
  res.writeHead(status, { 'Content-Type': 'application/jose' });
  res.end(jwe);
}
function sendPlain(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

server.listen(PORT, () => {
  console.log(`[mock] Nexi mock in ascolto su http://localhost:${PORT}`);
  console.log(`[mock] response encryption: ${ENCRYPT_RESPONSE ? 'ON (JWE)' : 'OFF (plain)'}  | clientKid=${CLIENT_KID}`);
  console.log('[mock] esponi questa porta via HTTPS (ngrok/cloudflared) e usa quell\'URL come baseUrl nelle data action.');
});
