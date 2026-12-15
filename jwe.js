'use strict';

/**
 * jwe.js
 * -------
 * Cifratura e decifratura JWE (RFC 7516/7518) in COMPACT serialization,
 * usando SOLO il modulo built-in `crypto` di Node.js. Nessuna dipendenza esterna.
 *
 * Profilo di default (concordare con Nexi):
 *   alg = RSA-OAEP-256   (key management, verso la chiave PUBBLICA del destinatario)
 *   enc = A256GCM        (content encryption, AEAD)
 *
 * encryptJwe():  cifra la RICHIESTA verso la chiave pubblica di Nexi.
 * decryptJwe():  decifra la RISPOSTA scegliendo la chiave privata in base al `kid`
 *                presente nel protected header del JWE ricevuto (rotazione current/next).
 */

const crypto = require('crypto');

function b64url(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/=+$/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
function b64urlToBuf(s) {
  return Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

const ENC = {
  A128GCM: { keyBytes: 16, ivBytes: 12, cipher: 'aes-128-gcm', gcm: true },
  A192GCM: { keyBytes: 24, ivBytes: 12, cipher: 'aes-192-gcm', gcm: true },
  A256GCM: { keyBytes: 32, ivBytes: 12, cipher: 'aes-256-gcm', gcm: true },
  'A128CBC-HS256': { keyBytes: 32, macBytes: 16, ivBytes: 16, cipher: 'aes-128-cbc', hash: 'sha256', tagBytes: 16 },
  'A192CBC-HS384': { keyBytes: 48, macBytes: 24, ivBytes: 16, cipher: 'aes-192-cbc', hash: 'sha384', tagBytes: 24 },
  'A256CBC-HS512': { keyBytes: 64, macBytes: 32, ivBytes: 16, cipher: 'aes-256-cbc', hash: 'sha512', tagBytes: 32 },
};

function oaepHashFor(alg) {
  if (alg === 'RSA-OAEP') return 'sha1';
  if (alg === 'RSA-OAEP-256') return 'sha256';
  throw new Error(`Unsupported JWE alg: ${alg}`);
}

// ---- content encryption / decryption (AEAD) ----
function encryptContent(enc, cek, iv, aad, plaintext) {
  const p = ENC[enc];
  if (p.gcm) {
    const c = crypto.createCipheriv(p.cipher, cek, iv);
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(plaintext), c.final()]);
    return { ciphertext: ct, tag: c.getAuthTag() };
  }
  // AES-CBC + HMAC (RFC 7518 §5.2)
  const macKey = cek.subarray(0, p.macBytes);
  const encKey = cek.subarray(p.macBytes);
  const c = crypto.createCipheriv(p.cipher, encKey, iv);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  const al = Buffer.alloc(8); al.writeBigUInt64BE(BigInt(aad.length * 8));
  const mac = crypto.createHmac(p.hash, macKey).update(Buffer.concat([aad, iv, ct, al])).digest();
  return { ciphertext: ct, tag: mac.subarray(0, p.tagBytes) };
}

function decryptContent(enc, cek, iv, aad, ciphertext, tag) {
  const p = ENC[enc];
  if (p.gcm) {
    const d = crypto.createDecipheriv(p.cipher, cek, iv);
    d.setAAD(aad); d.setAuthTag(tag);
    return Buffer.concat([d.update(ciphertext), d.final()]);
  }
  const macKey = cek.subarray(0, p.macBytes);
  const encKey = cek.subarray(p.macBytes);
  const al = Buffer.alloc(8); al.writeBigUInt64BE(BigInt(aad.length * 8));
  const expected = crypto.createHmac(p.hash, macKey)
    .update(Buffer.concat([aad, iv, ciphertext, al])).digest().subarray(0, p.tagBytes);
  if (expected.length !== tag.length || !crypto.timingSafeEqual(expected, tag)) {
    throw new Error('JWE content integrity check failed (CBC-HMAC tag mismatch)');
  }
  const d = crypto.createDecipheriv(p.cipher, encKey, iv);
  return Buffer.concat([d.update(ciphertext), d.final()]);
}

/**
 * Cifra `payload` come JWE compact verso una chiave pubblica RSA (del destinatario).
 * @param {string|object} payload       corpo da cifrare (oggetto => JSON.stringify)
 * @param {object} opt
 * @param {string} opt.algorithm        es. 'RSA-OAEP-256'
 * @param {string} opt.encryption       es. 'A256GCM'
 * @param {string} opt.publicKey        PEM della chiave pubblica del destinatario (Nexi)
 * @param {string} [opt.kid]            kid della chiave del destinatario (serverKid)
 * @param {string} [opt.contentType]    header `cty` (es. 'application/json')
 * @param {object} [opt.extraHeader]    header protetti aggiuntivi
 * @returns {string} JWE compact (5 segmenti)
 */
function encryptJwe(payload, opt) {
  const { algorithm, encryption, publicKey, kid, contentType, extraHeader = {} } = opt;
  const encP = ENC[encryption];
  if (!encP) throw new Error(`Unsupported JWE enc: ${encryption}`);
  if (!publicKey) throw new Error('encryptJwe: missing recipient publicKey (serverPublicKey)');

  const plain = Buffer.isBuffer(payload) ? payload
    : Buffer.from(typeof payload === 'string' ? payload : JSON.stringify(payload), 'utf8');

  const cek = crypto.randomBytes(encP.keyBytes);
  const encryptedKey = crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: oaepHashFor(algorithm) },
    cek,
  );

  const header = {
    alg: algorithm, enc: encryption,
    ...(kid ? { kid } : {}),
    ...(contentType ? { cty: contentType } : {}),
    ...extraHeader,
  };
  const encodedHeader = b64url(JSON.stringify(header));
  const aad = Buffer.from(encodedHeader, 'ascii');
  const iv = crypto.randomBytes(encP.ivBytes);
  const { ciphertext, tag } = encryptContent(encryption, cek, iv, aad, plain);

  return [encodedHeader, b64url(encryptedKey), b64url(iv), b64url(ciphertext), b64url(tag)].join('.');
}

/** Legge il protected header di un JWE compact senza decifrare. */
function readJweHeader(compact) {
  const seg = String(compact).split('.');
  if (seg.length !== 5) throw new Error('Not a compact JWE (expected 5 segments)');
  return JSON.parse(b64urlToBuf(seg[0]).toString('utf8'));
}

/**
 * Decifra un JWE compact ricevuto (risposta di Nexi) scegliendo la chiave privata
 * in base al `kid` dell'header. `privateKeysByKid` mappa kid -> PEM privata.
 * Se l'header non ha kid, usa `fallbackPrivateKey` se fornita.
 * @returns {{ header: object, plaintext: string }}
 */
function decryptJwe(compact, { privateKeysByKid = {}, fallbackPrivateKey } = {}) {
  const seg = String(compact).split('.');
  if (seg.length !== 5) throw new Error('Not a compact JWE (expected 5 segments)');
  const [h, ek, iv, ct, tg] = seg;
  const header = JSON.parse(b64urlToBuf(h).toString('utf8'));
  const encP = ENC[header.enc];
  if (!encP) throw new Error(`Unsupported JWE enc in response: ${header.enc}`);

  const kid = header.kid;
  const privateKey = (kid && privateKeysByKid[kid]) || fallbackPrivateKey;
  if (!privateKey) {
    throw new Error(`No private key available for kid="${kid || '(none)'}" to decrypt the response`);
  }

  const cek = crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: oaepHashFor(header.alg) },
    b64urlToBuf(ek),
  );

  const aad = Buffer.from(h, 'ascii');
  const plaintext = decryptContent(header.enc, cek, b64urlToBuf(iv), aad, b64urlToBuf(ct), b64urlToBuf(tg))
    .toString('utf8');
  return { header, plaintext };
}

module.exports = { encryptJwe, decryptJwe, readJweHeader, b64url };
