// All of Veil's encryption lives in this one small file. It uses only the browser's built-in WebCrypto, no add-on libraries.
(function (root) {
  'use strict';
  var subtle = root.crypto.subtle, enc = new TextEncoder(), dec = new TextDecoder(), ITER = 600000;

  function b64(u8) { var s = ''; for (var i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); }
  function unb64(s) { var bin = atob(s), u = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; }
  function rand(n) { return root.crypto.getRandomValues(new Uint8Array(n)); }

  // One passphrase makes two separate secrets: a login password the server sees (and only stores a hash of),
  // and a key that locks your private key. The server never gets the second one.
  async function fromPassphrase(name, pass, code, iter) {
    var base = await subtle.importKey('raw', enc.encode(String(pass).normalize('NFKC') + '\u0000' + String(code)), 'PBKDF2', false, ['deriveBits']);
    var master = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('veil2|' + name), iterations: iter || ITER }, base, 256);
    var hk = await subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
    async function part(label) { return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(label) }, hk, 256)); }
    return { auth: b64(await part('veil2 login')), wrap: await part('veil2 key') };
  }

  // The 4-digit invite code also proves you were invited: the server only ever compares this stretched value, never the digits.
  async function inviteGate(name, code, iter) {
    var base = await subtle.importKey('raw', enc.encode('code|' + String(code)), 'PBKDF2', false, ['deriveBits']);
    return b64(new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('veil2 invite|' + name), iterations: iter || ITER }, base, 256)));
  }
  function newCode() { var n; do { n = root.crypto.getRandomValues(new Uint32Array(1))[0]; } while (n >= 4294960000); return String(n % 10000).padStart(4, '0'); }

  function aesKey(raw, usages) { return subtle.importKey('raw', raw, 'AES-GCM', false, usages || ['encrypt', 'decrypt']); }
  async function sealBytes(bytes, rawKey, aad) {
    var iv = rand(12), ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: enc.encode(aad || '') }, await aesKey(rawKey, ['encrypt']), bytes);
    return { iv: b64(iv), ct: b64(new Uint8Array(ct)) };
  }
  async function openBytes(box, rawKey, aad) {
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv), additionalData: enc.encode(aad || '') }, await aesKey(rawKey, ['decrypt']), unb64(box.ct)));
  }

  async function newIdentity() {
    var kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    return { pub: b64(new Uint8Array(await subtle.exportKey('raw', kp.publicKey))), priv: new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey)) };
  }
  function importPriv(pkcs8) { return subtle.importKey('pkcs8', pkcs8, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']); }   // cannot be exported again
  function importPub(pubB64) { return subtle.importKey('raw', unb64(pubB64), { name: 'ECDH', namedCurve: 'P-256' }, false, []); }

  async function sharedKey(priv, pub) {
    var bits = await subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256), hk = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('veil2 wrap') }, hk, 256));
  }
  // Locks the chat's secret key so only one person can open it.
  async function wrapFor(chatKeyRaw, pubB64) {
    var eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    var k = await sharedKey(eph.privateKey, await importPub(pubB64)), box = await sealBytes(chatKeyRaw, k, 'wrap');
    return { epk: b64(new Uint8Array(await subtle.exportKey('raw', eph.publicKey))), iv: box.iv, ct: box.ct };
  }
  async function unwrap(w, privKey) { return openBytes(w, await sharedKey(privKey, await importPub(w.epk)), 'wrap'); }

  async function encJSON(chatKeyRaw, obj, aad) { return sealBytes(enc.encode(JSON.stringify(obj)), chatKeyRaw, aad); }
  async function decJSON(chatKeyRaw, box, aad) { return JSON.parse(dec.decode(await openBytes(box, chatKeyRaw, aad))); }

  // A short code for a public key. Two people compare codes to be sure nobody swapped keys in the middle.
  async function fingerprint(pubB64) {
    var h = new Uint8Array(await subtle.digest('SHA-256', unb64(pubB64))), hex = '';
    for (var i = 0; i < 15; i++) hex += (h[i] < 16 ? '0' : '') + h[i].toString(16);
    return hex.match(/.{5}/g).join(' ');
  }

  root.VeilCrypto = { b64: b64, unb64: unb64, rand: rand, fromPassphrase: fromPassphrase, inviteGate: inviteGate, newCode: newCode, sealBytes: sealBytes, openBytes: openBytes, newIdentity: newIdentity, importPriv: importPriv, wrapFor: wrapFor, unwrap: unwrap, encJSON: encJSON, decJSON: decJSON, fingerprint: fingerprint, ITER: ITER };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.VeilCrypto;
})(typeof window !== 'undefined' ? window : globalThis);
