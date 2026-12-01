'use strict';

const crypto = require('node:crypto');
const zlib = require("node:zlib");
const { promisify } = require('node:util');

const { cipherKeyGen, cipherKeyGenAsync } = require('tr-jwk');
const { kmac256 } = require('tr-kmac');

const randomBytes = promisify(crypto.randomBytes);
const generateKeyPair = promisify(crypto.generateKeyPair);
const encapsulate = promisify(crypto.encapsulate);
const decapsulate = promisify(crypto.decapsulate);
const deflateRaw = promisify(zlib.deflateRaw);
const inflateRaw = promisify(zlib.inflateRaw);

const kwAlgOpts = {
    A128GCMKW: { keyLength: 128, nodeJsCipherId: 'aes-128-gcm', enc: 'A128GCM' },
    A192GCMKW: { keyLength: 192, nodeJsCipherId: 'aes-192-gcm', enc: 'A192GCM' },
    A256GCMKW: { keyLength: 256, nodeJsCipherId: 'aes-256-gcm', enc: 'A256GCM' }
};

const simpleKwAlgOpts = {
    A128KW: { keyLength: 128, nodeJsCipherId: 'id-aes128-wrap', enc: 'A128GCM' },
    A192KW: { keyLength: 192, nodeJsCipherId: 'id-aes192-wrap', enc: 'A192GCM' },
    A256KW: { keyLength: 256, nodeJsCipherId: 'id-aes256-wrap', enc: 'A256GCM' }
};

const rsaAlgOpts = {
    'RSA1_5':       { padding: crypto.constants.RSA_PKCS1_PADDING },
    'RSA-OAEP':     { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
    'RSA-OAEP-256': { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }
};

const AES_KW_IV = Buffer.from('a6a6a6a6a6a6a6a6', 'hex');

// Upper bound for the inflated plaintext of a zip:"DEF" token, unless the
// caller of decrypt passes another maxDecompressedLength. Protects against
// decompression bombs; tokens may be minted by anyone holding a public key.
const DEFAULT_MAX_DECOMPRESSED_LENGTH = 64 * 1024 * 1024;

// Upper bound for the recipients of a JSON-serialized token that
// decryptJson and unwrapJson accept, unless the caller passes another
// maxRecipients.
// Finding the right recipient may cost a private-key operation for each.
const DEFAULT_MAX_RECIPIENTS = 64;

const encAlgOpts = {
    A128GCM: { keyLength: 128, nodeJsCipherId: 'aes-128-gcm' },
    A192GCM: { keyLength: 192, nodeJsCipherId: 'aes-192-gcm' },
    A256GCM: { keyLength: 256, nodeJsCipherId: 'aes-256-gcm' }
};

const ecdhCurveOpts = {
    'P-256': { enc: 'A128GCM' },
    'P-384': { enc: 'A192GCM' },
    'P-521': { enc: 'A256GCM' }
};

// ECDH-ES key agreement with AES key wrap (RFC 7518 section 4.6): the Concat
// KDF output wraps a random CEK. enc is the content encryption of a compact
// token; encryptJson always uses JSON_ENC.
const ecdhKwAlgOpts = {
    'ECDH-ES+A128KW': { keyLength: 128, nodeJsCipherId: 'id-aes128-wrap', enc: 'A128GCM' },
    'ECDH-ES+A192KW': { keyLength: 192, nodeJsCipherId: 'id-aes192-wrap', enc: 'A192GCM' },
    'ECDH-ES+A256KW': { keyLength: 256, nodeJsCipherId: 'id-aes256-wrap', enc: 'A256GCM' }
};

// ML-KEM direct key encapsulation following draft-ietf-jose-pqc-kem-05.
// The algorithm identifiers carry a collision-resistant suffix (RFC 7515
// section 4.1.1) because the draft is not final; the construction is frozen
// at draft-05 semantics for these names regardless of later draft changes.
const mlKemAlgOpts = {
    'ML-KEM-512@spinium.com': { jwkAlg: 'ML-KEM-512', ctLength: 768, enc: 'A256GCM' },
    'ML-KEM-768@spinium.com': { jwkAlg: 'ML-KEM-768', ctLength: 1088, enc: 'A256GCM' },
    'ML-KEM-1024@spinium.com': { jwkAlg: 'ML-KEM-1024', ctLength: 1568, enc: 'A256GCM' }
};

// ML-KEM Key Agreement with Key Wrapping (draft-ietf-jose-pqc-kem-05
// section 6.2), suffixed and frozen at draft-05 semantics like the direct
// mode: the KDF output, keydatalen being the key wrap key length, wraps a
// random CEK with AES key wrap; "ek" carries the KEM ciphertext.
const mlKemKwAlgOpts = {
    'ML-KEM-512+A128KW@spinium.com': { jwkAlg: 'ML-KEM-512', ctLength: 768, keyLength: 128,
                                       nodeJsCipherId: 'id-aes128-wrap', enc: 'A256GCM' },
    'ML-KEM-768+A192KW@spinium.com': { jwkAlg: 'ML-KEM-768', ctLength: 1088, keyLength: 192,
                                       nodeJsCipherId: 'id-aes192-wrap', enc: 'A256GCM' },
    'ML-KEM-1024+A256KW@spinium.com': { jwkAlg: 'ML-KEM-1024', ctLength: 1568, keyLength: 256,
                                        nodeJsCipherId: 'id-aes256-wrap', enc: 'A256GCM' }
};

// encryptJson encrypts the content once for all recipients, so they share
// one content encryption.
const JSON_ENC = 'A256GCM';

// Key management modes that wrap a random CEK. Only these can share a CEK,
// that is, serve several recipients of one token.
const wrapModes = new Set([ 'kw', 'skw', 'rsa', 'ecdhkw', 'mlkemkw' ]);

function encrypt(alg, jwk, data, options) {
    const p = _encryptPrelude(alg, jwk, options);
    const headerData = { alg, enc: p.enc };
    const contentKey = (wrapModes.has(p.mode) ?
                        Buffer.from(cipherKeyGen(p.enc).k, 'base64url') :
                        null);
    const km = _keyManagement(alg, jwk, p, contentKey, _kmAux(p, jwk), headerData);
    _headerKid(headerData, jwk);
    const z = _compress(_rawPlaintext(data), p.compressOpt);
    if (z.zip) {
        headerData.zip = z.zip;
    }
    return _encryptFinish(headerData, km.contentKey, km.encryptedKey,
                          z.plaintext, crypto.randomBytes(12), p.extendedReturn);
}

async function encryptAsync(alg, jwk, data, options) {
    const p = _encryptPrelude(alg, jwk, options);
    const headerData = { alg, enc: p.enc };
    const contentKey = (wrapModes.has(p.mode) ?
                        Buffer.from((await cipherKeyGenAsync(p.enc)).k, 'base64url') :
                        null);
    const km = _keyManagement(alg, jwk, p, contentKey, await _kmAuxAsync(p, jwk), headerData);
    _headerKid(headerData, jwk);
    const z = await _compressAsync(_rawPlaintext(data), p.compressOpt);
    if (z.zip) {
        headerData.zip = z.zip;
    }
    return _encryptFinish(headerData, km.contentKey, km.encryptedKey,
                          z.plaintext, await randomBytes(12), p.extendedReturn);
}

// JWE JSON Serialization (RFC 7516 section 7.2.1, general syntax): the
// content is encrypted once with a random CEK, and the CEK is wrapped for
// each recipient separately.
function encryptJson(recipients, data, options) {
    const p = _encryptJsonPrelude(recipients, options);
    const contentKey = Buffer.from(cipherKeyGen(JSON_ENC).k, 'base64url');
    const rs = p.recipients.map((r) => _jsonRecipient(r, contentKey, _kmAux(r.p, r.jwk)));
    const z = _compress(_rawPlaintext(data), p.compressOpt);
    return _encryptJsonFinish(rs, contentKey, z, crypto.randomBytes(12), p.extendedReturn);
}

async function encryptJsonAsync(recipients, data, options) {
    const p = _encryptJsonPrelude(recipients, options);
    const contentKey = Buffer.from((await cipherKeyGenAsync(JSON_ENC)).k, 'base64url');
    const rs = [];
    for (const r of p.recipients) {
        rs.push(_jsonRecipient(r, contentKey, await _kmAuxAsync(r.p, r.jwk)));
    }
    const z = await _compressAsync(_rawPlaintext(data), p.compressOpt);
    return _encryptJsonFinish(rs, contentKey, z, await randomBytes(12), p.extendedReturn);
}

function _encryptOptions(options) {
    if (options === undefined || options === null) {
        options = {};
    }
    if (! ((typeof options === 'object') && ! Array.isArray(options))) {
        throw new Error('Invalid options');
    }
    {
        const known = new Set([ 'compressPayload', 'extendedReturn' ]);
        for (const k of Object.keys(options)) {
            if (! known.has(k)) {
                throw new Error('Unknown option: ' + k);
            }
        }
    }
    const compressOpt = options.compressPayload ?? false;
    if (! (compressOpt === false || compressOpt === true || compressOpt === 'auto')) {
        throw new Error('Invalid compressPayload option');
    }
    const extendedReturn = options.extendedReturn ?? false;
    if (! (extendedReturn === false || extendedReturn === true)) {
        throw new Error('Invalid extendedReturn option');
    }
    return { compressOpt, extendedReturn };
}

function _encryptPrelude(alg, jwk, options) {
    const o = _encryptOptions(options);
    return Object.assign(o, _keyManagementPrelude(alg, jwk));
}

function _encryptJsonPrelude(recipients, options) {
    const o = _encryptOptions(options);
    if (! (Array.isArray(recipients) && (recipients.length > 0))) {
        throw new Error('Invalid recipients');
    }
    o.recipients = recipients.map((r) => {
        if (! _isObject(r)) {
            throw new Error('Invalid recipient');
        }
        for (const k of Object.keys(r)) {
            if (! [ 'alg', 'jwk' ].includes(k)) {
                throw new Error('Unknown recipient member: ' + k);
            }
        }
        const p = _keyManagementPrelude(r.alg, r.jwk);
        if (! (wrapModes.has(p.mode) && (r.alg !== 'RSA1_5'))) {
            throw new Error('Invalid encryption algorithm for JSON serialization');
        }
        return { alg: r.alg, jwk: r.jwk, p };
    });
    return o;
}

// Validates the algorithm and key of one recipient. keyBits and keyBytes
// are the length of the key wrap key in the key wrapping modes and of the
// content key otherwise; enc is the content encryption of a compact token.
function _keyManagementPrelude(alg, jwk) {
    var mode, enc, keyBytes = 0, keyBits = 0;
    if (kwAlgOpts[alg]) {
        if (! (jwk && (jwk?.kty === 'oct') && (/^[0-9a-zA-Z_-]{22,43}$/.test(jwk.k)))) {
            throw new Error('Invalid JWK key for key wrap');
        }
        mode = 'kw';
        enc = kwAlgOpts[alg]?.enc;
        keyBits = kwAlgOpts[alg]?.keyLength ?? 0;
        keyBytes = Math.ceil(keyBits / 8);
    } else if (simpleKwAlgOpts[alg]) {
        if (! (jwk && (jwk?.kty === 'oct') && (/^[0-9a-zA-Z_-]{22,43}$/.test(jwk.k)))) {
            throw new Error('Invalid JWK key for key wrap');
        }
        mode = 'skw';
        enc = simpleKwAlgOpts[alg]?.enc;
        keyBits = simpleKwAlgOpts[alg]?.keyLength ?? 0;
        keyBytes = Math.ceil(keyBits / 8);
    } else if (rsaAlgOpts[alg]) {
        if (! (jwk && (jwk?.kty === 'RSA'))) {
            throw new Error('Invalid JWK key for RSA encryption');
        }
        mode = 'rsa';
        const modulusLength = crypto.createPublicKey({ key: jwk, format: 'jwk' }).asymmetricKeyDetails.modulusLength;
        if (modulusLength < 1024) {
            throw new Error('RSA key too short');
        }
        enc = (modulusLength >= 2048) ? 'A256GCM' : 'A128GCM';
        keyBits = encAlgOpts[enc]?.keyLength ?? 0;
        keyBytes = Math.ceil(keyBits / 8);
    } else if (alg === 'dir') {
        if (! (jwk && (jwk?.kty === 'oct') && (/^[0-9a-zA-Z_-]{22,43}$/.test(jwk.k)))) {
            throw new Error('Invalid JWK key for direct encryption');
        }
        const dirKey = Buffer.from(jwk.k, 'base64url');
        enc = { 16: 'A128GCM', 24: 'A192GCM', 32: 'A256GCM' }[dirKey.length];
        if (! enc) {
            throw new Error('Invalid key length for direct encryption');
        }
        mode = 'dir';
        keyBits = encAlgOpts[enc]?.keyLength ?? 0;
        keyBytes = Math.ceil(keyBits / 8);
    } else if (alg === 'ECDH-ES') {
        if (! (jwk && (jwk?.kty === 'EC') && ecdhCurveOpts[jwk.crv])) {
            throw new Error('Invalid JWK key for ECDH');
        }
        mode = 'ecdh';
        enc = ecdhCurveOpts[jwk?.crv].enc;
        keyBits = encAlgOpts[enc]?.keyLength ?? 0;
        keyBytes = Math.ceil(keyBits / 8);
    } else if (Object.hasOwn(ecdhKwAlgOpts, alg)) {
        if (! (jwk && (jwk?.kty === 'EC') && Object.hasOwn(ecdhCurveOpts, jwk.crv))) {
            throw new Error('Invalid JWK key for ECDH');
        }
        mode = 'ecdhkw';
        enc = ecdhKwAlgOpts[alg].enc;
        keyBits = ecdhKwAlgOpts[alg].keyLength;
        keyBytes = Math.ceil(keyBits / 8);
    } else if (mlKemAlgOpts[alg]) {
        if (! (jwk && (jwk?.kty === 'AKP') && (jwk?.alg === mlKemAlgOpts[alg].jwkAlg))) {
            throw new Error('Invalid JWK key for ML-KEM');
        }
        mode = 'mlkem';
        enc = mlKemAlgOpts[alg].enc;
        keyBits = encAlgOpts[enc]?.keyLength ?? 0;
        keyBytes = Math.ceil(keyBits / 8);
    } else if (Object.hasOwn(mlKemKwAlgOpts, alg)) {
        if (! (jwk && (jwk?.kty === 'AKP') && (jwk?.alg === mlKemKwAlgOpts[alg].jwkAlg))) {
            throw new Error('Invalid JWK key for ML-KEM');
        }
        mode = 'mlkemkw';
        enc = mlKemKwAlgOpts[alg].enc;
        keyBits = mlKemKwAlgOpts[alg].keyLength;
        keyBytes = Math.ceil(keyBits / 8);
    }
    if (! (keyBits && keyBytes)) {
        throw new Error('Invalid encryption algorithm');
    }
    return { mode, enc, keyBits, keyBytes };
}

// The randomness and slow key operations a key management mode needs, made
// in advance so that the sync and async APIs share _keyManagement.
function _kmAux(p, jwk) {
    switch (p.mode) {
    case 'kw':
        return { kwIv: crypto.randomBytes(12) };
    case 'ecdh':
    case 'ecdhkw':
        return { ephemeralKeys: crypto.generateKeyPairSync('ec', { namedCurve: jwk.crv }) };
    case 'mlkem':
    case 'mlkemkw':
        return { encapsulation: crypto.encapsulate(crypto.createPublicKey({ key: jwk, format: 'jwk' })) };
    }
    return {};
}

async function _kmAuxAsync(p, jwk) {
    switch (p.mode) {
    case 'kw':
        return { kwIv: await randomBytes(12) };
    case 'ecdh':
    case 'ecdhkw':
        return { ephemeralKeys: await generateKeyPair('ec', { namedCurve: jwk.crv }) };
    case 'mlkem':
    case 'mlkemkw':
        return { encapsulation: await encapsulate(crypto.createPublicKey({ key: jwk, format: 'jwk' })) };
    }
    return {};
}

// Key management for one recipient. The wrapping modes wrap the given
// content key; the direct modes derive the content key. Parameters of the
// mode (iv, tag, epk, ek) are added to headerData.
function _keyManagement(alg, jwk, p, contentKey, aux, headerData) {
    switch (p.mode) {
    case 'kw':
        return { contentKey,
                 encryptedKey: _kwWrapCek(alg, jwk, p.keyBytes, contentKey, aux.kwIv, headerData) };
    case 'skw':
        return { contentKey,
                 encryptedKey: _skwWrapCek(alg, jwk, p.keyBytes, contentKey) };
    case 'rsa':
        return { contentKey,
                 encryptedKey: _rsaWrapCek(alg, jwk, contentKey) };
    case 'ecdhkw':
        return { contentKey,
                 encryptedKey: _aesKwWrap(ecdhKwAlgOpts[alg].nodeJsCipherId,
                                          _ecdhAgree(alg, p.keyBits, p.keyBytes, jwk,
                                                     aux.ephemeralKeys, headerData),
                                          contentKey) };
    case 'mlkemkw':
        return { contentKey,
                 encryptedKey: _aesKwWrap(mlKemKwAlgOpts[alg].nodeJsCipherId,
                                          _mlKemEncap(alg, p.keyBits, p.keyBytes,
                                                      aux.encapsulation, headerData),
                                          contentKey) };
    case 'dir':
        return { contentKey: Buffer.from(jwk.k, 'base64url'),
                 encryptedKey: Buffer.alloc(0) };
    case 'ecdh':
        return { contentKey: _ecdhAgree(p.enc, p.keyBits, p.keyBytes, jwk,
                                        aux.ephemeralKeys, headerData),
                 encryptedKey: Buffer.alloc(0) };
    case 'mlkem':
        return { contentKey: _mlKemEncap(alg, p.keyBits, p.keyBytes,
                                         aux.encapsulation, headerData),
                 encryptedKey: Buffer.alloc(0) };
    }
    throw new Error('Internal error');
}

function _kwWrapCek(alg, jwk, keyBytes, contentKey, kwIv, headerData) {
    if (! [ null, undefined, alg ].includes(jwk.alg)) {
        throw new Error('Invalid JWK key algorithm');
    }
    const kwKey = Buffer.from(jwk.k, 'base64url');
    if (kwKey.length != keyBytes) {
        throw new Error('Invalid JWK key length');
    }
    const kwCipher = crypto.createCipheriv(kwAlgOpts[alg].nodeJsCipherId, kwKey, kwIv);
    const encryptedContentKey = Buffer.concat([kwCipher.update(contentKey), kwCipher.final()]);
    const kwTag = kwCipher.getAuthTag();
    Object.assign(headerData, { iv: kwIv.toString('base64url'),
                                tag: kwTag.toString('base64url') });
    return encryptedContentKey;
}

function _skwWrapCek(alg, jwk, keyBytes, contentKey) {
    if (! [ null, undefined, alg ].includes(jwk.alg)) {
        throw new Error('Invalid JWK key algorithm');
    }
    const skwKey = Buffer.from(jwk.k, 'base64url');
    if (skwKey.length != keyBytes) {
        throw new Error('Invalid JWK key length');
    }
    return _aesKwWrap(simpleKwAlgOpts[alg].nodeJsCipherId, skwKey, contentKey);
}

function _aesKwWrap(nodeJsCipherId, wrapKey, contentKey) {
    const cipher = crypto.createCipheriv(nodeJsCipherId, wrapKey, AES_KW_IV);
    return Buffer.concat([ cipher.update(contentKey), cipher.final() ]);
}

function _aesKwUnwrap(nodeJsCipherId, wrapKey, encryptedKey) {
    try {
        const decipher = crypto.createDecipheriv(nodeJsCipherId, wrapKey, AES_KW_IV);
        return Buffer.concat([ decipher.update(encryptedKey), decipher.final() ]);
    } catch (_) {
        throw new Error('Unable to unwrap key');
    }
}

function _rsaWrapCek(alg, jwk, contentKey) {
    const rsaOpts = rsaAlgOpts[alg];
    const rsaPubKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    return crypto.publicEncrypt({ key: rsaPubKey, ...rsaOpts }, contentKey);
}

// Sender side of ECDH-ES: the Concat KDF output (the content key in direct
// mode, the key wrap key with +A*KW). algId is the KDF AlgorithmID: enc in
// direct mode, alg with key wrap (RFC 7518 section 4.6.2).
function _ecdhAgree(algId, keyBits, keyBytes, jwk, ephemeralKeys, headerData) {
    const recipientKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const sharedSecret = crypto.diffieHellman({ privateKey: ephemeralKeys.privateKey,
                                                publicKey: recipientKey });
    const epk = ephemeralKeys.publicKey.export({ format: 'jwk' });
    const otherInfo = _ecdhOtherInfo(algId, keyBits);
    const derivedKey = crypto.createHash('sha256')
        .update(_uint32be(1))
        .update(sharedSecret)
        .update(otherInfo)
        .digest()
        .subarray(0, keyBytes);
    Object.assign(headerData, { epk });
    return derivedKey;
}

// Sender side of ML-KEM: the KDF output (the content key in direct mode,
// the key wrap key with +A*KW).
function _mlKemEncap(alg, keyBits, keyBytes, encapsulation, headerData) {
    Object.assign(headerData, { ek: encapsulation.ciphertext.toString('base64url') });
    return _mlKemKdf(alg, keyBits, keyBytes, encapsulation.sharedKey);
}

function _mlKemKdf(alg, keyBits, keyBytes, sharedKey) {
    // draft-ietf-jose-pqc-kem-05: KMAC256(SS, AlgorithmID || SuppPubInfo,
    // keydatalen, "") with AlgorithmID (the literal "alg" value) and
    // SuppPubInfo encoded as in RFC 7518 section 4.6.2. keydatalen is the
    // content key length in direct mode and the key wrap key length with
    // key wrapping.
    const algBytes = Buffer.from(alg, 'ascii');
    return kmac256(sharedKey,
                   Buffer.concat([ _uint32be(algBytes.length), algBytes, _uint32be(keyBits) ]),
                   keyBytes);
}

function _isMlKem(t) {
    // The enc is pinned: the frozen construction always uses the fixed
    // content encryption of the algorithm (A256GCM), so anything else
    // in the header is malformed and rejected up front.
    return !! (mlKemAlgOpts[t.headerData?.alg] &&
               (t.headerData?.enc === mlKemAlgOpts[t.headerData?.alg].enc) &&
               (t.key.length === 0) &&
               (typeof t.headerData?.ek === 'string') &&
               /^[0-9a-zA-Z_-]+$/.test(t.headerData.ek));
}

function _isMlKemKw(t) {
    // The CEK is random and wrapped, so any supported enc is acceptable.
    return !! (Object.hasOwn(mlKemKwAlgOpts, t.headerData?.alg) &&
               encAlgOpts[t.headerData?.enc] &&
               (t.key.length > 0) &&
               (typeof t.headerData?.ek === 'string') &&
               /^[0-9a-zA-Z_-]+$/.test(t.headerData.ek));
}

// Recipient side of an ML-KEM token (_isMlKem or _isMlKemKw): the private
// key, the KEM ciphertext and the length of the KDF output.
function _mlKemPrep(t, jwk) {
    const alg = t.headerData.alg;
    const direct = Object.hasOwn(mlKemAlgOpts, alg);
    const opts = direct ? mlKemAlgOpts[alg] : mlKemKwAlgOpts[alg];
    if (! (jwk && (jwk?.kty === 'AKP') && (jwk?.alg === opts.jwkAlg))) {
        throw new Error('Invalid JWK key for ML-KEM');
    }
    const ct = Buffer.from(t.headerData.ek, 'base64url');
    if (ct.length !== opts.ctLength) {
        throw new Error('Invalid ML-KEM ciphertext');
    }
    const keyBits = direct ? encAlgOpts[t.headerData.enc].keyLength : opts.keyLength;
    return { alg,
             direct,
             opts,
             privateKey: crypto.createPrivateKey({ key: jwk, format: 'jwk' }),
             ct,
             keyBits,
             keyBytes: Math.ceil(keyBits / 8) };
}

function _mlKemFinish(t, m, sharedKey) {
    const derivedKey = _mlKemKdf(m.alg, m.keyBits, m.keyBytes, sharedKey);
    return m.direct ? derivedKey : _aesKwUnwrap(m.opts.nodeJsCipherId, derivedKey, t.key);
}

function _headerKid(headerData, jwk) {
    if (jwk.kid && (typeof(jwk.kid) === 'string')) {
        headerData.kid = jwk.kid;
    } else if (! [ null, undefined, '' ].includes(jwk.kid)) {
        throw new Error('Invalid JWK key identifier');
    }
}

function _rawPlaintext(data) {
    // RFC 7516 places no restriction on the plaintext content; tr-jwe carries
    // any JSON-serialisable value (object, array, string, number, boolean,
    // or null). JSON.stringify(undefined) yields `undefined`, which is not a
    // valid JSON value — reject that case explicitly.
    const rawJson = JSON.stringify(data);
    if (typeof rawJson !== 'string') {
        throw new Error('Invalid input data');
    }
    return Buffer.from(rawJson);
}

function _compress(rawPlaintext, compressOpt) {
    if (compressOpt === false) {
        return { plaintext: rawPlaintext, zip: undefined };
    }
    return _compressChoice(rawPlaintext, zlib.deflateRawSync(rawPlaintext), compressOpt);
}

async function _compressAsync(rawPlaintext, compressOpt) {
    if (compressOpt === false) {
        return { plaintext: rawPlaintext, zip: undefined };
    }
    return _compressChoice(rawPlaintext, await deflateRaw(rawPlaintext), compressOpt);
}

function _compressChoice(rawPlaintext, deflated, compressOpt) {
    // 'auto' compresses only when it makes the payload smaller.
    if ((compressOpt === true) || (deflated.length < rawPlaintext.length)) {
        return { plaintext: deflated, zip: 'DEF' };
    }
    return { plaintext: rawPlaintext, zip: undefined };
}

function _gcmEncrypt(enc, contentKey, iv, aad, plaintext) {
    const cipher = (crypto
                    .createCipheriv(encAlgOpts[enc].nodeJsCipherId, contentKey, iv)
                    .setAAD(aad));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return { ciphertext, tag: cipher.getAuthTag() };
}

function _cekJwk(enc, contentKey) {
    return { kty: 'oct',
             alg: enc,
             k: contentKey.toString('base64url'),
             key_ops: [ 'encrypt', 'decrypt' ] };
}

function _encryptFinish(headerData, contentKey, encryptedContentKey, plaintext, iv, extendedReturn) {
    const header = Buffer.from(JSON.stringify(headerData)).toString('base64url');
    const c = _gcmEncrypt(headerData.enc, contentKey, iv, Buffer.from(header, 'ascii'), plaintext);
    const token = (header + '.' +
                   encryptedContentKey.toString('base64url') + '.' +
                   iv.toString('base64url') + '.' +
                   c.ciphertext.toString('base64url') + '.' +
                   c.tag.toString('base64url'));
    if (extendedReturn) {
        return { token, contentEncryptionKey: _cekJwk(headerData.enc, contentKey) };
    }
    return token;
}

function _jsonRecipient(r, contentKey, aux) {
    const header = { alg: r.alg };
    const km = _keyManagement(r.alg, r.jwk, r.p, contentKey, aux, header);
    _headerKid(header, r.jwk);
    return { header, encrypted_key: km.encryptedKey.toString('base64url') };
}

function _encryptJsonFinish(recipients, contentKey, z, iv, extendedReturn) {
    // zip must be integrity protected (RFC 7516 section 4.1.3), so it goes
    // to the protected header with enc. Everything about a recipient is in
    // its own (unprotected) header.
    const protectedData = { enc: JSON_ENC };
    if (z.zip) {
        protectedData.zip = z.zip;
    }
    const protectedHeader = Buffer.from(JSON.stringify(protectedData)).toString('base64url');
    const c = _gcmEncrypt(JSON_ENC, contentKey, iv, Buffer.from(protectedHeader, 'ascii'), z.plaintext);
    const token = { protected: protectedHeader,
                    recipients,
                    iv: iv.toString('base64url'),
                    ciphertext: c.ciphertext.toString('base64url'),
                    tag: c.tag.toString('base64url') };
    if (extendedReturn) {
        return { token, contentEncryptionKey: _cekJwk(JSON_ENC, contentKey) };
    }
    return token;
}

function parse(token) {
    if (! (token && (typeof(token) === 'string'))) {
        throw new Error('Invalid JWE token');
    }
    const t = token.split('.');
    if (t.length != 5) {
        throw new Error('Invalid JWE token');
    }
    if (t.find((x) => (! /^[0-9a-zA-Z_-]*$/.test(x)))) {
        throw new Error('Invalid JWE token');
    }
    let r = { token,
              header: Buffer.from(t[0], 'ascii'),
              headerData: null,
              key: Buffer.from(t[1], 'base64url'),
              iv: Buffer.from(t[2], 'base64url'),
              ciphertext: Buffer.from(t[3], 'base64url'),
              tag:  Buffer.from(t[4], 'base64url') }
    try {
        const json = Buffer.from(t[0], 'base64url').toString('utf8');
        if (! /^\s*\{.*\}\s*$/.test(json)) {
            throw new Error('Invalid JWE header (not a JSON object)');
        }
        r.headerData = JSON.parse(json);
    } catch (_) {
        throw new Error('Invalid JWE header');
    }
    return r;
}

// Parses a JWE JSON Serialization token, general or flattened syntax
// (RFC 7516 section 7.2). Each recipient gets the union of the protected,
// shared unprotected and per-recipient headers, which must be disjoint.
function _parseJson(token, maxRecipients) {
    var j = token;
    if (typeof token === 'string') {
        try {
            j = JSON.parse(token);
        } catch (_) {
            throw new Error('Invalid JWE token');
        }
    }
    const absentOr = (v, test) => ((v === undefined) || test(v));
    if (! (_isObject(j) &&
           _isB64(j.iv) && _isB64(j.ciphertext) && _isB64(j.tag) &&
           absentOr(j.protected, _isB64) &&
           absentOr(j.aad, _isB64) &&
           absentOr(j.unprotected, _isObject))) {
        throw new Error('Invalid JWE token');
    }
    var recipients;
    if (j.recipients !== undefined) {
        if (! (Array.isArray(j.recipients) &&
               (j.recipients.length > 0) &&
               (j.header === undefined) &&
               (j.encrypted_key === undefined))) {
            throw new Error('Invalid JWE token');
        }
        recipients = j.recipients;
    } else {
        recipients = [ { header: j.header, encrypted_key: j.encrypted_key } ];
    }
    if (recipients.length > maxRecipients) {
        throw new Error('Too many JWE recipients');
    }
    const protectedData = (j.protected === undefined) ? {} : _headerObject(j.protected);
    const shared = j.unprotected ?? {};
    const r = {
        // RFC 7516 section 5.1 step 14.
        aad: Buffer.from((j.protected ?? '') + ((j.aad === undefined) ? '' : ('.' + j.aad)), 'ascii'),
        iv: Buffer.from(j.iv, 'base64url'),
        ciphertext: Buffer.from(j.ciphertext, 'base64url'),
        tag: Buffer.from(j.tag, 'base64url'),
        zip: protectedData.zip,
        recipients: recipients.map((x) => {
            if (! (_isObject(x) &&
                   absentOr(x.header, _isObject) &&
                   absentOr(x.encrypted_key, _isB64))) {
                throw new Error('Invalid JWE token');
            }
            const header = x.header ?? {};
            // zip must be integrity protected (RFC 7516 section 4.1.3).
            if (Object.hasOwn(shared, 'zip') || Object.hasOwn(header, 'zip')) {
                throw new Error('Invalid JWE header');
            }
            return { headerData: _jointHeader(protectedData, shared, header),
                     key: Buffer.from(x.encrypted_key ?? '', 'base64url') };
        })
    };
    if (! [ null, undefined, 'DEF' ].includes(r.zip)) {
        throw new Error('Invalid payload compression');
    }
    // Direct encryption and direct key agreement determine the CEK by the
    // recipient's key, so they allow only one recipient.
    if ((r.recipients.length > 1) && r.recipients.some((x) => _isDirectAlg(x.headerData.alg))) {
        throw new Error('Invalid JWE token');
    }
    return r;
}

function _jointHeader(...headers) {
    // A null prototype keeps a "__proto__" member an ordinary member.
    const joint = Object.create(null);
    for (const h of headers) {
        for (const k of Object.keys(h)) {
            if (k in joint) {
                throw new Error('Invalid JWE header');
            }
            joint[k] = h[k];
        }
    }
    // No extension is understood, so any critical one fails the token
    // (RFC 7515 section 4.1.11).
    if ('crit' in joint) {
        throw new Error('Invalid JWE header');
    }
    return joint;
}

function _headerObject(encoded) {
    var h;
    try {
        h = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    } catch (_) {
        h = undefined;
    }
    if (! _isObject(h)) {
        throw new Error('Invalid JWE header');
    }
    return h;
}

function _isDirectAlg(alg) {
    return ((alg === 'dir') || (alg === 'ECDH-ES') || Object.hasOwn(mlKemAlgOpts, alg));
}

function _isObject(v) {
    return ((v !== null) && (typeof v === 'object') && ! Array.isArray(v));
}

function _isB64(v) {
    return ((typeof v === 'string') && /^[0-9a-zA-Z_-]*$/.test(v));
}

// Recipients to try for a key, in order: those whose kid is the key's kid,
// then those without a kid, then the rest.
function _jsonCandidates(j, jwk) {
    const kid = ((typeof jwk?.kid === 'string') && jwk.kid) ? jwk.kid : undefined;
    if (kid === undefined) {
        return j.recipients;
    }
    const rank = (r) => ((r.headerData.kid === kid) ? 0 : ((r.headerData.kid === undefined) ? 1 : 2));
    return [ ...j.recipients ].sort((a, b) => (rank(a) - rank(b)));
}

// Finds the recipient the key opens: recovers its CEK and checks that the
// CEK decrypts the content. Returns null if none does.
function _jsonOpen(j, jwk) {
    for (const r of _jsonCandidates(j, jwk)) {
        try {
            return _jsonOpenWith(j, r, _recoverCek(r, jwk));
        } catch (_) {
            continue;
        }
    }
    return null;
}

async function _jsonOpenAsync(j, jwk) {
    for (const r of _jsonCandidates(j, jwk)) {
        try {
            return _jsonOpenWith(j, r, await _recoverCekAsync(r, jwk));
        } catch (_) {
            continue;
        }
    }
    return null;
}

function _jsonOpenWith(j, r, contentKey) {
    const enc = r.headerData.enc;
    if (! Object.hasOwn(encAlgOpts, enc)) {
        throw new Error('Invalid encryption algorithm');
    }
    const plaintext = _dec(j.ciphertext,
                           { kty: 'oct', alg: enc, k: contentKey.toString('base64url') },
                           j.iv,
                           j.tag,
                           j.aad);
    return { enc, contentKey, plaintext };
}

function _decryptPrelude(options, known) {
    if (options === undefined || options === null) {
        options = {};
    }
    if (! ((typeof options === 'object') && ! Array.isArray(options))) {
        throw new Error('Invalid options');
    }
    known = known ?? [ 'maxDecompressedLength', 'maxRecipients' ];
    for (const k of Object.keys(options)) {
        if (! known.includes(k)) {
            throw new Error('Unknown option: ' + k);
        }
    }
    const maxDecompressedLength = options.maxDecompressedLength ?? DEFAULT_MAX_DECOMPRESSED_LENGTH;
    if (! (Number.isSafeInteger(maxDecompressedLength) && (maxDecompressedLength > 0))) {
        throw new Error('Invalid maxDecompressedLength option');
    }
    const maxRecipients = options.maxRecipients ?? DEFAULT_MAX_RECIPIENTS;
    if (! (Number.isSafeInteger(maxRecipients) && (maxRecipients > 0))) {
        throw new Error('Invalid maxRecipients option');
    }
    return { maxDecompressedLength, maxRecipients };
}

// decrypt and unwrap take compact tokens only, decryptJson and unwrapJson
// JSON-serialized ones only. Keeping them apart means that a caller who
// checks a compact token's header itself (say, pins the alg of a key) is
// never handed a token of the other format by the same call.
function decrypt(token, jwk, options) {
    const { maxDecompressedLength } = _decryptPrelude(options, [ 'maxDecompressedLength' ]);
    const t = parse(token);
    const enc = t.headerData?.enc;
    if (! encAlgOpts[enc]) {
        throw new Error('Invalid encryption algorithm');
    }
    if (! [ null, undefined, 'DEF' ].includes(t.headerData?.zip)) {
        throw new Error('Invalid payload compression');
    }
    const inflateOpts = { maxOutputLength: maxDecompressedLength };
    var plaintext;
    try {
        const key = _recoverCek(t, jwk);
        plaintext = _dec(t.ciphertext,
                         { kty: 'oct',
                           alg: t.headerData.enc,
                           k: key.toString('base64url') },
                         t.iv,
                         t.tag,
                         t.header);
        if (t.headerData.zip === 'DEF') {
            plaintext = zlib.inflateRawSync(plaintext, inflateOpts);
        }
    } catch (_) {
        plaintext = undefined;
    }
    if (! plaintext) {
        // Just try if the submitted key happens to be content key instead.
        try {
            plaintext = _dec(t.ciphertext, jwk, t.iv, t.tag, t.header);
            if (t.headerData.zip === 'DEF') {
                plaintext = zlib.inflateRawSync(plaintext, inflateOpts);
            }
        } catch (_) {
            plaintext = undefined;
        }
    }
    if (! plaintext) {
        throw new Error('Unable to decrypt JWE token');
    }
    var payload = _jsonBufToObj(plaintext);
    return payload;
}

async function decryptAsync(token, jwk, options) {
    const { maxDecompressedLength } = _decryptPrelude(options, [ 'maxDecompressedLength' ]);
    const t = parse(token);
    const enc = t.headerData?.enc;
    if (! encAlgOpts[enc]) {
        throw new Error('Invalid encryption algorithm');
    }
    if (! [ null, undefined, 'DEF' ].includes(t.headerData?.zip)) {
        throw new Error('Invalid payload compression');
    }
    const inflateOpts = { maxOutputLength: maxDecompressedLength };
    var plaintext;
    try {
        const key = await _recoverCekAsync(t, jwk);
        plaintext = _dec(t.ciphertext,
                         { kty: 'oct',
                           alg: t.headerData.enc,
                           k: key.toString('base64url') },
                         t.iv,
                         t.tag,
                         t.header);
        if (t.headerData.zip === 'DEF') {
            plaintext = await inflateRaw(plaintext, inflateOpts);
        }
    } catch (_) {
        plaintext = undefined;
    }
    if (! plaintext) {
        // Just try if the submitted key happens to be content key instead.
        try {
            plaintext = _dec(t.ciphertext, jwk, t.iv, t.tag, t.header);
            if (t.headerData.zip === 'DEF') {
                plaintext = await inflateRaw(plaintext, inflateOpts);
            }
        } catch (_) {
            plaintext = undefined;
        }
    }
    if (! plaintext) {
        throw new Error('Unable to decrypt JWE token');
    }
    var payload = _jsonBufToObj(plaintext);
    return payload;
}

function decryptJson(token, jwk, options) {
    const { maxDecompressedLength, maxRecipients } = _decryptPrelude(options);
    const j = _parseJson(token, maxRecipients);
    const plaintext = _jsonPlaintext(j, jwk, _jsonOpen(j, jwk));
    if (j.zip !== 'DEF') {
        return _jsonBufToObj(plaintext);
    }
    var inflated;
    try {
        inflated = zlib.inflateRawSync(plaintext, { maxOutputLength: maxDecompressedLength });
    } catch (_) {
        throw new Error('Unable to decrypt JWE token');
    }
    return _jsonBufToObj(inflated);
}

async function decryptJsonAsync(token, jwk, options) {
    const { maxDecompressedLength, maxRecipients } = _decryptPrelude(options);
    const j = _parseJson(token, maxRecipients);
    const plaintext = _jsonPlaintext(j, jwk, await _jsonOpenAsync(j, jwk));
    if (j.zip !== 'DEF') {
        return _jsonBufToObj(plaintext);
    }
    var inflated;
    try {
        inflated = await inflateRaw(plaintext, { maxOutputLength: maxDecompressedLength });
    } catch (_) {
        throw new Error('Unable to decrypt JWE token');
    }
    return _jsonBufToObj(inflated);
}

// The content of a JSON token as opened by a recipient, or else, as with a
// compact token, with the key taken as the content key itself.
function _jsonPlaintext(j, jwk, opened) {
    if (opened) {
        return opened.plaintext;
    }
    try {
        return _dec(j.ciphertext, jwk, j.iv, j.tag, j.aad);
    } catch (_) {
        throw new Error('Unable to decrypt JWE token');
    }
}

function unwrap(token, jwk) {
    const t = parse(token);
    const enc = t.headerData?.enc;
    if (! encAlgOpts[enc]) {
        throw new Error('Invalid token encryption');
    }
    try {
        return _cekJwk(t.headerData.enc, _recoverCek(t, jwk));
    } catch (_) {
        throw new Error('Unable to unwrap JWE wrapped key');
    }
}

async function unwrapAsync(token, jwk) {
    const t = parse(token);
    const enc = t.headerData?.enc;
    if (! encAlgOpts[enc]) {
        throw new Error('Invalid token encryption');
    }
    try {
        return _cekJwk(t.headerData.enc, await _recoverCekAsync(t, jwk));
    } catch (_) {
        throw new Error('Unable to unwrap JWE wrapped key');
    }
}

function unwrapJson(token, jwk, options) {
    const { maxRecipients } = _decryptPrelude(options, [ 'maxRecipients' ]);
    const opened = _jsonOpen(_parseJson(token, maxRecipients), jwk);
    if (! opened) {
        throw new Error('Unable to unwrap JWE wrapped key');
    }
    return _cekJwk(opened.enc, opened.contentKey);
}

async function unwrapJsonAsync(token, jwk, options) {
    const { maxRecipients } = _decryptPrelude(options, [ 'maxRecipients' ]);
    const opened = await _jsonOpenAsync(_parseJson(token, maxRecipients), jwk);
    if (! opened) {
        throw new Error('Unable to unwrap JWE wrapped key');
    }
    return _cekJwk(opened.enc, opened.contentKey);
}

// The CEK of one recipient: t.headerData is its (joint) header and t.key
// its encrypted key.
function _recoverCek(t, jwk) {
    if ((kwAlgOpts[t.headerData?.alg] &&
         encAlgOpts[t.headerData?.enc] &&
         /^[0-9a-zA-Z_-]{2,}$/.test(t.headerData?.iv) &&
         /^[0-9a-zA-Z_-]{2,}$/.test(t.headerData?.tag))) {
        return _dec(t.key,
                    _kwUnwrapKey(jwk, t.headerData.alg),
                    Buffer.from(t.headerData.iv, 'base64url'),
                    Buffer.from(t.headerData.tag, 'base64url'));
    } else if ((simpleKwAlgOpts[t.headerData?.alg] &&
                encAlgOpts[t.headerData?.enc] &&
                (t.key.length > 0))) {
        return _simpleKwUnwrap(t.key, t.headerData.alg, jwk);
    } else if ((rsaAlgOpts[t.headerData?.alg] &&
                encAlgOpts[t.headerData?.enc] &&
                (t.key.length > 0))) {
        return _rsaUnwrap(t.key, t.headerData.alg, jwk);
    } else if ((t.headerData?.alg === 'dir') &&
               encAlgOpts[t.headerData?.enc] &&
               (t.key.length === 0)) {
        if (! (jwk && (jwk?.kty === 'oct') && (/^[0-9a-zA-Z_-]{22,43}$/.test(jwk.k)))) {
            throw new Error('Invalid JWK key for direct decryption');
        }
        const dirKey = Buffer.from(jwk.k, 'base64url');
        if (dirKey.length * 8 !== encAlgOpts[t.headerData.enc].keyLength) {
            throw new Error('Key length does not match enc algorithm');
        }
        return dirKey;
    } else if ((t.headerData?.alg === 'ECDH-ES') &&
               encAlgOpts[t.headerData?.enc] &&
               (t.key.length === 0) &&
               (t.headerData?.epk?.kty === 'EC') &&
               ecdhCurveOpts[t.headerData?.epk?.crv]) {
        return _ecdhKey(t.headerData.enc, encAlgOpts[t.headerData.enc].keyLength,
                        t.headerData.epk, jwk, t.headerData.apu, t.headerData.apv);
    } else if (Object.hasOwn(ecdhKwAlgOpts, t.headerData?.alg) &&
               encAlgOpts[t.headerData?.enc] &&
               (t.key.length > 0) &&
               (t.headerData?.epk?.kty === 'EC') &&
               Object.hasOwn(ecdhCurveOpts, t.headerData?.epk?.crv)) {
        const opts = ecdhKwAlgOpts[t.headerData.alg];
        return _aesKwUnwrap(opts.nodeJsCipherId,
                            _ecdhKey(t.headerData.alg, opts.keyLength,
                                     t.headerData.epk, jwk, t.headerData.apu, t.headerData.apv),
                            t.key);
    } else if (_isMlKem(t) || _isMlKemKw(t)) {
        const m = _mlKemPrep(t, jwk);
        return _mlKemFinish(t, m, crypto.decapsulate(m.privateKey, m.ct));
    }
    throw new Error('Invalid token encryption');
}

// encrypt accepts an A*GCMKW key without an alg member; _dec picks the
// cipher from jwk.alg, so such a key takes the alg of the token. A key
// that has an alg is passed on unchanged.
function _kwUnwrapKey(jwk, alg) {
    if (jwk && (typeof jwk === 'object') && [ null, undefined ].includes(jwk.alg)) {
        return Object.assign({}, jwk, { alg });
    }
    return jwk;
}

async function _recoverCekAsync(t, jwk) {
    if (_isMlKem(t) || _isMlKemKw(t)) {
        const m = _mlKemPrep(t, jwk);
        return _mlKemFinish(t, m, await decapsulate(m.privateKey, m.ct));
    }
    return _recoverCek(t, jwk);
}

function _dec(ciphertext, jwk, iv, tag, aad) {
    const algOpts = encAlgOpts[jwk?.alg] ?? kwAlgOpts[jwk?.alg] ?? null
    if (! algOpts) {
        throw new Error('Invalid cipher algorithm');
    }
    if (! (jwk && (jwk.kty === 'oct') && (/^[0-9a-zA-Z_-]{22,43}$/.test(jwk.k)))) {
        throw new Error('Invalid JWK key');
    }
    const key = Buffer.from(jwk.k, 'base64url');
    if (key.length * 8 != algOpts.keyLength) {
        throw new Error('Invalid JWK key length');
    }
    try {
        const decipher = crypto.createDecipheriv(algOpts.nodeJsCipherId, key, iv).setAuthTag(tag);
        if (aad) {
            decipher.setAAD(aad);
        }
        const plaintext = Buffer.concat([ decipher.update(ciphertext), decipher.final() ]);
        return plaintext;
    } catch (_) {
        throw new Error('Unable to decrypt token payload');
    }
}

// Recipient side of ECDH-ES: algId and keyBits as in _ecdhAgree.
function _ecdhKey(algId, keyBits, epk, jwk, apu, apv) {
    if (! (jwk && (jwk?.kty === 'EC') && (jwk?.crv === epk?.crv))) {
        throw new Error('Invalid JWK key for ECDH');
    }
    const keyBytes = Math.ceil(keyBits / 8);
    const privateKey = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
    const publicKey = crypto.createPublicKey({ key: epk, format: 'jwk' });
    const sharedSecret = crypto.diffieHellman({ privateKey, publicKey });
    return (crypto
            .createHash('sha256')
            .update(_uint32be(1))
            .update(sharedSecret)
            .update(_ecdhOtherInfo(algId, keyBits, apu, apv))
            .digest()
            .subarray(0, keyBytes));
}

function _ecdhOtherInfo(algId, keyBits, apu, apv) {
    const apuBytes = apu ? Buffer.from(apu, 'base64url') : Buffer.alloc(0);
    const apvBytes = apv ? Buffer.from(apv, 'base64url') : Buffer.alloc(0);
    return Buffer.concat([ _uint32be(algId.length),
                           Buffer.from(algId, 'ascii'),
                           _uint32be(apuBytes.length),
                           apuBytes,
                           _uint32be(apvBytes.length),
                           apvBytes,
                           _uint32be(keyBits) ]);
}

function _jsonBufToObj(b) {
    try {
        return JSON.parse(b.toString('utf8'));
    } catch (_) {
        throw new Error('Unable to decode JSON data');
    }
}

function _simpleKwUnwrap(encryptedKey, alg, jwk) {
    const opts = simpleKwAlgOpts[alg];
    if (! opts) {
        throw new Error('Invalid key wrap algorithm');
    }
    if (! (jwk && (jwk?.kty === 'oct') && (/^[0-9a-zA-Z_-]{22,43}$/.test(jwk.k)))) {
        throw new Error('Invalid JWK key for key unwrap');
    }
    const wrapKey = Buffer.from(jwk.k, 'base64url');
    if (wrapKey.length * 8 !== opts.keyLength) {
        throw new Error('Invalid JWK key length');
    }
    return _aesKwUnwrap(opts.nodeJsCipherId, wrapKey, encryptedKey);
}

function _rsaUnwrap(encryptedKey, alg, jwk) {
    const opts = rsaAlgOpts[alg];
    if (! opts) {
        throw new Error('Invalid RSA algorithm');
    }
    if (! (jwk && (jwk?.kty === 'RSA'))) {
        throw new Error('Invalid JWK key for RSA decryption');
    }
    try {
        const privateKey = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
        return crypto.privateDecrypt({ key: privateKey, ...opts }, encryptedKey);
    } catch (_) {
        throw new Error('Unable to decrypt RSA-encrypted key');
    }
}

function _uint32be(n) {
    const r = Buffer.alloc(4);
    r.writeUInt32BE(n);
    return r;
}

module.exports = { encrypt, encryptAsync, decrypt, decryptAsync, unwrap, unwrapAsync,
                   encryptJson, encryptJsonAsync, decryptJson, decryptJsonAsync,
                   unwrapJson, unwrapJsonAsync };
