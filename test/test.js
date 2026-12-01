'use strict';

const verbose = [ 'Y', 'YES' ].includes(process.env.VERBOSE);

const assert = require('node:assert/strict');

const crypto = require('node:crypto');

const { encrypt, encryptAsync, decrypt, decryptAsync, unwrap, unwrapAsync,
        encryptJson, encryptJsonAsync, decryptJson, decryptJsonAsync,
        unwrapJson, unwrapJsonAsync } = require('..');
const { cipherKeyGen, ecKeyGen, macKeyGen, mlKemKeyGen } = require('tr-jwk');
const { kmac256 } = require('tr-kmac');

const payload = { kukkuu: 'reset' };

function parseHeader(token) {
    const t = token.split('.');
    assert.equal(t.length, 5);
    assert.ok(t.every((x) => /^[0-9a-zA-Z_-]*$/.test(x)));
    return JSON.parse(Buffer.from(t[0], 'base64url').toString('utf8'));
}

function expectedZip(compressOpt) {
    if (compressOpt === true) {
        return 'DEF';
    }
    if (compressOpt === 'auto') {
        // The tiny test payload deflates larger than the original, so 'auto' must skip compression.
        return undefined;
    }
    return undefined;
}

function verboseOutput(header, token, key, ck, vk) {
    if (verbose) {
        console.log('Header: ' + JSON.stringify(header));
        console.log('Encrypted token: ' + token);
        console.log('Encryption key: ' + JSON.stringify(key));
        console.log('Content encryption key: ' + JSON.stringify(ck));
        if (vk !== undefined) {
            console.log('Verification key: ' + JSON.stringify(vk));
        }
    }
}

function testKw(alg, compressPayload) {
    const k = cipherKeyGen(alg);
    const token = encrypt(k.alg, k, payload, { compressPayload });
    const header = parseHeader(token);

    assert.equal(header.alg, alg);
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.match(header.iv, /^[0-9a-zA-Z_-]+$/);
    assert.match(header.tag, /^[0-9a-zA-Z_-]+$/);
    assert.deepEqual(decrypt(token, k), payload);

    const ck = unwrap(token, k);
    verboseOutput(header, token, k, ck);
    assert.deepEqual(decrypt(token, ck), payload);
    assert.equal(ck.alg, header.enc);
}

function testEcdh(crv, enc, compressPayload) {
    const k = ecKeyGen(crv);
    const token = encrypt('ECDH-ES', k.publicKey, payload, { compressPayload });
    const parts = token.split('.');
    const header = parseHeader(token);

    assert.equal(header.alg, 'ECDH-ES');
    assert.equal(header.enc, enc);
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.equal(parts[1], '');
    assert.equal(header.epk.kty, 'EC');
    assert.equal(header.epk.crv, crv);
    assert.match(header.epk.x, /^[0-9a-zA-Z_-]+$/);
    assert.match(header.epk.y, /^[0-9a-zA-Z_-]+$/);
    assert.deepEqual(decrypt(token, k.secretKey), payload);

    const ck = unwrap(token, k.secretKey);
    verboseOutput(header, token, k.publicKey, ck, k.secretKey);
    assert.deepEqual(decrypt(token, ck), payload);
    assert.equal(ck.alg, header.enc);
}

function toPublicJwk(jwk) {
    const { d, p, q, dp, dq, qi, ...pub } = jwk;
    return pub;
}

function testSimpleKw(alg, compressPayload) {
    const keyLengths = { A128KW: 16, A192KW: 24, A256KW: 32 };
    const keyBytes = keyLengths[alg];
    const k = { kty: 'oct', alg, k: crypto.randomBytes(keyBytes).toString('base64url') };
    const token = encrypt(alg, k, payload, { compressPayload });
    const header = parseHeader(token);

    assert.equal(header.alg, alg);
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.equal(header.iv, undefined);
    assert.equal(header.tag, undefined);
    assert.deepEqual(decrypt(token, k), payload);

    const ck = unwrap(token, k);
    verboseOutput(header, token, k, ck);
    assert.deepEqual(decrypt(token, ck), payload);
    assert.equal(ck.alg, header.enc);
}

function testRsa(alg, modulusLength, expectedEnc, compressPayload) {
    const rsaAlgForGen = modulusLength <= 1024 ? 'RS256' : (modulusLength <= 2048 ? 'RS384' : 'RS512');
    const privJwk = macKeyGen(rsaAlgForGen);
    const pubJwk = toPublicJwk(privJwk);
    const token = encrypt(alg, pubJwk, payload, { compressPayload });
    const header = parseHeader(token);

    assert.equal(header.alg, alg);
    assert.equal(header.enc, expectedEnc);
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.deepEqual(decrypt(token, privJwk), payload);

    const ck = unwrap(token, privJwk);
    verboseOutput(header, token, pubJwk, ck, privJwk);
    assert.deepEqual(decrypt(token, ck), payload);
    assert.equal(ck.alg, header.enc);
}

function testDir(keyBytes, expectedEnc, compressPayload) {
    const k = { kty: 'oct', k: crypto.randomBytes(keyBytes).toString('base64url') };
    const token = encrypt('dir', k, payload, { compressPayload });
    const header = parseHeader(token);

    assert.equal(header.alg, 'dir');
    assert.equal(header.enc, expectedEnc);
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.equal(token.split('.')[1], '');
    assert.deepEqual(decrypt(token, k), payload);

    const ck = unwrap(token, k);
    verboseOutput(header, token, k, ck);
    assert.deepEqual(decrypt(token, ck), payload);
    assert.equal(ck.alg, expectedEnc);
    assert.equal(ck.k, k.k);
}

const mlKemPinnedKey = {"priv":"89X6HWRdPGriWTZ6IQZFt9SHF_5aa5k4HQXVC9Pl4WmgerdQsCMPAKTEniqEwOQdne5ghuVMM7iDe0gf2umPsQ","kty":"AKP","alg":"ML-KEM-768","pub":"-TCOsJgLnmSoObhcoUvKPcNGhGMvLlaol6m2ypaCD_SkoLeglSgbRKdmLPQWxcy_CxHNIMfDl7FlOhsAItRxTwwoUkKtCXAkkEyCCLxef8YH48x4HQNfJpeuR9w7MoW776NFGLER0eXFmQUq9lEtKOWPoXR1K8fC8rwxbUp87MnFPnYceMSkuouY-FRW2ASWB0m8eKO_w9d7YRm26AsNQiB3Y3EWhVoJGtGBQuUarSo4-ncnwGIsuUeLckrNQTYiOjsQzdtIk4odECey4dIDH6K0I3Gfe7it5-cbGDOGv7OJXzh4R3djDCCa7MASwGcG7XHCzzcqM-NQh9KotcofiEwxaxSDLZkAkxMo24uTR0YfXEs9ADWTn9Yj5wwp2ZRFagiNpaVa27NQ6dWBcok7tGqkD6tMEmUrFMFV_wUW-Dm-hcG3q2Z8AOSOFxZajst0GnpZmipBKRUOUeBdWMNCg4LPKgYEUVmXcudW1YpoGzY1UCvAcpJ7NOI38Icd2TUXKIEVatqfoBdCmJUqCBfJich_2MeU4fYKG9lrAP3DVPZkPMdOHXV22oUT5Pe8S7uMuchAxOYu9KE4KDYpa1V0E4BmwAxxKxsPcDFUtaDDzYdHCXDJvuMSZEVm6SQRsraWrpmBHmALiqyD1qi91Ayi1YxnERJNkyC8b_NDHQRGLeohvRgeN7kGenMJnpjJF5dtdiIjiuiavGu1ziOpLYIBvQFws5U53wolUvVdktG5t_xie9pMAHNZunCu2sVx5yjKhOOViKK-AVfAEIQa7awtXVWWACMLhtRWdWohNgI1K5mRYtskrmYcmapwA0tgsItYXxhOTPOY_hNAcHhLfNdAIiyz9NsVrrtzh1y9FrVUvUQMKPG5RJe_0KQXj6NQb9BEziXPcoBE2NoWO1kWacAWR0wjmIYAxod-OzOuCnYL6alsSzgegHOyc0cYJAfKK5UKW3SYclMICSnPHOO9zbpjhGiyh6uWbSgEnfAeuiVALVl3RIKv_imt8SqUuojDgOKWoLoUxZK7stlZqwxh_Gphbxi5X3Om0Pgjr0C19RKhtEIFrdClUuWlsImXtLZV58EhqCmIacYExuJXlCF5_cA4abQdH5wWwJK_Xutrs7s2HHpGTaFuffqWk3dX2Gt1_IHJrYrKM7W7WGVi5yEzs0kIYuohH5oRitMkROF88ymCKLSv2fwi4fmRKHlb51wFVOms_AbNujB5GttSs2MreDZs2vCTDXR6x5VwatovCzxxB5RzsyfKisq-abpx5DuFzvLNwuez-lMPZPsSgFESYOU-VnhIUgSYkoOHXAGjt9q3ZZA60Pkm5mkN3zyiYneM0YfMzBVCl5EvFrMPuyK5hIGujfRighFfiFQJLWmFg_QojXhDtsMAljQyWPmKSPY0MvN85Fak_sUKuxdeBIUwwZoa4sUzADFittMLchQj8cmjXpOu-yBesjVQuQwKgeFd9xZdJIp8gFop7ZitTbc4EnmlENMoPlDJ6EhZSmdECziOO6GgBxG3svyyNjKtgWkRb2B8qoPM1MSZaSREOR_laObLHory12CRSglb10OU6XgvB7A"};

const mlKemPinnedToken = (
    'eyJhbGciOiJNTC1LRU0tNzY4QHNwaW5pdW0uY29tIiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiZTht' +
    'LWhHYjJTSko5SU9xM0JkQ2J1WUIxMTdKMjVOTm9QVTF6SnA3T3Z6ZzQxa1FWdDF3bE9YYUJybmJD' +
    'NjFtYzlINDZJV003bFNUYW5DbmVSTU1GVHZDN09fRGpQdm9TMmgxWXpCN2p3TjZxUjZqMTBFSXZR' +
    'VVZOUGpOcTJ2VUhheW02ckhGU2loU0lnU1FfeWs2VjdFd1pQcS04cEU1OWRTd3lkRmRKck5sbkhU' +
    'NnNqNUxwUmdKQzJRSnJVTmRKSU9vb2Ric2ZtOV92LWgtTEtJOHk2N3gxbWllREtBcVY5c2VXSlVN' +
    'dVNSTThYSGE3SGpaTGdZc0xsMk1Ydk9CeHNTcmwtVkh5NFUxWjBwWERXZlpyQVo5RllfNDUxS09K' +
    'WkJGVHBBMnZtcV83ek8wRVQxNjU5bFdsTVJFbHVTcUFFNGhodGZHS3JYVFEyUXJfM1NvbEFyaW1I' +
    'MURHb0dMM3Y4dng4ZzMxTVdPMXQ3dXRyY3hQR2l5ODVZWkZxdUkxbGVqVkUxeTl6LWhMR19SV2l3' +
    'MGNOQkxvNF9ndWN0YTFXSTJKdTktRXozNER0TzczdXJiWHJac3ZrRExfSUJrQ3RKaGxmWGFxUldt' +
    'cVBqY244WWRZZFhSMUxEVDFQeG1ZZGlURFJiX0kyTlVydU9abHJZT2hMU1FTZ1gzMy1TbkU1UGFv' +
    'd3hxWEFYcWZRNkpWYk1NMHlYaXVKVmlKYWhEcnRzLU9iUS16bVlqZ0NaOG0yenYzVmVQZkVTYXN1' +
    'bl9ldS10a0dkb2ZjSVgwOC0yWDdVbjFKeGw0NE5GQkxwY1k4REFGZ0Ffakh5SG5QR2g0d1FKMzVs' +
    'M1pNSVowMHg0VjlTQjBfWWgyak9aZWhSWDdjZUtJbHZlcktRQk54ZHRhaXJobENJQmtjeVdtMTNl' +
    'ejR0TjhQc0U4MWM0aFhfTllEb1FqdEc2M3hTMm9yTHBxTEpTbzFkNXlOQmtsWFEzekJrSTRwbkVi' +
    'SDNaWFBBMkRSSWFJeGJYYzJCM1kxcl9jS0tvdTlJVURHM2NyQi1KWFNWcnVLRlBqd3pNRmFKUFls' +
    'SXh3NDlKNmp6YkkxT1RTNmNsYnlsWEZBSlFrS1lPQXVaeFQ5Xy14azdvTlgtckhqUnhkTEZtckdo' +
    'UDQ1ZGR2MnRvTWYtVEx3TktoaTlkYWd4a1RaOGNTYVVnN0kwS3dRbEdlQi1zYUpNTDM0S0hjVFhu' +
    'cjFSWEdkTzlNWHhMSTNtejRCc09NRmYyMDU5dHViSFpRVkF4ZWdWT1RUeUhQb2RWVm9EaXUwZmJ4' +
    'by12UnpVOWpZLW9hRHpvcTd5end3Mm1aZlNzSjM2Z0I2MVhYRWhWd0llQ2swejVlVnF5aXhSZElx' +
    'NU9LT2E1cDNUcnEySzI3eUhUY0FaX2ZDN2lRT0dCN3NMYXlOeE5ERWZ5U2twTExHcjVrYmFxSlZu' +
    'YTZnNUNVVFAxRDFvZVJSNW43ZUZ4U2pvNVFMSU1ZVk96Z3JCV3FzOHhDcjVQZ3ZrM05mVjRJU0Ny' +
    'Um5HcFRzamwxTGItaURrR05qSlEwSE42NWU4ai13ZFctVlM5VE1KQVRlbGlpSF9SaGxOSk5hOEwx' +
    'eWRBR0s0Q0oyWTZtdkVJSWJkbU9aTmlYY2laYk9LSkRFclR0NFNIR0ZPYkU5cUFhdlhuNUpmQ1Zo' +
    'Umx6cXhudTQ4aW1hTExFUngtWWg3NlVrRHpLMm9IRHZudEpmSHNpeTRXendqcmN5c0ZQVDdIZXd3' +
    'dnRsdTNzT3BPNzhEbDJwQW5xWE9pYXlNMlNVcVpYT2FSQzl5VUFFalp1VVJjTjBySl93MF9qaHdQ' +
    'bHE4Z01QaFBJT2w3LWRHNmE0dE9fY1piamJhTXhVVEhwd3JSUVhuaGl2anE3eXJrZTI4X3FQMFJj' +
    'eFpDc01nV25QREdmUmc4eVVRMkNoVEEifQ..BLlUWTthZKebwY0k.1EGIOCfU6hAHqKJ3aR-ihPo' +
    'pBGePO5LvqQ._0_PH-wjRqeDlCUyzUnFFw');

const mlKemCtLengths = { 'ML-KEM-512': 768, 'ML-KEM-768': 1088, 'ML-KEM-1024': 1568 };
const mlKemVariants = Object.keys(mlKemCtLengths);

function testMlKem(variant, compressPayload) {
    const alg = variant + '@spinium.com';
    const kp = mlKemKeyGen(variant);
    const token = encrypt(alg, kp.publicKey, payload, { compressPayload });
    const parts = token.split('.');
    const header = parseHeader(token);

    assert.equal(header.alg, alg);
    assert.equal(header.enc, 'A256GCM');
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.equal(parts[1], '');
    assert.match(header.ek, /^[0-9a-zA-Z_-]+$/);
    assert.equal(Buffer.from(header.ek, 'base64url').length, mlKemCtLengths[variant]);
    assert.equal(header.kid, kp.publicKey.kid);
    assert.deepEqual(decrypt(token, kp.secretKey), payload);

    const ck = unwrap(token, kp.secretKey);
    verboseOutput(header, token, kp.publicKey, ck, kp.secretKey);
    assert.deepEqual(decrypt(token, ck), payload);
    assert.equal(ck.alg, 'A256GCM');

    // The private JWK is acceptable for encryption as well.
    assert.deepEqual(decrypt(encrypt(alg, kp.secretKey, payload), kp.secretKey), payload);

    // Wrong recipient key fails generically. ML-KEM implicit rejection makes
    // decapsulation "succeed" with an unrelated shared key, so (as with
    // ECDH-ES) unwrap returns a wrong CEK and only the GCM tag check fails.
    const kp2 = mlKemKeyGen(variant);
    assert.throws(() => decrypt(token, kp2.secretKey), /Unable to decrypt/);
    assert.throws(() => decrypt(token, unwrap(token, kp2.secretKey)), /Unable to decrypt/);

    // Tampered and truncated KEM ciphertexts fail generically.
    const headerData = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    for (const badEk of [ (headerData.ek[0] === 'A' ? 'B' : 'A') + headerData.ek.slice(1),
                          headerData.ek.slice(0, -4) ]) {
        const badHeader = Buffer.from(JSON.stringify({ ...headerData, ek: badEk })).toString('base64url');
        const badToken = [ badHeader, ...parts.slice(1) ].join('.');
        assert.throws(() => decrypt(badToken, kp.secretKey), /Unable to decrypt/);
    }

    // The enc is pinned to the construction's fixed A256GCM: a token
    // rewritten to any other enc is rejected (still generically).
    const badEnc = Buffer.from(JSON.stringify({ ...headerData, enc: 'A128GCM' })).toString('base64url');
    assert.throws(() => decrypt([ badEnc, ...parts.slice(1) ].join('.'), kp.secretKey),
                  /Unable to decrypt/);
}

[ true, false, 'auto' ].forEach((compressPayload) => {
    [ 'A128GCMKW', 'A192GCMKW', 'A256GCMKW' ].forEach((alg) => testKw(alg, compressPayload));

    [ 'A128KW', 'A192KW', 'A256KW' ].forEach((alg) => testSimpleKw(alg, compressPayload));

    [ [ 16, 'A128GCM' ],
      [ 24, 'A192GCM' ],
      [ 32, 'A256GCM' ] ].forEach((x) => testDir(...x, compressPayload));

    [ [ 'P-256', 'A128GCM' ],
      [ 'P-384', 'A192GCM' ],
      [ 'P-521', 'A256GCM' ] ].forEach((x) => testEcdh(...x, compressPayload));

    [ 'RSA1_5', 'RSA-OAEP', 'RSA-OAEP-256' ].forEach((alg) => {
        testRsa(alg, 1024, 'A128GCM', compressPayload);
        testRsa(alg, 2048, 'A256GCM', compressPayload);
    });

    mlKemVariants.forEach((variant) => testMlKem(variant, compressPayload));
});

// ML-KEM key/algorithm mismatches must throw on encrypt; the unsuffixed
// draft algorithm names are not implemented.
(function mlKemRejectsBadKeys() {
    const kp = mlKemKeyGen('ML-KEM-768');
    assert.throws(() => encrypt('ML-KEM-512@spinium.com', kp.publicKey, payload), /Invalid JWK key for ML-KEM/);
    assert.throws(() => encrypt('ML-KEM-768@spinium.com', ecKeyGen('P-256').publicKey, payload), /Invalid JWK key for ML-KEM/);
    assert.throws(() => encrypt('ML-KEM-768', kp.publicKey, payload), /Invalid encryption algorithm/);
})();

// The CEK derivation is frozen at draft-ietf-jose-pqc-kem-05 semantics:
// CEK = KMAC256(sharedKey, AlgorithmID || SuppPubInfo, keydatalen, "") with
// RFC 7518 section 4.6.2 encodings and the literal alg value as AlgorithmID.
// Recompute it here from the primitives, independently of jwe.js internals.
(function mlKemKdfIsDraft05() {
    const crypto = require('node:crypto');
    const alg = 'ML-KEM-768@spinium.com';
    const kp = mlKemKeyGen('ML-KEM-768');
    const token = encrypt(alg, kp.publicKey, payload);
    const header = parseHeader(token);
    const sharedKey = crypto.decapsulate(crypto.createPrivateKey({ key: kp.secretKey, format: 'jwk' }),
                                         Buffer.from(header.ek, 'base64url'));
    const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
    const cek = kmac256(sharedKey,
                        Buffer.concat([ u32(alg.length), Buffer.from(alg, 'ascii'), u32(256) ]),
                        32);
    assert.equal(unwrap(token, kp.secretKey).k, cek.toString('base64url'));
})();

// 'auto' must actually compress when the payload is highly compressible.
(function autoChoosesCompression() {
    const big = { blob: 'a'.repeat(4096) };
    const k = cipherKeyGen('A256GCMKW');
    const token = encrypt('A256GCMKW', k, big, { compressPayload: 'auto' });
    assert.equal(parseHeader(token).zip, 'DEF');
    assert.deepEqual(decrypt(token, k), big);
})();

// 'auto' must skip compression when the payload deflates larger.
(function autoSkipsCompression() {
    const k = cipherKeyGen('A256GCMKW');
    const token = encrypt('A256GCMKW', k, { x: 1 }, { compressPayload: 'auto' });
    assert.equal(parseHeader(token).zip, undefined);
})();

// extendedReturn must produce { token, contentEncryptionKey } that decrypts standalone.
(function extendedReturnRoundTrips() {
    const cases = [
        () => ({ key: cipherKeyGen('A256GCMKW'), alg: 'A256GCMKW' }),
        () => ({ key: { kty: 'oct', alg: 'A256KW',
                        k: crypto.randomBytes(32).toString('base64url') },
                 alg: 'A256KW' }),
        () => {
            const priv = macKeyGen('RS384');
            return { key: toPublicJwk(priv), alg: 'RSA-OAEP-256', recovery: priv };
        },
        () => {
            const ec = ecKeyGen('P-256');
            return { key: ec.publicKey, alg: 'ECDH-ES', recovery: ec.secretKey };
        },
        () => {
            const dirKey = { kty: 'oct', k: crypto.randomBytes(32).toString('base64url') };
            return { key: dirKey, alg: 'dir' };
        },
        () => {
            const kp = mlKemKeyGen('ML-KEM-768');
            return { key: kp.publicKey, alg: 'ML-KEM-768@spinium.com', recovery: kp.secretKey };
        }
    ];
    for (const make of cases) {
        const { key, alg, recovery } = make();
        const r = encrypt(alg, key, payload, { extendedReturn: true });
        assert.equal(typeof r, 'object');
        assert.equal(typeof r.token, 'string');
        assert.equal(r.contentEncryptionKey.kty, 'oct');
        assert.equal(r.contentEncryptionKey.alg, parseHeader(r.token).enc);
        // Decrypt with just the CEK — no access to the wrapping key.
        assert.deepEqual(decrypt(r.token, r.contentEncryptionKey), payload);
        // And — when applicable — also with the original recipient key.
        if (recovery) {
            assert.deepEqual(decrypt(r.token, recovery), payload);
        } else if (alg !== 'ECDH-ES' && alg !== 'RSA-OAEP-256') {
            assert.deepEqual(decrypt(r.token, key), payload);
        }
        assert.equal(r.contentEncryptionKey.k,
                     unwrap(r.token, recovery ?? key).k);
    }
})();

// Bad options must throw.
(function rejectsBadOptions() {
    const k = cipherKeyGen('A256GCMKW');
    assert.throws(() => encrypt('A256GCMKW', k, payload, 'nope'), /Invalid options/);
    assert.throws(() => encrypt('A256GCMKW', k, payload, { unknown: 1 }), /Unknown option/);
    assert.throws(() => encrypt('A256GCMKW', k, payload, { compressPayload: 'sometimes' }), /Invalid compressPayload/);
    assert.throws(() => encrypt('A256GCMKW', k, payload, { extendedReturn: 'yes' }), /Invalid extendedReturn/);
})();

// An A*GCMKW key without an alg member is accepted by encrypt and must
// decrypt and unwrap with the same key. A key with a non-matching alg
// must still fail.
(function gcmKwKeyWithoutAlgRoundTrips() {
    for (const [ alg, keyBytes ] of [ [ 'A128GCMKW', 16 ], [ 'A192GCMKW', 24 ], [ 'A256GCMKW', 32 ] ]) {
        const k = { kty: 'oct', k: crypto.randomBytes(keyBytes).toString('base64url') };
        const token = encrypt(alg, k, payload);
        assert.equal(parseHeader(token).alg, alg);
        assert.deepEqual(decrypt(token, k), payload);
        assert.equal(unwrap(token, k).alg, parseHeader(token).enc);
        assert.equal(k.alg, undefined);
    }
    const k = { kty: 'oct', k: crypto.randomBytes(32).toString('base64url') };
    const token = encrypt('A256GCMKW', k, payload);
    assert.throws(() => decrypt(token, { ...k, alg: 'A128GCMKW' }), /Unable to decrypt JWE token/);
    assert.throws(() => decrypt(token, { kty: 'oct', k: crypto.randomBytes(16).toString('base64url') }),
                  /Unable to decrypt JWE token/);
})();

// Decompression is bounded by maxDecompressedLength (default 64 MiB);
// the limit is inclusive. Uncompressed payloads are not limited.
const MAX_DECOMPRESSED_DEFAULT = 64 * 1024 * 1024;

(function decompressionIsBounded() {
    const big = 'a'.repeat(100000);
    const bigLength = JSON.stringify(big).length;
    const k = cipherKeyGen('A256GCMKW');
    const token = encrypt('A256GCMKW', k, big, { compressPayload: true });
    assert.ok(token.length < bigLength / 10);
    assert.equal(decrypt(token, k), big);
    assert.equal(decrypt(token, k, { maxDecompressedLength: bigLength }), big);
    assert.throws(() => decrypt(token, k, { maxDecompressedLength: bigLength - 1 }),
                  /Unable to decrypt JWE token/);
    // dir tokens go through the content-key fallback path as well.
    const dk = { kty: 'oct', k: crypto.randomBytes(32).toString('base64url') };
    const dirToken = encrypt('dir', dk, big, { compressPayload: true });
    assert.equal(decrypt(dirToken, dk, { maxDecompressedLength: bigLength }), big);
    assert.throws(() => decrypt(dirToken, dk, { maxDecompressedLength: bigLength - 1 }),
                  /Unable to decrypt JWE token/);
    const plainToken = encrypt('A256GCMKW', k, big);
    assert.equal(decrypt(plainToken, k, { maxDecompressedLength: 1 }), big);
    // unwrap does not inflate anything.
    assert.equal(unwrap(token, k).alg, 'A256GCM');
})();

(function decompressionDefaultLimit() {
    const over = 'a'.repeat(MAX_DECOMPRESSED_DEFAULT - 1);   // JSON is 2 bytes longer
    const exact = 'a'.repeat(MAX_DECOMPRESSED_DEFAULT - 2);
    const k = cipherKeyGen('A256GCMKW');
    const overToken = encrypt('A256GCMKW', k, over, { compressPayload: true });
    assert.throws(() => decrypt(overToken, k), /Unable to decrypt JWE token/);
    assert.equal(decrypt(overToken, k, { maxDecompressedLength: MAX_DECOMPRESSED_DEFAULT + 1 }).length,
                 over.length);
    const exactToken = encrypt('A256GCMKW', k, exact, { compressPayload: true });
    assert.equal(decrypt(exactToken, k).length, exact.length);
})();

// Bad decrypt options must throw.
(function decryptRejectsBadOptions() {
    const k = cipherKeyGen('A256GCMKW');
    const token = encrypt('A256GCMKW', k, payload);
    assert.deepEqual(decrypt(token, k, null), payload);
    assert.deepEqual(decrypt(token, k, {}), payload);
    assert.throws(() => decrypt(token, k, 'nope'), /Invalid options/);
    assert.throws(() => decrypt(token, k, []), /Invalid options/);
    assert.throws(() => decrypt(token, k, { unknown: 1 }), /Unknown option/);
    assert.deepEqual(decrypt(token, k, { maxDecompressedLength: null }), payload);
    assert.deepEqual(decrypt(token, k, { maxDecompressedLength: undefined }), payload);
    for (const bad of [ 0, -1, 1.5, '10', Infinity, NaN, 2 ** 53, true ]) {
        assert.throws(() => decrypt(token, k, { maxDecompressedLength: bad }),
                      /Invalid maxDecompressedLength option/);
    }
})();

// ECDH-ES key agreement with AES key wrap (RFC 7518 section 4.6) in the
// compact serialization. Unlike direct ECDH-ES, a wrong key fails already
// in the key unwrap.
const ecdhKwEnc = { 'ECDH-ES+A128KW': 'A128GCM', 'ECDH-ES+A192KW': 'A192GCM', 'ECDH-ES+A256KW': 'A256GCM' };

function testEcdhKw(alg, crv, compressPayload) {
    const kp = ecKeyGen(crv);
    const token = encrypt(alg, kp.publicKey, payload, { compressPayload });
    const parts = token.split('.');
    const header = parseHeader(token);

    assert.equal(header.alg, alg);
    assert.equal(header.enc, ecdhKwEnc[alg]);
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.equal(header.epk.kty, 'EC');
    assert.equal(header.epk.crv, crv);
    assert.equal(header.epk.d, undefined);
    assert.equal(header.kid, kp.publicKey.kid);
    assert.equal(Buffer.from(parts[1], 'base64url').length,
                 { A128GCM: 24, A192GCM: 32, A256GCM: 40 }[header.enc]);
    assert.deepEqual(decrypt(token, kp.secretKey), payload);

    const ck = unwrap(token, kp.secretKey);
    verboseOutput(header, token, kp.publicKey, ck, kp.secretKey);
    assert.equal(ck.alg, header.enc);
    assert.deepEqual(decrypt(token, ck), payload);

    const kp2 = ecKeyGen(crv);
    assert.throws(() => decrypt(token, kp2.secretKey), /Unable to decrypt/);
    assert.throws(() => unwrap(token, kp2.secretKey), /Unable to unwrap/);
}

// ML-KEM Key Agreement with Key Wrapping, frozen under @spinium.com names.
const mlKemKwAlgs = { 'ML-KEM-512': 'ML-KEM-512+A128KW@spinium.com',
                      'ML-KEM-768': 'ML-KEM-768+A192KW@spinium.com',
                      'ML-KEM-1024': 'ML-KEM-1024+A256KW@spinium.com' };
const mlKemKwBits = { 'ML-KEM-512': 128, 'ML-KEM-768': 192, 'ML-KEM-1024': 256 };

function testMlKemKw(variant, compressPayload) {
    const alg = mlKemKwAlgs[variant];
    const kp = mlKemKeyGen(variant);
    const token = encrypt(alg, kp.publicKey, payload, { compressPayload });
    const parts = token.split('.');
    const header = parseHeader(token);

    assert.equal(header.alg, alg);
    assert.equal(header.enc, 'A256GCM');
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.equal(Buffer.from(header.ek, 'base64url').length, mlKemCtLengths[variant]);
    assert.equal(Buffer.from(parts[1], 'base64url').length, 40);   // AES-KW of a 256-bit CEK
    assert.equal(header.kid, kp.publicKey.kid);
    assert.deepEqual(decrypt(token, kp.secretKey), payload);

    const ck = unwrap(token, kp.secretKey);
    verboseOutput(header, token, kp.publicKey, ck, kp.secretKey);
    assert.equal(ck.alg, 'A256GCM');
    assert.deepEqual(decrypt(token, ck), payload);
    assert.deepEqual(decrypt(encrypt(alg, kp.secretKey, payload), kp.secretKey), payload);

    // Implicit rejection gives a wrong key a wrong shared key, which the key
    // unwrap then detects.
    const kp2 = mlKemKeyGen(variant);
    assert.throws(() => decrypt(token, kp2.secretKey), /Unable to decrypt/);
    assert.throws(() => unwrap(token, kp2.secretKey), /Unable to unwrap/);

    const headerData = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    for (const badEk of [ (headerData.ek[0] === 'A' ? 'B' : 'A') + headerData.ek.slice(1),
                          headerData.ek.slice(0, -4) ]) {
        const badHeader = Buffer.from(JSON.stringify({ ...headerData, ek: badEk })).toString('base64url');
        assert.throws(() => decrypt([ badHeader, ...parts.slice(1) ].join('.'), kp.secretKey),
                      /Unable to decrypt/);
    }
    for (const other of mlKemVariants.filter((v) => (v !== variant))) {
        assert.throws(() => encrypt(alg, mlKemKeyGen(other).publicKey, payload), /Invalid JWK key for ML-KEM/);
    }
}

[ true, false, 'auto' ].forEach((compressPayload) => {
    for (const alg of Object.keys(ecdhKwEnc)) {
        [ 'P-256', 'P-384', 'P-521' ].forEach((crv) => testEcdhKw(alg, crv, compressPayload));
    }
    mlKemVariants.forEach((variant) => testMlKemKw(variant, compressPayload));
});

// The key wrap key derivation is frozen at draft-ietf-jose-pqc-kem-05
// semantics: KEK = KMAC256(sharedKey, AlgorithmID || SuppPubInfo,
// keydatalen, "") with the literal alg as AlgorithmID and the key wrap key
// length as keydatalen; the KEK wraps the CEK with AES key wrap (RFC 3394).
// Recompute it from the primitives, independently of jwe.js internals.
(function mlKemKwKdfIsDraft05() {
    const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
    for (const variant of mlKemVariants) {
        const alg = mlKemKwAlgs[variant];
        const bits = mlKemKwBits[variant];
        const kp = mlKemKeyGen(variant);
        const token = encrypt(alg, kp.publicKey, payload);
        const header = parseHeader(token);
        const sharedKey = crypto.decapsulate(crypto.createPrivateKey({ key: kp.secretKey, format: 'jwk' }),
                                             Buffer.from(header.ek, 'base64url'));
        const kek = kmac256(sharedKey,
                            Buffer.concat([ u32(alg.length), Buffer.from(alg, 'ascii'), u32(bits) ]),
                            bits / 8);
        const unwrapper = crypto.createDecipheriv('id-aes' + bits + '-wrap', kek,
                                                  Buffer.from('a6a6a6a6a6a6a6a6', 'hex'));
        const cek = Buffer.concat([ unwrapper.update(Buffer.from(token.split('.')[1], 'base64url')),
                                    unwrapper.final() ]);
        assert.equal(unwrap(token, kp.secretKey).k, cek.toString('base64url'));
    }
})();

// Pinned vectors of the frozen ML-KEM key wrap construction: these tokens
// must decrypt identically forever.
const mlKemKwPinned = require('./vectors/ml-kem-kw-pinned.json');

(function mlKemKwPinnedVectors() {
    const v = mlKemKwPinned;
    assert.deepEqual(decrypt(v.compact, v.mlKemKey), v.payload);
    assert.equal(parseHeader(v.compact).alg, 'ML-KEM-768+A192KW@spinium.com');
    assert.deepEqual(decryptJson(v.json, v.mlKemKey), v.payload);
    assert.deepEqual(decryptJson(v.json, v.a256kwKey), v.payload);
    assert.deepEqual(unwrapJson(v.json, v.mlKemKey), unwrapJson(v.json, v.a256kwKey));
    assert.throws(() => decrypt(v.compact, mlKemKeyGen('ML-KEM-768').secretKey), /Unable to decrypt/);
})();

// JWE JSON Serialization with several recipients of different key types.
function jsonRecipients() {
    const rsa = macKeyGen('RS384');
    const ec = ecKeyGen('P-384');
    const mk = mlKemKeyGen('ML-KEM-768');
    const a128kw = { kty: 'oct', alg: 'A128KW', kid: 'a128kw', k: crypto.randomBytes(16).toString('base64url') };
    const gcmkw = cipherKeyGen('A256GCMKW');
    return [ { alg: 'A128KW', enc: a128kw, dec: a128kw },
             { alg: 'A256GCMKW', enc: gcmkw, dec: gcmkw },
             { alg: 'RSA-OAEP-256', enc: toPublicJwk(rsa), dec: rsa },
             { alg: 'RSA-OAEP', enc: toPublicJwk(rsa), dec: rsa },
             { alg: 'ECDH-ES+A256KW', enc: ec.publicKey, dec: ec.secretKey },
             { alg: 'ML-KEM-768+A192KW@spinium.com', enc: mk.publicKey, dec: mk.secretKey } ];
}

function jsonProtected(token) {
    return JSON.parse(Buffer.from(token.protected, 'base64url').toString('utf8'));
}

function testJson(compressPayload) {
    const rs = jsonRecipients();
    const token = encryptJson(rs.map((r) => ({ alg: r.alg, jwk: r.enc })), payload, { compressPayload });

    assert.deepEqual(Object.keys(token).sort(), [ 'ciphertext', 'iv', 'protected', 'recipients', 'tag' ]);
    const ph = jsonProtected(token);
    assert.equal(ph.enc, 'A256GCM');
    assert.equal(ph.zip, expectedZip(compressPayload));
    assert.deepEqual(Object.keys(ph).sort(), (ph.zip ? [ 'enc', 'zip' ] : [ 'enc' ]));
    assert.equal(token.recipients.length, rs.length);
    token.recipients.forEach((r, i) => {
        assert.deepEqual(Object.keys(r).sort(), [ 'encrypted_key', 'header' ]);
        assert.equal(r.header.alg, rs[i].alg);
        assert.equal(r.header.kid, rs[i].enc.kid);
        assert.equal(r.header.enc, undefined);
        assert.match(r.encrypted_key, /^[0-9a-zA-Z_-]+$/);
    });
    assert.ok(token.recipients[1].header.iv && token.recipients[1].header.tag);
    assert.equal(token.recipients[4].header.epk.crv, 'P-384');
    assert.equal(Buffer.from(token.recipients[5].header.ek, 'base64url').length, 1088);

    // Every recipient key decrypts and unwraps the same CEK, from the object
    // as well as from its JSON text.
    const ck = unwrapJson(token, rs[0].dec);
    assert.equal(ck.alg, 'A256GCM');
    for (const r of rs) {
        assert.deepEqual(decryptJson(token, r.dec), payload);
        assert.deepEqual(decryptJson(JSON.stringify(token), r.dec), payload);
        assert.deepEqual(decryptJson(' \n' + JSON.stringify(token, null, 2), r.dec), payload);
        assert.deepEqual(unwrapJson(token, r.dec), ck);
    }
    assert.deepEqual(decryptJson(token, ck), payload);

    // The kid only orders the recipients to try: a relabelled key works.
    assert.deepEqual(decryptJson(token, { ...rs[0].dec, kid: 'elsewhere' }), payload);
    const { kid, ...kidless } = rs[4].dec;
    assert.deepEqual(decryptJson(token, kidless), payload);

    // Keys that are not recipients fail.
    assert.throws(() => decryptJson(token, ecKeyGen('P-384').secretKey), /Unable to decrypt JWE token/);
    assert.throws(() => decryptJson(token, mlKemKeyGen('ML-KEM-768').secretKey), /Unable to decrypt JWE token/);
    assert.throws(() => decryptJson(token, cipherKeyGen('A128KW')), /Unable to decrypt JWE token/);
    assert.throws(() => unwrapJson(token, ecKeyGen('P-384').secretKey), /Unable to unwrap/);

    // decrypt and unwrap take compact tokens only, and the JSON functions
    // JSON tokens only.
    for (const t of [ token, JSON.stringify(token) ]) {
        assert.throws(() => decrypt(t, rs[0].dec), /Invalid JWE token/);
        assert.throws(() => unwrap(t, rs[0].dec), /Invalid JWE token/);
    }
    const compact = encrypt('A128KW', rs[0].enc, payload);
    assert.throws(() => decryptJson(compact, rs[0].dec), /Invalid JWE token/);
    assert.throws(() => unwrapJson(compact, rs[0].dec), /Invalid JWE token/);
}

[ true, false, 'auto' ].forEach((compressPayload) => testJson(compressPayload));

(function jsonSingleRecipientAndExtendedReturn() {
    const k = cipherKeyGen('A256GCMKW');
    const token = encryptJson([ { alg: 'A256GCMKW', jwk: k } ], payload);
    assert.equal(token.recipients.length, 1);
    assert.deepEqual(decryptJson(token, k), payload);

    const r = encryptJson([ { alg: 'A256GCMKW', jwk: k } ], payload, { extendedReturn: true });
    assert.equal(typeof r.token, 'object');
    assert.equal(r.contentEncryptionKey.alg, 'A256GCM');
    assert.deepEqual(decryptJson(r.token, r.contentEncryptionKey), payload);
    assert.equal(unwrapJson(r.token, k).k, r.contentEncryptionKey.k);
})();

(function encryptJsonRejectsBadInput() {
    const k = cipherKeyGen('A256GCMKW');
    const ok = { alg: 'A256GCMKW', jwk: k };
    for (const bad of [ undefined, null, [], {}, 'A256GCMKW', ok ]) {
        assert.throws(() => encryptJson(bad, payload), /Invalid recipients/);
    }
    for (const bad of [ null, 'x', [ ok ] ]) {
        assert.throws(() => encryptJson([ ok, bad ], payload), /Invalid recipient/);
    }
    assert.throws(() => encryptJson([ { ...ok, kid: 'x' } ], payload), /Unknown recipient member: kid/);
    assert.throws(() => encryptJson([ { alg: 'A512KW', jwk: k } ], payload), /Invalid encryption algorithm/);
    assert.throws(() => encryptJson([ { alg: 'ECDH-ES+A256KW', jwk: k } ], payload), /Invalid JWK key for ECDH/);
    // Direct modes cannot share a CEK, and RSA1_5 is not offered here.
    const ec = ecKeyGen('P-256');
    const mk = mlKemKeyGen('ML-KEM-512');
    const rsa = macKeyGen('RS256');
    for (const r of [ { alg: 'dir', jwk: { kty: 'oct', k: crypto.randomBytes(32).toString('base64url') } },
                      { alg: 'ECDH-ES', jwk: ec.publicKey },
                      { alg: 'ML-KEM-512@spinium.com', jwk: mk.publicKey },
                      { alg: 'RSA1_5', jwk: toPublicJwk(rsa) } ]) {
        assert.throws(() => encryptJson([ ok, r ], payload),
                      /Invalid encryption algorithm for JSON serialization/);
    }
    assert.throws(() => encryptJson([ ok ], payload, 'nope'), /Invalid options/);
    assert.throws(() => encryptJson([ ok ], payload, { unknown: 1 }), /Unknown option/);
    assert.throws(() => encryptJson([ ok ], undefined), /Invalid input data/);
})();

// Every compact token is also a flattened JSON token whose header is all
// protected; this covers the direct modes in the JSON serialization.
(function compactAsFlattenedJson() {
    const dirKey = { kty: 'oct', k: crypto.randomBytes(24).toString('base64url') };
    const ec = ecKeyGen('P-521');
    const mk = mlKemKeyGen('ML-KEM-1024');
    const gcm = cipherKeyGen('A128GCMKW');
    for (const [ alg, ek, dk ] of [ [ 'dir', dirKey, dirKey ],
                                    [ 'ECDH-ES', ec.publicKey, ec.secretKey ],
                                    [ 'ECDH-ES+A192KW', ec.publicKey, ec.secretKey ],
                                    [ 'ML-KEM-1024@spinium.com', mk.publicKey, mk.secretKey ],
                                    [ 'ML-KEM-1024+A256KW@spinium.com', mk.publicKey, mk.secretKey ],
                                    [ 'A128GCMKW', gcm, gcm ] ]) {
        for (const compressPayload of [ false, true ]) {
            const t = encrypt(alg, ek, payload, { compressPayload }).split('.');
            const flat = { protected: t[0], iv: t[2], ciphertext: t[3], tag: t[4] };
            if (t[1] !== '') {
                flat.encrypted_key = t[1];
            }
            assert.deepEqual(decryptJson(flat, dk), payload);
            assert.deepEqual(unwrapJson(flat, dk).alg, parseHeader(t.join('.')).enc);
            // Two recipients with a direct mode are not a valid token.
            const two = { protected: t[0], iv: t[2], ciphertext: t[3], tag: t[4],
                          recipients: [ { encrypted_key: t[1] },
                                        { header: { 'x-other': 1 }, encrypted_key: 'AAAA' } ] };
            if ([ 'dir', 'ECDH-ES', 'ML-KEM-1024@spinium.com' ].includes(alg)) {
                assert.throws(() => decryptJson(two, dk), /Invalid JWE token/);
            } else {
                assert.deepEqual(decryptJson(two, dk), payload);
            }
        }
    }
})();

// Structure of a JSON token: RFC 7516 section 7.2.
(function jsonStructureIsChecked() {
    const k1 = cipherKeyGen('A256KW');
    const k2 = cipherKeyGen('A256KW');
    const base = encryptJson([ { alg: 'A256KW', jwk: k1 }, { alg: 'A256KW', jwk: k2 } ],
                             'x'.repeat(1000), { compressPayload: true });
    const clone = () => JSON.parse(JSON.stringify(base));
    const flip = (s) => ((s[0] === 'A' ? 'B' : 'A') + s.slice(1));
    assert.equal(decryptJson(base, k1), 'x'.repeat(1000));

    // Content and protected header are authenticated.
    for (const m of [ 'iv', 'ciphertext', 'tag' ]) {
        const t = clone();
        t[m] = flip(t[m]);
        assert.throws(() => decryptJson(t, k1), /Unable to decrypt JWE token/);
    }
    {
        const t = clone();
        t.protected = Buffer.from(JSON.stringify({ enc: 'A256GCM' })).toString('base64url');
        assert.throws(() => decryptJson(t, k1), /Unable to decrypt JWE token/);
    }
    // Per-recipient headers are not; changing one only affects that recipient.
    {
        const t = clone();
        t.recipients[0].header.alg = 'A128KW';
        assert.throws(() => decryptJson(t, k1), /Unable to decrypt JWE token/);
        assert.equal(decryptJson(t, k2), 'x'.repeat(1000));
        t.recipients[0].header.kid = k2.kid;     // kid is a hint only
        t.recipients[1].header.kid = k1.kid;
        assert.equal(decryptJson(t, k2), 'x'.repeat(1000));
    }
    // Unknown members are ignored (RFC 7516 section 7.2.1).
    assert.equal(decryptJson({ ...clone(), extra: { a: 1 } }, k2), 'x'.repeat(1000));

    const invalid = [
        (t) => { t.recipients = []; },
        (t) => { t.recipients = {}; },
        (t) => { t.recipients[1] = 'x'; },
        (t) => { t.recipients[1].header = []; },
        (t) => { t.recipients[1].encrypted_key = 'not base64url!'; },
        (t) => { t.header = { alg: 'A256KW' }; },
        (t) => { t.encrypted_key = 'AAAA'; },
        (t) => { delete t.iv; },
        (t) => { t.tag = 42; },
        (t) => { t.protected = null; },
        (t) => { t.aad = '***'; },
        (t) => { t.unprotected = [ 1 ]; }
    ];
    for (const mutate of invalid) {
        const t = clone();
        mutate(t);
        assert.throws(() => decryptJson(t, k1), /Invalid JWE token/);
        assert.throws(() => unwrapJson(t, k1), /Invalid JWE token/);
    }
    const badHeader = [
        // zip outside the protected header, a duplicated parameter, crit,
        // a protected header that is not an object.
        (t) => { t.unprotected = { zip: 'DEF' }; },
        (t) => { t.recipients[0].header.zip = 'DEF'; },
        (t) => { t.recipients[0].header.enc = 'A256GCM'; },
        (t) => { t.unprotected = { kid: 'dup' }; },
        (t) => { t.recipients[1].header.crit = [ 'exp' ]; },
        (t) => { t.unprotected = { crit: [] }; },
        (t) => { t.protected = Buffer.from('[1]').toString('base64url'); },
        (t) => { t.protected = 'bm90IGpzb24'; }
    ];
    for (const mutate of badHeader) {
        const t = clone();
        mutate(t);
        assert.throws(() => decryptJson(t, k1), /Invalid JWE header/);
    }
    for (const bad of [ '{', '{}', '{"recipients": 1}', [ base ] ]) {
        assert.throws(() => decryptJson(bad, k1), /Invalid JWE/);
    }
    // Decompression is bounded for JSON tokens too.
    const length = JSON.stringify('x'.repeat(1000)).length;
    assert.equal(decryptJson(base, k1, { maxDecompressedLength: length }), 'x'.repeat(1000));
    assert.throws(() => decryptJson(base, k1, { maxDecompressedLength: length - 1 }), /Unable to decrypt JWE token/);
})();

// A token without a protected header, built by hand: the AAD is then empty
// or just "." and the external AAD (RFC 7516 section 5.1 step 14). enc,
// now unprotected, must still name a content encryption algorithm, and zip
// is rejected outside the protected header instead of being ignored.
(function jsonWithoutProtectedHeader() {
    const key = crypto.randomBytes(32);
    const dk = { kty: 'oct', k: key.toString('base64url') };
    const make = (enc, aad) => {
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
        if (aad !== undefined) {
            cipher.setAAD(Buffer.from('.' + aad, 'ascii'));
        }
        const ciphertext = Buffer.concat([ cipher.update(JSON.stringify(payload)), cipher.final() ]);
        const t = { unprotected: { enc },
                    header: { alg: 'dir' },
                    iv: iv.toString('base64url'),
                    ciphertext: ciphertext.toString('base64url'),
                    tag: cipher.getAuthTag().toString('base64url') };
        if (aad !== undefined) {
            t.aad = aad;
        }
        return t;
    };
    assert.deepEqual(decryptJson(make('A256GCM'), dk), payload);
    assert.deepEqual(decryptJson(make('A256GCM', 'ZXh0ZXJuYWw'), dk), payload);
    const noAad = make('A256GCM', 'ZXh0ZXJuYWw');
    delete noAad.aad;
    assert.throws(() => decryptJson(noAad, dk), /Unable to decrypt JWE token/);
    assert.throws(() => decryptJson(make('A256GCMKW'), dk), /Unable to decrypt JWE token/);
    const zipped = make('A256GCM');
    zipped.unprotected.zip = 'DEF';
    assert.throws(() => decryptJson(zipped, dk), /Invalid JWE header/);
    const zippedHere = make('A256GCM');
    zippedHere.header.zip = 'DEF';
    assert.throws(() => decryptJson(zippedHere, dk), /Invalid JWE header/);
})();

// The number of recipients is bounded (default 64), since each may cost a
// private-key operation.
(function jsonRecipientsAreBounded() {
    const k = cipherKeyGen('A128KW');
    const make = (n) => encryptJson(Array.from({ length: n }, () => ({ alg: 'A128KW', jwk: k })), payload);
    const t64 = make(64);
    const t65 = make(65);
    assert.deepEqual(decryptJson(t64, k), payload);
    assert.equal(unwrapJson(t64, k).alg, 'A256GCM');
    assert.throws(() => decryptJson(t65, k), /Too many JWE recipients/);
    assert.throws(() => unwrapJson(t65, k), /Too many JWE recipients/);
    assert.deepEqual(decryptJson(t65, k, { maxRecipients: 65 }), payload);
    assert.equal(unwrapJson(t65, k, { maxRecipients: 65 }).alg, 'A256GCM');
    assert.throws(() => decryptJson(t64, k, { maxRecipients: 63 }), /Too many JWE recipients/);
    for (const bad of [ 0, -1, 1.5, '10', Infinity, NaN, true ]) {
        assert.throws(() => decryptJson(t64, k, { maxRecipients: bad }), /Invalid maxRecipients option/);
    }
    // unwrapJson inflates nothing, so it takes only maxRecipients.
    assert.throws(() => unwrapJson(t64, k, { maxDecompressedLength: 1 }), /Unknown option/);
    assert.throws(() => unwrapJson(t64, k, 'nope'), /Invalid options/);
    // decrypt (compact) has no use for maxRecipients.
    assert.throws(() => decrypt(encrypt('A128KW', k, payload), k, { maxRecipients: 1 }), /Unknown option/);
})();

// Tokens from an independent implementation (panva jose): JSON general and
// flattened syntax with shared unprotected headers, external AAD, apu/apv,
// alg in the protected header, and compact ECDH-ES+A*KW.
const joseVectors = require('./vectors/jose-interop.json');

(function joseInteropVectors() {
    for (const v of joseVectors.vectors) {
        for (const k of v.keys) {
            const fn = (typeof v.token === 'string') ? decrypt : decryptJson;
            assert.deepEqual(fn(v.token, joseVectors.keys[k]), joseVectors.payload, v.name + ' / ' + k);
        }
    }
})();

// Asynchronous API. Round-trips every key management mode and checks
// sync/async interop in both directions.
async function testAsyncMode(alg, encKey, decKey, compressPayload) {
    const p = encryptAsync(alg, encKey, payload, { compressPayload });
    assert.ok(p instanceof Promise);
    const token = await p;
    const header = parseHeader(token);

    assert.equal(header.alg, alg);
    assert.equal(header.zip, expectedZip(compressPayload));
    assert.deepEqual(await decryptAsync(token, decKey), payload);

    // Sync/async interop in both directions.
    assert.deepEqual(decrypt(token, decKey), payload);
    assert.deepEqual(await decryptAsync(encrypt(alg, encKey, payload, { compressPayload }), decKey),
                     payload);

    const ck = await unwrapAsync(token, decKey);
    assert.equal(ck.alg, header.enc);
    assert.deepEqual(await decryptAsync(token, ck), payload);
    assert.deepEqual(unwrap(token, decKey), ck);
}

(async () => {
    for (const compressPayload of [ true, false, 'auto' ]) {
        for (const alg of [ 'A128GCMKW', 'A192GCMKW', 'A256GCMKW' ]) {
            const k = cipherKeyGen(alg);
            await testAsyncMode(alg, k, k, compressPayload);
        }
        for (const alg of [ 'A128KW', 'A192KW', 'A256KW' ]) {
            const keyBytes = { A128KW: 16, A192KW: 24, A256KW: 32 }[alg];
            const k = { kty: 'oct', alg, k: crypto.randomBytes(keyBytes).toString('base64url') };
            await testAsyncMode(alg, k, k, compressPayload);
        }
        for (const keyBytes of [ 16, 24, 32 ]) {
            const k = { kty: 'oct', k: crypto.randomBytes(keyBytes).toString('base64url') };
            await testAsyncMode('dir', k, k, compressPayload);
        }
        for (const crv of [ 'P-256', 'P-384', 'P-521' ]) {
            const k = ecKeyGen(crv);
            await testAsyncMode('ECDH-ES', k.publicKey, k.secretKey, compressPayload);
        }
        for (const alg of [ 'RSA1_5', 'RSA-OAEP', 'RSA-OAEP-256' ]) {
            const priv = macKeyGen('RS384');
            await testAsyncMode(alg, toPublicJwk(priv), priv, compressPayload);
        }
        for (const variant of mlKemVariants) {
            const kp = mlKemKeyGen(variant);
            await testAsyncMode(variant + '@spinium.com', kp.publicKey, kp.secretKey, compressPayload);
            await testAsyncMode(mlKemKwAlgs[variant], kp.publicKey, kp.secretKey, compressPayload);
        }
        for (const [ alg, crv ] of [ [ 'ECDH-ES+A128KW', 'P-256' ],
                                     [ 'ECDH-ES+A192KW', 'P-384' ],
                                     [ 'ECDH-ES+A256KW', 'P-521' ] ]) {
            const k = ecKeyGen(crv);
            await testAsyncMode(alg, k.publicKey, k.secretKey, compressPayload);
        }
    }

    // JSON serialization asynchronously, and sync/async interop.
    for (const compressPayload of [ true, false, 'auto' ]) {
        const rs = jsonRecipients();
        const p = encryptJsonAsync(rs.map((r) => ({ alg: r.alg, jwk: r.enc })), payload, { compressPayload });
        assert.ok(p instanceof Promise);
        const token = await p;
        assert.equal(jsonProtected(token).zip, expectedZip(compressPayload));
        const ck = await unwrapJsonAsync(token, rs[0].dec);
        for (const r of rs) {
            assert.deepEqual(await decryptJsonAsync(token, r.dec), payload);
            assert.deepEqual(decryptJson(token, r.dec), payload);
            assert.deepEqual(await unwrapJsonAsync(JSON.stringify(token), r.dec), ck);
        }
        const syncToken = encryptJson(rs.map((r) => ({ alg: r.alg, jwk: r.enc })), payload, { compressPayload });
        for (const r of rs) {
            assert.deepEqual(await decryptJsonAsync(syncToken, r.dec), payload);
        }
        await assert.rejects(decryptJsonAsync(token, ecKeyGen('P-384').secretKey), /Unable to decrypt JWE token/);
        await assert.rejects(unwrapJsonAsync(token, mlKemKeyGen('ML-KEM-768').secretKey), /Unable to unwrap/);
        await assert.rejects(decryptAsync(token, rs[0].dec), /Invalid JWE token/);
        await assert.rejects(unwrapAsync(token, rs[0].dec), /Invalid JWE token/);
    }
    {
        const k = cipherKeyGen('A256GCMKW');
        const r = await encryptJsonAsync([ { alg: 'A256GCMKW', jwk: k } ], payload, { extendedReturn: true });
        assert.equal(typeof r.token, 'object');
        assert.deepEqual(await decryptJsonAsync(r.token, r.contentEncryptionKey), payload);
        const big = 'a'.repeat(100000);
        const bigLength = JSON.stringify(big).length;
        const t = await encryptJsonAsync([ { alg: 'A256GCMKW', jwk: k } ], big, { compressPayload: true });
        assert.equal(await decryptJsonAsync(t, k, { maxDecompressedLength: bigLength }), big);
        await assert.rejects(decryptJsonAsync(t, k, { maxDecompressedLength: bigLength - 1 }),
                             /Unable to decrypt JWE token/);
        await assert.rejects(decryptJsonAsync(t, k, { maxRecipients: 0 }), /Invalid maxRecipients option/);
        await assert.rejects(encryptJsonAsync([], payload), /Invalid recipients/);
        await assert.rejects(encryptJsonAsync([ { alg: 'dir', jwk: k } ], payload),
                             /Invalid encryption algorithm/);
        await assert.rejects(decryptJsonAsync('{', k), /Invalid JWE token/);
        await assert.rejects(unwrapJsonAsync('{', k), /Invalid JWE token/);
        await assert.rejects(unwrapJsonAsync(t, k, { maxDecompressedLength: 1 }), /Unknown option/);
    }
    for (const v of joseVectors.vectors) {
        for (const k of v.keys) {
            const fn = (typeof v.token === 'string') ? decryptAsync : decryptJsonAsync;
            assert.deepEqual(await fn(v.token, joseVectors.keys[k]), joseVectors.payload);
        }
    }
    {
        const v = mlKemKwPinned;
        assert.deepEqual(await decryptAsync(v.compact, v.mlKemKey), v.payload);
        assert.deepEqual(await decryptJsonAsync(v.json, v.mlKemKey), v.payload);
        assert.deepEqual(await unwrapJsonAsync(v.json, v.mlKemKey), unwrapJson(v.json, v.a256kwKey));
    }

    // Pinned ML-KEM decrypt vector. The construction for the @spinium.com
    // algorithm names is frozen; this token must decrypt identically forever.
    {
        assert.deepEqual(decrypt(mlKemPinnedToken, mlKemPinnedKey), { kukkuu: 'reset', n: 42 });
        assert.deepEqual(await decryptAsync(mlKemPinnedToken, mlKemPinnedKey), { kukkuu: 'reset', n: 42 });
        assert.equal(unwrap(mlKemPinnedToken, mlKemPinnedKey).alg, 'A256GCM');
        await assert.rejects(decryptAsync(mlKemPinnedToken, mlKemKeyGen('ML-KEM-768').secretKey),
                             /Unable to decrypt/);
    }

    // 'auto' must compress asynchronously too when it pays off.
    {
        const big = { blob: 'a'.repeat(4096) };
        const k = cipherKeyGen('A256GCMKW');
        const token = await encryptAsync('A256GCMKW', k, big, { compressPayload: 'auto' });
        assert.equal(parseHeader(token).zip, 'DEF');
        assert.deepEqual(await decryptAsync(token, k), big);
    }

    // extendedReturn must work asynchronously.
    {
        const k = cipherKeyGen('A256GCMKW');
        const r = await encryptAsync('A256GCMKW', k, payload, { extendedReturn: true });
        assert.equal(typeof r.token, 'string');
        assert.equal(r.contentEncryptionKey.kty, 'oct');
        assert.equal(r.contentEncryptionKey.alg, parseHeader(r.token).enc);
        assert.deepEqual(await decryptAsync(r.token, r.contentEncryptionKey), payload);
    }

    // Alg-less A*GCMKW keys round-trip asynchronously too.
    {
        const k = { kty: 'oct', k: crypto.randomBytes(32).toString('base64url') };
        const token = await encryptAsync('A256GCMKW', k, payload);
        assert.deepEqual(await decryptAsync(token, k), payload);
        assert.equal((await unwrapAsync(token, k)).alg, 'A256GCM');
    }

    // Asynchronous decompression honours maxDecompressedLength.
    {
        const big = 'a'.repeat(100000);
        const bigLength = JSON.stringify(big).length;
        const k = cipherKeyGen('A256GCMKW');
        const token = await encryptAsync('A256GCMKW', k, big, { compressPayload: true });
        assert.equal(await decryptAsync(token, k), big);
        assert.equal(await decryptAsync(token, k, { maxDecompressedLength: bigLength }), big);
        await assert.rejects(decryptAsync(token, k, { maxDecompressedLength: bigLength - 1 }),
                             /Unable to decrypt JWE token/);
        const over = 'a'.repeat(MAX_DECOMPRESSED_DEFAULT - 1);
        const overToken = await encryptAsync('A256GCMKW', k, over, { compressPayload: true });
        await assert.rejects(decryptAsync(overToken, k), /Unable to decrypt JWE token/);
        await assert.rejects(decryptAsync(token, k, 'nope'), /Invalid options/);
        await assert.rejects(decryptAsync(token, k, { unknown: 1 }), /Unknown option/);
        await assert.rejects(decryptAsync(token, k, { maxDecompressedLength: 0 }),
                             /Invalid maxDecompressedLength option/);
    }

    // Bad input must reject (not throw synchronously).
    {
        const k = cipherKeyGen('A256GCMKW');
        await assert.rejects(encryptAsync('A256GCMKW', k, payload, 'nope'), /Invalid options/);
        await assert.rejects(encryptAsync('A256GCMKW', k, payload, { unknown: 1 }), /Unknown option/);
        await assert.rejects(encryptAsync('A256GCMKW', k, payload, { compressPayload: 'sometimes' }), /Invalid compressPayload/);
        await assert.rejects(encryptAsync('A256GCMKW', k, payload, { extendedReturn: 'yes' }), /Invalid extendedReturn/);
        await assert.rejects(decryptAsync('not-a-token', k), /Invalid JWE token/);
        await assert.rejects(unwrapAsync('not-a-token', k), /Invalid JWE token/);
    }

    console.log('JWE tests passed');
})().catch((e) => {
    console.error(e);
    process.exit(1);
});
