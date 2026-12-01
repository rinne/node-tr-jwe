# tr-jwe

JWE encrypt/decrypt for Node.js.

This package produces and consumes JWE tokens whose plaintext is any
JSON-serialisable value — object, array, string, number, boolean, or
`null`: compact tokens for one recipient, and JWE JSON Serialization
tokens that several recipients, each with their own key, can decrypt.
It supports AES key wrap, AES-GCM key wrap, direct encryption,
RSA-based key transport, ECDH-ES (direct and with AES key wrap), and
post-quantum ML-KEM key encapsulation (direct and with AES key wrap).

Both a synchronous and a promise-returning asynchronous API are provided.

# Reference

## Installation

```sh
npm install tr-jwe
```

Node.js `>=24.0.0` is required.

## Exports

```js
const { encrypt, encryptAsync, decrypt, decryptAsync, unwrap, unwrapAsync,
        encryptJson, encryptJsonAsync, decryptJson, decryptJsonAsync,
        unwrapJson, unwrapJsonAsync } = require('tr-jwe');
```

## `encrypt(alg, jwk, data, options)`

Encrypts a JSON object and returns either a compact JWE string or, when
`extendedReturn` is set, an object that also exposes the content-encryption
key.

- `alg`: JWE key management algorithm
- `jwk`: recipient or wrapping key in JWK form
- `data`: plain JavaScript object
- `options`: optional object (defaults to `{}`)

Supported `options` fields:

- `compressPayload`
    - `false` (default): no compression.
    - `true`: payload is deflated and the header carries `zip: "DEF"`.
    - `"auto"`: payload is deflated only if the result is smaller than the
      raw JSON; otherwise the raw JSON is encrypted and no `zip` header is
      emitted.
- `extendedReturn`
    - `false` (default): the function returns the compact JWE string.
    - `true`: the function returns
      `{ token, contentEncryptionKey }` where `contentEncryptionKey` is an
      `oct` JWK suitable for `decrypt(token, contentEncryptionKey)`. This is
      useful when the caller needs to share or later re-derive the CEK
      without access to the wrapping key.

Unknown option keys and unexpected value types throw.

Supported `alg` values:

- `A128GCMKW`, `A192GCMKW`, `A256GCMKW`
- `A128KW`, `A192KW`, `A256KW`
- `dir`
- `RSA1_5`, `RSA-OAEP`, `RSA-OAEP-256`
- `ECDH-ES`
- `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW`
- `ML-KEM-512@spinium.com`, `ML-KEM-768@spinium.com`,
  `ML-KEM-1024@spinium.com` (see the ML-KEM section below)
- `ML-KEM-512+A128KW@spinium.com`, `ML-KEM-768+A192KW@spinium.com`,
  `ML-KEM-1024+A256KW@spinium.com` (see the ML-KEM section below)

Content encryption is selected automatically:

- `A128GCMKW` and `A128KW` use `A128GCM`
- `A192GCMKW` and `A192KW` use `A192GCM`
- `A256GCMKW` and `A256KW` use `A256GCM`
- `dir` picks `A128GCM`, `A192GCM`, or `A256GCM` from key size
- `ECDH-ES` picks `A128GCM`, `A192GCM`, or `A256GCM` from EC curve
- `ECDH-ES+A128KW`, `ECDH-ES+A192KW` and `ECDH-ES+A256KW` use
  `A128GCM`, `A192GCM` and `A256GCM` respectively
- RSA picks `A128GCM` for 1024-bit keys and `A256GCM` for 2048-bit or larger keys
- ML-KEM always uses `A256GCM` (the AES leg is never the weaker link
  for any variant)

Example:

```js
const { encrypt, decrypt } = require('tr-jwe');
const { cipherKeyGen } = require('tr-jwk');

const key = cipherKeyGen('A256GCMKW');
const token = encrypt('A256GCMKW', key, { message: 'secret' });
const payload = decrypt(token, key);

// Compression with auto-fallback and access to the content-encryption key:
const { token: t2, contentEncryptionKey: cek } =
    encrypt('A256GCMKW', key, { message: 'secret' },
            { compressPayload: 'auto', extendedReturn: true });
const samePayload = decrypt(t2, cek);
```

## `encryptJson(recipients, data, options)`

Encrypts a JSON object for several recipients and returns a JWE in the
JSON Serialization, general syntax (RFC 7516 section 7.2.1); decrypt it
with `decryptJson`. The
content is encrypted once with a random content-encryption key (CEK),
and the CEK is wrapped separately for each recipient, so any one of the
recipients' keys decrypts the token.

- `recipients`: a non-empty array of `{ alg, jwk }`, one per recipient:
  the key management algorithm and the recipient's (public) key, as for
  `encrypt`. Recipients may use different algorithms and key types.
- `data`: plain JavaScript object
- `options`: as for `encrypt` (`compressPayload`, `extendedReturn`)

Only key management algorithms that wrap a CEK can share one, so
`alg` must be one of:

- `A128KW`, `A192KW`, `A256KW`
- `A128GCMKW`, `A192GCMKW`, `A256GCMKW`
- `RSA-OAEP`, `RSA-OAEP-256`
- `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW`
- `ML-KEM-512+A128KW@spinium.com`, `ML-KEM-768+A192KW@spinium.com`,
  `ML-KEM-1024+A256KW@spinium.com`

`dir`, `ECDH-ES` and the direct ML-KEM algorithms derive the CEK from
the recipient's key and cannot serve several recipients; use `encrypt`
for them. `RSA1_5` is not offered for new JSON tokens.

Content encryption is always `A256GCM`, shared by all recipients.

The result is a plain object; pass it through `JSON.stringify` for
transport. Its protected header holds `enc` (and `zip`, when
compressed). Each recipient has its own header with `alg`, `kid` (when
the key has one) and the parameters of its algorithm (`iv` and `tag`,
`epk`, or `ek`), and its `encrypted_key`:

```js
{
    protected: '<base64url JSON: { enc, zip? }>',
    recipients: [ { header: { alg, kid, ... }, encrypted_key: '...' }, ... ],
    iv: '...',
    ciphertext: '...',
    tag: '...'
}
```

With `extendedReturn` the function returns `{ token, contentEncryptionKey }`
as `encrypt` does, `token` being the object above.

Things to know about several recipients (they hold for JWE JSON
Serialization in general):

- The recipients are not protected from each other. Every recipient
  learns the CEK and can make new content that the other recipients'
  keys still decrypt. If the recipients need to know who produced the
  content, sign it as well, for example as a JWT with `tr-jwt` inside
  the encrypted payload.
- The per-recipient headers are not integrity protected and are
  readable by anyone: they show how many recipients there are and
  their `kid`s. Changing them only makes decryption fail for that
  recipient.

Example:

```js
const { encryptJson, decryptJson } = require('tr-jwe');
const { cipherKeyGen, ecKeyGen, mlKemKeyGen } = require('tr-jwk');

const ops = cipherKeyGen('A256GCMKW');
const alice = ecKeyGen('P-384');
const bob = mlKemKeyGen('ML-KEM-768');

const token = encryptJson([ { alg: 'A256GCMKW', jwk: ops },
                            { alg: 'ECDH-ES+A256KW', jwk: alice.publicKey },
                            { alg: 'ML-KEM-768+A192KW@spinium.com', jwk: bob.publicKey } ],
                          { message: 'secret' });
const text = JSON.stringify(token);

decryptJson(text, alice.secretKey);   // { message: 'secret' }
decryptJson(token, bob.secretKey);    // { message: 'secret' }
```

## `decrypt(token, jwk, options)`

Decrypts a compact JWE token and returns the parsed JSON payload. For
tokens in the JSON Serialization use `decryptJson`; `decrypt` rejects
them, so code that inspects a compact token's header itself (for
example, to pin the algorithm of a key) is never handed a token in
another format.

The expected JWK depends on the token:

- AES wrap and `dir`: `oct` JWK. An `A*GCMKW` or `A*KW` key without
  an `alg` member takes the algorithm of the token.
- RSA algorithms: RSA private JWK
- `ECDH-ES` and `ECDH-ES+A*KW`: EC private JWK
- ML-KEM: `AKP` private JWK (seed form, as generated by `tr-jwk`
  `mlKemKeyGen`)

`options` is an optional object (defaults to `{}`). Supported fields:

- `maxDecompressedLength`: the largest plaintext in bytes that a
  compressed (`zip: "DEF"`) payload may inflate to, inclusive. A
  positive integer; defaults to 64 MiB (67108864). A payload that
  would inflate past it fails to decrypt like any other invalid
  token, so a small token cannot make `decrypt` allocate gigabytes
  (a decompression bomb). Anyone holding the recipient's public key
  can mint a valid token, so the limit matters for public-key
  algorithms in particular. Payloads without compression are not
  limited by this option.

Unknown option keys and unexpected value types throw.

## `decryptJson(token, jwk, options)`

Decrypts a JWE in the JSON Serialization and returns the parsed JSON
payload. The token may be the parsed object or its JSON text, in the
general or the flattened syntax; compact tokens are rejected. The
expected JWK is as for `decrypt`, for whichever recipient the key
belongs to.

`decryptJson` looks for that recipient. When the key has a `kid`,
recipients with the same `kid` are tried first, then recipients without
one, then the rest; the `kid` is only a hint, since recipient headers
are not integrity protected. A recipient matches when its CEK decrypts
the content. If none does, the key is tried as the CEK itself, as
`decrypt` does.

Tokens follow RFC 7516 section 7.2: each recipient's header is the
union of the protected header, the shared `unprotected` header and its
own `header`, which must not repeat a parameter; an `aad` member is
authenticated with the content; `zip` must be in the protected header;
`crit` is rejected (no extensions are supported); `dir`, `ECDH-ES` and
direct ML-KEM require the token to have a single recipient; unknown
top-level members are ignored. Tokens from other implementations
decrypt as long as they use the algorithms listed here and AES-GCM
content encryption.

`options` is an optional object (defaults to `{}`). Supported fields:

- `maxDecompressedLength`: as for `decrypt`.
- `maxRecipients`: the most recipients a token may have, a positive
  integer; defaults to 64. Finding the recipient may take one
  private-key operation per recipient, so a token with more recipients
  is rejected (`Too many JWE recipients`) before any of them is tried.

Unknown option keys and unexpected value types throw.

## `unwrap(token, jwk)`

Derives or unwraps the content-encryption key from a compact JWE token and returns it as an `oct` JWK.

This is useful when the recipient wants the CEK itself instead of the decrypted payload.

## `unwrapJson(token, jwk, options)`

As `unwrap`, for a JWE in the JSON Serialization: returns the CEK of the
recipient the key belongs to, found as by `decryptJson`, after the CEK
has decrypted the content. `options` is an optional object with one
supported field, `maxRecipients`, as for `decryptJson`.

## ML-KEM key management

The algorithms `ML-KEM-512@spinium.com`, `ML-KEM-768@spinium.com`, and
`ML-KEM-1024@spinium.com` provide post-quantum key management by
direct ML-KEM (FIPS 203) key encapsulation, following
draft-ietf-jose-pqc-kem-05 in Direct Key Agreement mode. The algorithms
`ML-KEM-512+A128KW@spinium.com`, `ML-KEM-768+A192KW@spinium.com`, and
`ML-KEM-1024+A256KW@spinium.com` follow the same draft in Key Agreement
with Key Wrapping mode, which can serve several recipients of one token
(see `encryptJson`).

The algorithm identifiers carry a collision-resistant suffix
(RFC 7515 section 4.1.1) because the draft was not an RFC. **The
constructions below are frozen for these identifiers**: tokens minted
with them will decrypt identically forever, regardless of how the
standards evolve.

Standards status (July 2026): draft-ietf-jose-pqc-kem-06 removed the
JOSE/JWE mechanism entirely — the document became COSE-only and moved
to the COSE working group, and the JOSE working group directed JWE
post-quantum algorithm registrations to an HPKE-based mechanism
(draft-skokan-jose-hpke-pq-pqt) instead. Consequently, no registered
unsuffixed direct-KEM JWE algorithm names are expected: **the suffixed
identifiers below are the stable, long-term form of this feature**,
implementing the direct-KEM design as last specified for JOSE in
draft-05. If standards-based JOSE post-quantum interoperability is
ever required, HPKE would be added as a separate algorithm family;
it would not change or replace these identifiers.

### Direct Key Agreement

Token format (compact serialization):

- The protected header carries the ML-KEM ciphertext base64url-encoded
  in the `ek` parameter (768, 1088, or 1568 bytes for ML-KEM-512/768/1024),
  and is authenticated as AAD like every tr-jwe header.
- The JWE encrypted key field is empty, as in `dir` and `ECDH-ES`.
- `enc` is always `A256GCM`, which satisfies the draft's requirement
  of a content key at least as strong as the KEM's security category
  for every variant.

Content-encryption key derivation, exactly as in the draft:

    CEK = KMAC256(SS, AlgorithmID || SuppPubInfo, keydatalen, "")

where `SS` is the 32-byte ML-KEM shared secret, `AlgorithmID` is the
literal `alg` header value and `SuppPubInfo` is `keydatalen` (256) —
both encoded per RFC 7518 section 4.6.2 (32-bit big-endian length
prefix and value) — and KMAC256 is NIST SP 800-185 KMAC (via the
`tr-kmac` package). Note that the algorithm identifier feeds the KDF,
so suffixed and unsuffixed tokens can never be byte-interoperable;
this is inherent to the draft's design.

Encryption accepts the recipient's public (or private) `AKP` JWK with
`alg` matching the ML-KEM variant; decryption requires the private
JWK (32-byte-seed `priv` form). Generate keys with `mlKemKeyGen` from
`tr-jwk` (>= 2.1.0).

### Key Agreement with Key Wrapping

`ML-KEM-512+A128KW@spinium.com`, `ML-KEM-768+A192KW@spinium.com`, and
`ML-KEM-1024+A256KW@spinium.com` (draft-ietf-jose-pqc-kem-05 section
6.2, frozen like the direct mode):

- The `ek` header parameter carries the ML-KEM ciphertext
  base64url-encoded: in the protected header of a compact token, in
  the recipient's header of a JSON token.
- A key wrapping key is derived exactly as the CEK in the direct
  mode, except that `keydatalen` is the key wrap key length (128, 192
  or 256 bits) and `AlgorithmID` is the literal suffixed `alg` value:

      KEK = KMAC256(SS, AlgorithmID || SuppPubInfo, keydatalen, "")

- The KEK wraps a random CEK with AES key wrap (RFC 3394; `A128KW`,
  `A192KW` or `A256KW`), and the result is the JWE encrypted key.
- `encrypt` uses `A256GCM` content encryption, and so does
  `encryptJson` for every token. Since the CEK is random and wrapped,
  `decrypt` accepts any supported `enc`.

The keys are the same `AKP` ML-KEM JWKs as in the direct mode.

Example, both modes with the same key pair:

```js
const { encrypt, decrypt } = require('tr-jwe');
const { mlKemKeyGen } = require('tr-jwk');

const { secretKey, publicKey } = mlKemKeyGen('ML-KEM-768');
const token = encrypt('ML-KEM-768@spinium.com', publicKey, { message: 'secret' });
const payload = decrypt(token, secretKey);

const wrapped = encrypt('ML-KEM-768+A192KW@spinium.com', publicKey, { message: 'secret' });
const samePayload = decrypt(wrapped, secretKey);
```

## Asynchronous API

Each function has a promise-returning counterpart taking the same
arguments and resolving to the same result:

- `encryptAsync(alg, jwk, data, options)`
- `decryptAsync(token, jwk, options)`
- `unwrapAsync(token, jwk)`
- `encryptJsonAsync(recipients, data, options)`
- `decryptJsonAsync(token, jwk, options)`
- `unwrapJsonAsync(token, jwk, options)`

Tokens produced by `encrypt` and `encryptAsync` (and by `encryptJson`
and `encryptJsonAsync`) are identical in format and can be consumed interchangeably with the synchronous or
asynchronous functions. Invalid input rejects the returned promise
instead of throwing synchronously.

The asynchronous variants use the asynchronous `node:crypto` and
`node:zlib` primitives where such exist (content-encryption key
generation, random IVs, ephemeral ECDH-ES keys, ML-KEM encapsulation
and decapsulation, payload compression and decompression); the
remaining primitives (AES-GCM, RSA key transport, ECDH) have no
asynchronous counterparts in `node:crypto` and run in-process.

Example:

```js
const { encryptAsync, decryptAsync } = require('tr-jwe');
const { cipherKeyGenAsync } = require('tr-jwk');

const key = await cipherKeyGenAsync('A256GCMKW');
const token = await encryptAsync('A256GCMKW', key, { message: 'secret' });
const payload = await decryptAsync(token, key);
```

## Notes

- Payload input may be any JSON-serialisable value (object, array,
  string, number, boolean, or `null`).
- Compact serialization and JSON Serialization (general and flattened
  syntax) are supported, by separate functions; `encryptJson` produces
  the general syntax.
- Only AES-GCM content encryption is implemented, also when decrypting
  tokens from other implementations.
- Compression uses raw DEFLATE (`zip: "DEF"`); decompression is
  bounded by `maxDecompressedLength` (default 64 MiB).

# Author

Timo J. Rinne <tri@iki.fi> — https://github.com/rinne/

# Copyright

Copyright © 2023–2026 Timo J. Rinne <tri@iki.fi>.
See `COPYING` for the full MIT license text.

# License

MIT License
