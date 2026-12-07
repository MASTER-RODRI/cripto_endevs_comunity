# CryptoNugget Ratchet Protocol — Wire v4

Status: **draft**, targeting `0.3.0`. This document is normative for the `pq` module.
It describes *what the bytes are and what they guarantee*. It does not describe the
existing `ordered`, `envelope`, `replay` or `chrono` modes.

> **Note on numbering.** `WIRE_VERSION_V3` is already taken by the ChronoMesh mode
> (`src/packet.rs`). The ratchet therefore uses **`WIRE_VERSION_V4`**.

---

## 1. Primitives

| Role | Algorithm | Parameters |
|---|---|---|
| AEAD | AES-256-GCM | 32-byte key, 96-bit nonce, 128-bit tag |
| KDF | HKDF-SHA-256 | see §4 for labels |
| MAC | HMAC-SHA-256 | chain key ratchet |
| DH | X25519 | RFC 7748 |
| KEM | ML-KEM-768 | FIPS 203, NIST category 3 |
| Signature | Ed25519 | RFC 8032 |
| Entropy | `getrandom` | single OS source, no `rand_core` coupling |

Every secret is zeroized on drop. The crate is `#![deny(unsafe_code)]` outside the FFI boundary.

---

## 2. Domain separation labels

All HKDF `info` strings are ASCII and version-prefixed with `CN4:`. Two labels are never
reused for different purposes.

| Label | Output | Used by |
|---|---|---|
| `CN4:handshake:sk` | 32 bytes | initial shared secret (§5) |
| `CN4:handshake:confirm` | 32 bytes | initial message AEAD key (§5.3) |
| `CN4:ratchet:root` | 64 bytes | root + chain key (§6.1) |
| `CN4:ratchet:msgkey` | 44 bytes | 32-byte message key ‖ 12-byte nonce (§6.2) |
| `CN4:header:digest` | 32 bytes | header transcript hash |
| `CN4:fingerprint` | 32 bytes | human-verifiable identity fingerprint |

---

## 3. Identity and prekeys

A party's long-term material:

```
Identity {
    ik_dh:   X25519 keypair        // Diffie-Hellman identity
    ik_kem:  ML-KEM-768 keypair    // post-quantum identity (64-byte seed, 1184-byte EK)
    ik_sig:  Ed25519 keypair       // signs prekeys and the transcript
}
```

`ik_sig` is a separate key rather than a signature derived from `ik_dh` (no XEdDSA).
This trades 32 bytes and one signature verification for a smaller, auditable construction.

The **fingerprint** published for out-of-band verification is

```
fingerprint = HKDF-SHA256(
    salt = 32 × 0x00,             // RFC 5869 default, written explicitly so implementations agree
    ikm  = ik_dh.public ‖ ik_kem.encapsulation_key ‖ ik_sig.public,
    info = "CN4:fingerprint",
    len  = 32
)
```

A prekey bundle, served by whatever channel the application already has:

```
PreKeyBundle {
    ik_dh:    [u8; 32]
    ik_kem:   [u8; 1184]
    ik_sig:   [u8; 32]
    spk_dh:   [u8; 32]           // signed prekey, X25519
    spk_kem:  [u8; 1184]         // signed prekey, ML-KEM-768
    spk_id:   u32
    spk_sig:  [u8; 64]           // Ed25519 over spk_id ‖ spk_dh ‖ spk_kem, spk_id big-endian
    opk:      Option<([u8; 32], u32)>   // one-time prekey, consumed once
}
```

### 3.1 Byte encoding

`PreKeyBundle` has exactly one encoding, in the field order above:

```
ik_dh    32
ik_kem   1184
ik_sig   32
spk_dh   32
spk_kem  1184
spk_id   4      u32 big-endian
spk_sig  64
opk_flag 1      0x00 = absent, 0x01 = present
[opk_dh  32]    present iff opk_flag == 0x01
[opk_id  4]     u32 big-endian, present iff opk_flag == 0x01
```

The total is **2533 bytes without** an one-time prekey and **2569 bytes with** one. An
`opk_flag` other than `0x00` or `0x01` is rejected, and so are trailing bytes after the last
field. `spk_id` and `opk_id` are big-endian everywhere, including inside the signature input.

The fingerprint salt is the RFC 5869 default of `HashLen` zero bytes, the same convention used
in §5.1. It is spelled out because "HKDF without a salt" is easy to implement as `salt = None`,
as a zero-length salt, or as `salt = ikm`, and only the first of those matches this document.

### 3.2 Parser rules versus server rules

A stateless parser cannot know whether an one-time prekey was already consumed; that fact lives
wherever the bundles are stored. The split is therefore explicit.

Enforced by `from_bytes`: the total length is exactly 2533 or 2569; `opk_flag` is `0x00` or
`0x01`; `ik_kem` and `spk_kem` decode as canonical ML-KEM-768 encapsulation keys; `spk_sig`
verifies under `ik_sig` over `spk_id ‖ spk_dh ‖ spk_kem` with `spk_id` big-endian.

Enforced by the application or its prekey server: an `opk` is removed after a single successful
handshake, and presenting an already-consumed `opk_id` is a protocol violation. In this crate
that lives in `OneTimePreKeyStore::take`, where a second `take` of the same id returns an error
instead of silently reusing the key.

Note: ML-KEM encapsulation keys are not fully validated by decoding alone; see §9.

### 3.3 Deterministic identity seed

An implementation MAY import and export the whole identity as a single fixed-size seed. The
layout is **normative**, because a seed exported by one implementation must reproduce the
same identity in another:

```
identity_seed = ik_dh_sk ‖ ik_kem_seed ‖ ik_sig_sk
ik_dh_sk      32    X25519 secret key (RFC 7748)
ik_kem_seed   64    ML-KEM-768 decapsulation-key seed (FIPS 203)
ik_sig_sk     32    Ed25519 secret key (RFC 8032)
```

The total is exactly **128 bytes**. The components appear in the order above, `ik_dh_sk`
first, `ik_sig_sk` last, and each is used **verbatim**: the seed is a plain concatenation and
is **not** hashed, stretched, or domain-separated before use. No counter, version byte, or
checksum is prepended or appended. Importing the 128-byte seed is equivalent to holding the
identity and MUST be treated as such, including zeroization after use.

This form exists so deterministic test vectors (§10) can be reproduced and so an application
can back up or migrate an identity byte-exactly. It is **not** a key-derivation function for
human input: because the layout is raw and unhashed, feeding it a password, a passphrase, or
any other low-entropy secret derives an identity that is only as strong as that secret, with
no key stretching at all. Applications needing an identity from a human secret MUST derive
the 128 bytes with a memory-hard password KDF first, and are responsible for that choice.

### 3.4 What `spk_sig` covers, and the one thing it cannot

`spk_sig` binds `spk_id`, `spk_dh` and `spk_kem` to `ik_sig`. It deliberately does **not** cover
`ik_dh`, `ik_kem` or `ik_sig` themselves: a key signing for itself establishes nothing.

The consequence must be stated plainly, because it is the most commonly misunderstood property
in this family of protocols:

> **A successfully parsed `PreKeyBundle` is not an authenticated bundle.**

An attacker who controls whatever channel delivers bundles can replace the entire identity —
`ik_dh`, `ik_kem` and `ik_sig` — and the fabricated bundle will parse and pass its own signature
check without complaint. Nothing inside the bundle can detect this, because there is no trusted
point inside it from which to detect it.

The §3 fingerprint is the only countermeasure, and it works only when a human or an application
actually compares it out of band. Code MUST NOT read "the bundle verified" as "the bundle is
authentic". The correct reading is: "the signed prekey belongs to whoever controls `ik_sig`, and
`ik_sig` is whoever the fingerprint says it is."

---

## 4. Wire format v4

```
offset  size        field
0       1           version = 4
1       1           flags           (bit 0 = ratchet step, bit 1 = has user AAD)
2       32          dh_pub          ratchet public key (X25519)
34      4           pn              previous chain length   (u32 BE)
38      4           n               message number in chain (u32 BE)
42      2           kem_ct_len      u16 BE; 0 or 1088
44      kem_ct_len  kem_ct          ML-KEM-768 ciphertext, present iff flag bit 0
..      rest        ciphertext      AEAD output (payload ‖ 16-byte tag)
```

`n` and `pn` are `u32`, not `u64`. A chain of 2³² messages is far beyond any realistic
bound; the smaller field keeps the header at 44 bytes in the common case. A chain that
would exceed `u32::MAX` MUST force a ratchet step instead of wrapping.

The **associated data** for the AEAD is

```
AAD = "CN4:ad" ‖ header_bytes(0..44 + kem_ct_len) ‖ user_aad
```

so every header field, including `n`, `pn` and `dh_pub`, is authenticated. A modified
header yields an authentication failure, never a confusing success.

Parsing MUST be total: every length is checked before slicing, and the parser returns a
typed error rather than panicking. `kem_ct_len` values other than `0` or `1088` are
rejected. Trailing bytes after the ciphertext are rejected.

---

## 5. Initial handshake (PQXDH)

Initiator `A`, responder `B`.

### 5.1 Shared secret

```
DH1 = X25519(A.ik_dh_sk,      B.spk_dh)
DH2 = X25519(A.ek_sk,         B.ik_dh)
DH3 = X25519(A.ek_sk,         B.spk_dh)
DH4 = X25519(A.ek_sk,         B.opk)          // omitted when no OPK is supplied
(ct_kem, ss_kem) = ML-KEM-768.encapsulate(B.ik_kem)

SK = HKDF-SHA256(
    salt = 32 × 0x00,
    ikm  = DH1 ‖ DH2 ‖ DH3 ‖ [DH4] ‖ ss_kem,
    info = "CN4:handshake:sk",
    len  = 32
)
```

Mixing the classical X25519 outputs with an ML-KEM shared secret means an attacker must
break **both** to recover `SK`. This is the hybrid property: the protocol remains secure
today if ML-KEM is later broken, and remains secure against a future quantum attacker if
X25519 is the weaker link.

### 5.2 Initial message

The first message carries the handshake, authenticated end to end:

```
InitialMessage {
    version       : u8 = 4
    flags         : u8
    a_ik_dh       : [u8; 32]
    a_ek          : [u8; 32]
    a_ik_kem      : [u8; 1184]      // so B can answer with a KEM encapsulation to A
    spk_id        : u32
    opk_id        : Option<u32>
    kem_ct        : [u8; 1088]
    ciphertext    : AEAD under K_conf
}
```

with

```
K_conf = HKDF-SHA256(ikm = SK, info = "CN4:handshake:confirm", len = 32)
AD     = a_ik_dh ‖ B.ik_dh ‖ B.ik_kem
```

The plaintext contains `A.ik_sig.public` and a signature over the transcript, so `B`
learns and can verify `A`'s identity binding in the same round trip.

### 5.3 After the handshake

`SK` becomes the initial root key `RK`. `A`'s first sending chain is derived with the
ratchet rules of §6, using `B.spk_dh` as the initial remote ratchet key.

---

## 6. Double Ratchet

### 6.1 Root key ratchet

On a receiving-headers step (a message arrives with a new `dh_pub`):

```
(dh_out)          = X25519(our_ratchet_sk, their_new_dh_pub)
(ct_kem, ss_kem)  = ML-KEM-768.encapsulate(their_kem_ek)
(RK', CKr)        = HKDF-SHA256(
                        salt = RK,
                        ikm  = dh_out ‖ ss_kem,
                        info = "CN4:ratchet:root",
                        len  = 64
                    )
our_ratchet_sk    = fresh X25519 keypair
(ct_kem_out)      = the encapsulation carried in the next header
(RK'', CKs)       = HKDF-SHA256(salt = RK', ikm = dh_out_out ‖ ss_out, info = "CN4:ratchet:root", len = 64)
```

The post-quantum cost (1088-byte ciphertext, one ML-KEM encapsulation) is paid **only**
here, on a ratchet step, never per message. A typical conversation performs a handful of
ratchet steps, so the amortized cost is negligible.

### 6.2 Symmetric chain ratchet

```
KDF_CK(CK) -> (msg_key, next_CK)
    msg_key = HMAC-SHA256(CK, 0x01)
    next_CK = HMAC-SHA256(CK, 0x02)
```

The message key encrypts exactly one message:

```
(key ‖ nonce) = HKDF-SHA256(ikm = msg_key, info = "CN4:ratchet:msgkey", len = 44)
```

Because the key is unique per message, the nonce **may** be deterministic. This is the
opposite of the rule for static-key channels, and it is why the ratchet does not need an
`OsRng` call per message.

After use, `msg_key` and the derived `key` are zeroized and the chain key is replaced.

### 6.3 Skipped messages

Out-of-order delivery is supported through a bounded cache keyed by `(dh_pub, n)`:

- `MAX_SKIP` per chain step: **1000**
- total cache entries: **2000**, oldest evicted first
- exceeding `MAX_SKIP` in a single step is a protocol error, not a silent drop

A message whose key was already used is rejected as a replay. This is what removes the
`ordered` mode's "one lost packet kills the channel" behaviour.

---

## 7. State

```
SessionState {
    rk:        [u8; 32]
    cks:       Option<[u8; 32]>
    ckr:       Option<[u8; 32]>
    dh_s_sk:   X25519 secret
    dh_s_pub:  [u8; 32]
    kem_s_dk:  ML-KEM-768 decapsulation key
    kem_r_ek:  ML-KEM-768 encapsulation key
    dh_r:      Option<[u8; 32]>
    ns:        u32
    nr:        u32
    pn:        u32
    skipped:   BTreeMap<(dh_pub, n), msg_key>
}
```

Persisted state is sealed with AES-256-GCM under a key derived from the application's
storage secret, and the AAD binds the version, the full `dh_s_pub` and a monotonically
increasing `state_epoch`. Loading a state whose `state_epoch` is not greater than the
last accepted one MUST be rejected — this is the rollback defence, and unlike the legacy
`import_state` it is a protocol rule rather than caller discipline.

---

## 8. What this protocol guarantees

- **Confidentiality and integrity** of each message, with the full header bound into the AEAD.
- **Forward secrecy against message-key compromise**: past message keys cannot be recomputed
  from the current chain key.
- **Forward secrecy against long-term key compromise**: a leaked identity key does not
  decrypt past sessions, because session secrets came from ephemeral DH and KEM outputs.
- **Post-compromise security**: after an attacker loses control of a device, the next
  completed DH ratchet step produces keys the attacker cannot derive. A purely symmetric
  ratchet does not have this property; this protocol does.
- **Post-quantum resistance of key establishment**: breaking X25519 alone, or ML-KEM alone,
  is not enough.
- **Out-of-order and lossy delivery** within the skip bounds of §6.3.
- **Replay rejection** for every message whose key was already consumed.

## 9. What this protocol does NOT guarantee

State this plainly to users; do not let the README imply otherwise.

- **No identity verification.** The protocol produces a fingerprint; deciding that a
  fingerprint belongs to the right person is a UI and human problem. Without out-of-band
  verification, a malicious prekey server can substitute a bundle (MITM).
- **No group messaging.** Two parties only. Group use requires MLS (RFC 9420).
- **No multi-device sync.** One identity per device; there is no device-linking protocol.
- **`ml-kem` is unaudited.** The RustCrypto `ml-kem` crate states it has never been
  independently audited. The hybrid construction means a *break* of ML-KEM alone does not
  break the protocol, but a *memory-safety bug* in the implementation is outside the
  hybrid argument entirely.
- **No protection against a compromised endpoint.** Malware on either device defeats any
  end-to-end protocol.
- **ML-KEM key validation is partial.** Decoding checks structure, not that a key is
  honestly generated. FIPS 203 does not define full public-key validation, and this
  protocol inherits that property.
- **Metadata is not protected.** Who talks to whom, when, and how often is visible to the
  transport.
- **No formal verification.** The construction follows PQXDH and the Double Ratchet
  closely, but it has not been machine-checked.

---

## 10. Test vectors

`tests/vectors/ratchet_v4.json` ships deterministic vectors generated from fixed seeds,
covering:

1. handshake with and without an OPK,
2. three consecutive ratchet steps,
3. out-of-order delivery across a ratchet step,
4. skipped-key exhaustion at the bound,
5. rejection of a replayed message,
6. rejection of a modified header field,
7. a truncated and an over-long packet.

Vectors are keyed by label, and every vector records the expected ciphertext bytes so a
second implementation can assert byte equality, not just round-trip success.

---

## 11. References

- FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*.
- RFC 7748, *Elliptic Curves for Security* (X25519).
- RFC 8032, *Edwards-Curve Digital Signature Algorithm* (Ed25519).
- NIST SP 800-38D, *Galois/Counter Mode*.
- Signal, *The Double Ratchet Algorithm*.
- Signal, *The PQXDH Key Agreement Protocol*.
- RFC 9420, *The Messaging Layer Security Protocol*.
