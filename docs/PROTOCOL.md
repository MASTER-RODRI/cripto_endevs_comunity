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
| KDF | HKDF-SHA-256 | see §2 for labels |
| MAC | HMAC-SHA-256 | chain key ratchet |
| DH | X25519 | RFC 7748 |
| KEM | ML-KEM-768 | FIPS 203, NIST category 3; session establishment only (§5.1, §9) |
| Signature | Ed25519 | RFC 8032 |
| Entropy | `getrandom` | single OS source, no `rand_core` coupling |

Secrets this crate owns are zeroized on drop. That guarantee stops at the dependency boundary:
the audited `hmac` and `hkdf` crates implement no `ZeroizeOnDrop`, and `sha2` exposes no `zeroize`
feature, so their internal pad and digest state is released unwiped. Accepting that transient
exposure in exchange for an audited construction is deliberate — a hand-written HMAC that wipes
its pads is a worse trade than an audited one that does not, because the defect it can hide is a
wrong result rather than a lingering byte.

The crate is `#![deny(unsafe_code)]` outside the FFI boundary.

ML-KEM appears exactly once, in the initial handshake (§5.1). The Double Ratchet of §6 is
X25519 plus symmetric chains and contains no KEM; §9 states what that does and does not buy.

---

## 2. Domain separation labels

All HKDF `info` strings are ASCII and version-prefixed with `CN4:`. Two labels are never
reused for different purposes.

| Label | Output | Used by |
|---|---|---|
| `CN4:handshake:sk` | 32 bytes | initial shared secret (§5.1) |
| `CN4:handshake:confirm` | 32 bytes | initial message AEAD key (§5.2) |
| `CN4:handshake:nonce` | 12 bytes | initial message AEAD nonce (§5.2) |
| `CN4:ratchet:root` | 64 bytes | root + chain key (§6.1) |
| `CN4:ratchet:msgkey` | 44 bytes | 32-byte message key ‖ 12-byte nonce (§6.2) |
| `CN4:header:digest` | 32 bytes | header transcript hash |
| `CN4:fingerprint` | 32 bytes | human-verifiable identity fingerprint (§3) |

Every HKDF invocation in this document uses the RFC 5869 default salt of `HashLen` zero
bytes unless a different salt is stated explicitly.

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
    spk_id:   u32
    spk_sig:  [u8; 64]           // Ed25519 over spk_id ‖ spk_dh, spk_id big-endian
    opk:      Option<([u8; 32], u32)>   // one-time prekey, consumed once
}
```

There is no ML-KEM signed prekey. The KEM appears once in a session, in the initial handshake
(§5.1), and it encapsulates to the identity key `ik_kem`; the ratchet of §6 is X25519 only,
so a signed-prekey KEM key would be signed but never used. Unused signed key material is an
audit liability, so the field does not exist.

### 3.1 Byte encoding

`PreKeyBundle` has exactly one encoding, in the field order above:

```
ik_dh    32
ik_kem   1184
ik_sig   32
spk_dh   32
spk_id   4      u32 big-endian
spk_sig  64
opk_flag 1      0x00 = absent, 0x01 = present
[opk_dh  32]    present iff opk_flag == 0x01
[opk_id  4]     u32 big-endian, present iff opk_flag == 0x01
```

The total is **1349 bytes without** an one-time prekey and **1385 bytes with** one. An
`opk_flag` other than `0x00` or `0x01` is rejected, and so are trailing bytes after the last
field. `spk_id` and `opk_id` are big-endian everywhere, including inside the signature input,
which is `spk_id ‖ spk_dh` and therefore exactly **36 bytes**.

The fingerprint salt is the RFC 5869 default of `HashLen` zero bytes, the same convention used
in §5.1. It is spelled out because "HKDF without a salt" is easy to implement as `salt = None`,
as a zero-length salt, or as `salt = ikm`, and only the first of those matches this document.

### 3.2 Parser rules versus server rules

A stateless parser cannot know whether an one-time prekey was already consumed; that fact lives
wherever the bundles are stored. The split is therefore explicit.

Enforced by `from_bytes`: the total length is exactly 1349 or 1385; `opk_flag` is `0x00` or
`0x01`; `ik_kem` decodes as a canonical ML-KEM-768 encapsulation key; `spk_sig` verifies
under `ik_sig` over `spk_id ‖ spk_dh` with `spk_id` big-endian.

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

`spk_sig` binds `spk_id` and `spk_dh` to `ik_sig`. It deliberately does **not** cover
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
1       1           flags           (bit 1 = has user AAD; every other bit MUST be 0)
2       32          dh_pub          ratchet public key (X25519)
34      4           pn              previous chain length   (u32 BE)
38      4           n               message number in chain (u32 BE)
42      rest        ciphertext      AEAD output (payload ‖ 16-byte tag)
```

The header is **fixed size at 42 bytes**; only the ciphertext varies. There is no KEM
ciphertext in the header and no length field for one, because the ratchet of §6 is X25519
only (§6.1). A variable-length KEM field would have cost 1088 bytes plus a length prefix in
every header, in both directions.

`flags` bit 1 means "the message carries user AAD". Bit 0 is reserved and MUST be `0`. A
parser rejects every set bit other than bit 1 instead of ignoring it, so a flag introduced by
a later version cannot be silently accepted by an older implementation.

`n` and `pn` are `u32`, not `u64`. A chain of 2³² messages is far beyond any realistic
bound; the smaller field keeps the header at 42 bytes. A sending chain holds at most
`u32::MAX` messages, numbered `0 ..= u32::MAX - 1`, so **`n = u32::MAX` is never a valid
message number** and a receiver rejects it. When a sending chain reaches the bound the session
cannot continue and MUST be re-established with a new handshake: §6.1 explains why there is
deliberately no unilateral ratchet step to fall back on. A receiving counter never wraps
either — a message behind an exhausted chain is refused, not renumbered.

The **associated data** for the AEAD is

```
AAD = "CN4:ad" ‖ header_bytes(0..42) ‖ user_aad
```

so every header field, including `n`, `pn` and `dh_pub`, is authenticated. A modified
header yields an authentication failure, never a confusing success.

Parsing MUST be total: every length is checked before slicing, and the parser returns a
typed error rather than panicking. A message shorter than the 42-byte header plus the
16-byte AEAD tag is rejected.

The packet carries **no length field and no framing check for trailing bytes**, and this
document previously demanded one that cannot exist. The packet is delimited by its AEAD tag: if
bytes are appended, the tag moves and the message simply fails to authenticate. An implementation
cannot tell an appended byte from a longer plaintext, so a receiver MUST report that case as an
authentication failure and MUST NOT attempt to invent a separate framing error. A transport that
needs to know a packet's extent MUST frame it before handing it to this protocol, because the
ciphertext is not self-delimiting beyond its tag.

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
break **both** to recover `SK`: the session survives a break of ML-KEM, and it survives a
future quantum attacker who has broken X25519. This hybrid property covers **session
establishment only**. The Double Ratchet then protects the session with X25519 alone (§6),
and §9 states exactly what that leaves exposed.

### 5.2 Initial message

The first message carries the handshake, authenticated end to end:

```
InitialMessage {
    version       : u8 = 4
    flags         : u8
    a_ik_dh       : [u8; 32]
    a_ek          : [u8; 32]
    a_ik_kem      : [u8; 1184]      // A's identity KEM, so B learns A's identity components
    spk_id        : u32
    opk_id        : Option<u32>
    kem_ct        : [u8; 1088]
    ciphertext    : AEAD under K_conf
}
```

with

```
K_conf  = HKDF-SHA256(ikm = SK, info = "CN4:handshake:confirm", len = 32)
N_conf  = first 12 bytes of HKDF-SHA256(ikm = K_conf, info = "CN4:handshake:nonce", len = 12)
AD      = a_ik_dh ‖ B.ik_dh ‖ B.ik_kem
```

The plaintext contains `A.ik_sig.public` and a signature over the transcript, so `B`
learns and can verify `A`'s identity binding in the same round trip.

The nonce is **derived, not fixed**. A fixed all-zero nonce is only safe while `K_conf` is
unique; deriving it removes that assumption at no cost. `N_conf` is never transmitted — both
sides recompute it from `K_conf`.

#### 5.2.1 What §5.2 fixes exactly

The field list above is order-normative in this document, so a second implementation can
interoperate:

- byte order of the initial message: `version ‖ flags ‖ a_ik_dh ‖ a_ek ‖ a_ik_kem ‖ spk_id ‖
  [opk_id] ‖ kem_ct ‖ ciphertext`, every integer big-endian, with `opk_id` present only when
  `flags` bit 0 is set;
- `flags` bit 0 means "one-time prekey present"; every other bit MUST be `0` and a parser
  rejects the message otherwise, including a `flags` byte that disagrees with the total
  length;
- total size is **2454 bytes without** a one-time prekey and **2458 bytes with** one;
- the confirmation plaintext is `a_ik_sig ‖ signature`, **96 bytes**, with no length prefix;
- the signed transcript is the initial-message header bytes (everything before the
  ciphertext) followed by `AD`;
- the confirmation AEAD nonce is `N_conf`, the 12-byte derivation above.

### 5.3 After the handshake

`SK` becomes the initial root key `RK`. `A`'s first sending chain is derived with the
ratchet rules of §6, using `B.spk_dh` as the initial remote ratchet key.

---

## 6. Double Ratchet

### 6.1 Root key ratchet

The ratchet is **X25519 only**. Each root-key step mixes one Diffie-Hellman output, and
nothing else:

On a receiving-headers step (a message arrives with a new `dh_pub`):

```
(dh_recv)       = X25519(our_ratchet_sk, their_new_dh_pub)
(RK', CKr)      = HKDF-SHA256(salt = RK, ikm = dh_recv, info = "CN4:ratchet:root", len = 64)
our_ratchet_sk  = fresh X25519 keypair
(dh_send)       = X25519(our_ratchet_sk, their_new_dh_pub)
(RK'', CKs)     = HKDF-SHA256(salt = RK', ikm = dh_send, info = "CN4:ratchet:root", len = 64)
```

Both steps take the same freshly received `their_new_dh_pub`. The first uses the local
ratchet key that is being replaced and completes the **receiving** chain; the second uses
the fresh local key and opens the **sending** chain. `our_ratchet_pub` is the `dh_pub`
carried in the next outgoing header (§4).

#### The sending-chain bound

A sending chain holds at most `u32::MAX` messages, numbered `0 ..= u32::MAX - 1` (§4). When it
is full, the session **cannot continue**: sending MUST fail with a typed error that is
distinguishable from a replay, MUST NOT wrap `n`, and MUST NOT silently drop the message. The
session is re-established with a new handshake (§5). Nobody should expect to reach this: it is
4.29 × 10⁹ messages inside a single chain.

There is deliberately **no unilateral sending-side step**.

A sending chain is created by the *second* half of the two-call step above, from the fresh
local ratchet key and the peer's current ratchet key. A sender that stepped on its own,
without a message from the peer, would advance `rk` by one `KDF_RK` while the peer's `rk`
stayed where it was. When the peer later took its receiving step it would compute `KDF_RK` from
that stale root, derive a different receiving chain, and the session would be desynchronised
permanently and silently. **`rk` advances only in matched pairs**, one step per side per round
trip, each driven by a received header. This is the same reason Signal's Double Ratchet has no
sending-side step, and it is why the counter bound is resolved by re-establishing the session
rather than by inventing a step that cannot work.

An earlier revision of this document specified that unilateral step. It cannot be implemented
correctly, so it is withdrawn here rather than left as a rule that desynchronises a session
when followed.

There is no KEM in the ratchet, and this is a deliberate design decision rather than an
omission:

- ML-KEM is a key-encapsulation mechanism, not Diffie-Hellman. A ratchet step needs both
  parties to contribute fresh ephemeral material in both directions.
- A KEM gives the responder no way to encapsulate back without the initiator's encapsulation
  key, and the §4 header does not carry one.
- Carrying it would add 1184 bytes to **every** header, in both directions, and the header is
  bound into the AEAD of every message.

Post-quantum protection therefore covers session establishment (§5.1), and the ratchet keeps
its classical forward secrecy and post-compromise security. §9 states exactly what is and is
not post-quantum here.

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

`KDF_CK`'s HMAC is taken from the audited RustCrypto `hmac` crate and is not written out here:
HMAC is precisely the construction that gets an ipad/opad or long-key detail wrong while
passing its own tests. The one consequence worth stating is that the temporary pad and digest
state inside that crate is not wiped on drop, because it owns that memory and exposes no
zeroization hook. It is the single intermediate of §6 and §7 that is released unwiped; every
long-lived key of §6 and §7 is zeroized.

### 6.3 Skipped messages

Out-of-order delivery is supported through a bounded cache keyed by `(dh_pub, n)`. Three
bounds are normative, and the exact boundary is part of them:

- **`MAX_SKIP` = 1000 skipped message keys per chain step**, and the bound is **inclusive**: a
  step that would skip exactly 1000 keys is accepted, a step that would skip 1001 is rejected
  with a typed error and no state change. "1000" is the number of keys that may be skipped; it
  is not a threshold that is itself refused.
- **total cache entries: 2000**, evicting the entry inserted longest ago first.
- exceeding `MAX_SKIP` in a single step is a protocol error, not a silent drop.

A root-key ratchet step skips on two chains at once — the undelivered tail of the chain it
replaces, up to the sender's `pn`, and the head of the chain it opens, up to `n`. Each of the
two is bounded separately, which is why the cache bound is twice `MAX_SKIP`: one ratchet step
can add at most `2 × 1000 = 2000` entries, exactly the size of the cache.

An evicted key is gone: its message can no longer be opened, even though its ciphertext is
intact. A message whose key was already used is rejected as a replay. This is what removes the
`ordered` mode's "one lost packet kills the channel" behaviour.

The two bounds fail differently, and the difference is protocol-visible. Crossing `MAX_SKIP` is a
typed error that changes no state, so the receiver can retry or report it. Reaching the 2000-entry
total instead discards the oldest key silently, and the message it belonged to becomes permanently
unopenable even though nothing errored at that moment. An implementation that must not lose
messages should keep the cache well below the total bound and resynchronise explicitly rather
than rely on eviction.

---

## 7. State

```
SessionState {
    rk:        [u8; 32]
    cks:       Option<[u8; 32]>
    ckr:       Option<[u8; 32]>
    dh_s_sk:   X25519 secret
    dh_s_pub:  [u8; 32]
    dh_r:      Option<[u8; 32]>
    ns:        u32
    nr:        u32
    pn:        u32
    skipped:   cache keyed by (dh_pub, n); behaviour, not container — see below
}
```

There is no KEM key in the session state: §6.1's ratchet is X25519 only, and the ML-KEM
encapsulation of §5.1 is consumed once, when it produces `rk`.

Two pieces of local bookkeeping above are not on the wire: the skipped-key insertion order, and
a **receive generation** incremented on every successful commit. §7.1 requires a plan made
against a state that has since moved to be rejected. `nr` and `dh_r` cannot express that on
their own, because consuming a cached skipped key changes neither; a counter that advances on
every commit can.

The two differ in whether they survive a restart, and the difference is not arbitrary.

- The **insertion order MUST be persisted.** It is the only thing that distinguishes which
  cached key is oldest, and §6.3 makes age the eviction rule. A restore that dropped the order
  would keep every key and silently change which one is discarded first, which is a behaviour
  change no test of the sealed bytes would catch.
- The **receive generation MUST NOT be persisted.** A pending receive plan cannot outlive the
  process that derived it, so after a restart no plan exists that the counter could invalidate.
  A restored session may resume with the counter at any value; implementations should use zero.

`skipped` is specified by **behaviour**, not by container. An implementation MUST:

1. return the message key cached for a `(dh_pub, n)` pair on lookup;
2. evict in **insertion order**, so the key that was cached longest ago is the one discarded;
3. keep the total bounded at 2000 entries (§6.3).

A plain ordered map is **not sufficient** on its own. `BTreeMap<(dh_pub, n), msg_key>` orders
by the byte value of `dh_pub` and then by `n`, which is neither the order in which keys were
inserted nor the order in which their messages arrived; "oldest evicted first" written over
such a map evicts the keys with the smallest `dh_pub`, which is the wrong requirement satisfied
by accident. The implementation keeps a map for lookup beside an insertion-order queue for age
and keeps the two in lockstep; any other structure that meets all three requirements is
equally conformant.

Persisted state is sealed with AES-256-GCM under a **wrap key the caller supplies** (32 bytes).
The AAD binds the version, the full `dh_s_pub` and a monotonically increasing `state_epoch`.

This module performs **no key derivation.** An application that wants a wrap key derived from a
longer storage secret must do the derivation itself and pin its own label and salt: if §7
described a derivation, two implementations that chose different ones would produce blobs each
other cannot open, and the failure would look like an authentication error rather than a
protocol mismatch.

`state_epoch` is **not a field of the session.** No type in §7 carries one, and it would be
meaningless to the ratchet, which has no notion of a storage timeline. It belongs to the
persistence layer and is supplied by the caller on both export and import, exactly as
`DualSlotContainer` owns its own generation counter. Its only purpose is to order sealed
states against one another across restarts.

Loading a state whose `state_epoch` is not greater than the last accepted one MUST be
rejected. That floor is an **explicit import parameter**, never a value discovered from the
blob: the anchor that makes the comparison monotonic has to survive outside the sealed data,
or an attacker replaying an old blob also replays the only counter that could have caught it.
This is the discipline the legacy `import_state_monotonic` established the hard way, promoted
here from caller discipline to protocol rule.

The sealed blob is framed as `magic("CNPS") ‖ version(1) ‖ state_epoch(8, BE) ‖
nonce(12) ‖ ciphertext ‖ tag(16)`, with the nonce outside the ciphertext, matching the frame
discipline `src/persistence.rs` already uses. The sizes are pinned so a reader can reject a
blob before attempting to decrypt it.

An import whose cached-key count exceeds the 2000-entry bound of §6.3 MUST be **rejected**, not
trimmed. Evicting during a restore would silently change which keys a session still holds, which
is the same class of invisible behaviour change as restoring the cache without its insertion
order; a caller that wants to drop keys must do it explicitly before sealing.

### 7.1 Receiving MUST NOT advance the state before authentication

Receiving is two phase, and that is a protocol rule rather than an implementation note:

1. **Derive.** From the header together with the current state, produce the message keys it
   selects and the transition they imply — cached skipped key consumed, receiving chain
   advanced, or root-key step — plus the skipped keys that transition would cache. The session
   state MUST NOT change.
2. **Commit.** Apply that transition only after the AEAD of §4 has authenticated the message
   under those keys and that header.

A receiver MUST be able to abandon a partially processed message and leave the state exactly as
it was: no counter moved, no chain key replaced, no skipped key cached, no cached key consumed.

Why this is a rule and not an optimisation: the ratchet step of §6.1 replaces the local ratchet
key and **both** chains. If the state advanced before authentication, a single unauthenticated
packet carrying an attacker-chosen `dh_pub` would ratchet the receiver onto a key the honest
sender does not hold, and that one forged message would desynchronise the session permanently.
Deriving first and committing after authentication makes a forged header as harmless as it must
be: it fails, and nothing moves.

The consequence, stated so that no caller is surprised by it: **message keys are handed out
before authentication**, because the caller needs one in order to authenticate. A caller that
derives and never commits never retires that key, so the same header re-derives the same
message key until a commit happens — it is the committed state, not the derivation, that makes
a key single-use. Symmetrically, committing a plan against a state that has moved since MUST be
rejected, so one plan cannot consume two messages.

---

## 8. What this protocol guarantees

- **Confidentiality and integrity** of each message, with the full header bound into the AEAD.
- **Forward secrecy against message-key compromise**: past message keys cannot be recomputed
  from the current chain key.
- **Forward secrecy against long-term key compromise**: a leaked identity key does not
  decrypt past sessions, because session secrets came from ephemeral DH and KEM outputs.
- **Post-compromise security, one full round trip**: after an attacker loses control of a
  device, the ratchet heals — but **not in both directions in the same step**. Concretely, for a
  state captured at `nr = 1, ns = 1`:

  - the captured state **can** still derive and open the peer-to-victim message that arrives
    immediately after the next completed DH ratchet step. That derivation needs only the
    captured `rk`, the captured `dh_s_sk` and the public header, all of which the attacker
    holds;
  - it **cannot** open the victim-to-peer messages of that step: those come from a fresh local
    ratchet secret generated after the capture;
  - after a **second** completed step it opens neither direction.

  Healing therefore completes after one full round trip, not after one step. Until the peer
takes its own next ratchet step, one direction remains readable to a state captured before the
step. A purely symmetric ratchet heals in no direction at all; this protocol restores secrecy
within one round trip, which is the real guarantee and the one stated here.
- **Post-quantum resistance of session establishment**: recovering the session key of §5
  requires breaking both X25519 and ML-KEM. This covers establishment only; the ratchet of
  §6 is classical, and §9 says what that means.
- **Out-of-order and lossy delivery** within the skip bounds of §6.3.
- **Replay rejection** for every message whose key was already consumed.

## 9. What this protocol does NOT guarantee

State this plainly to users; do not let the README imply otherwise.

- **The whole recorded session is protected exactly as well as ML-KEM, and no better.**
  Establishment (§5) is PQXDH, and every chain key of §6 is `HKDF(salt = RK, ikm = DH)`
  (`src/pq/ratchet.rs`), with `RK₀` set to the session key `SK` of §5.1. That single fact
  fixes the whole property, in both directions: a classical ratchet step can never produce a
  key an adversary who cannot recover `SK` could derive, and an adversary who does recover
  `SK` gets every chain key of the recorded session. Precisely:

  - breaking X25519 alone — with ML-KEM intact — does not open the recorded session;
  - breaking ML-KEM alone — with X25519 intact — does not open it either;
  - **if ML-KEM falls, every recorded message falls with it.** Not because ML-KEM alone is
    enough, but because whoever can break ML-KEM can also break the X25519 ratchet steps, so
    `SK` falls and every chain key derived from it falls. The classical ratchet adds **no**
    post-quantum secrecy to fall back on.

  A post-quantum ratchet — for example Signal's *SPQR* line of work, which ratchets a KEM
  rather than a DH — is **future work and is not implemented here**. Nothing in this document
  should be read as claiming that the channel is post-quantum secure *beyond* what ML-KEM
  gives, or that the ratchet is a second, independent line of post-quantum defence.
- **No post-compromise healing against a quantum adversary.** §8's healing property is stated
  against a **classical** attacker, and that is the case it keeps working for. An attacker
  who holds a captured session state *and* a cryptographically relevant quantum computer
  follows every later X25519 ratchet step of §6 indefinitely: each step's `DH` output is
  recoverable, and with the captured root key it re-derives each next chain key, so the
  session never heals. Healing against a quantum adversary needs a post-quantum ratchet,
  which is the future work named above.
- **A one-time prekey can be burned before the handshake verifies.** The §3.2 store is
  consulted before the §5.2 confirmation is authenticated, so a well-framed message that
  names a one-time prekey spends that prekey even when its confirmation or its transcript
  signature then fails. An initiator can therefore burn one prekey per message it sends. The
  cost is availability, never confidentiality: the no-OPK handshake of §5 is a first-class
  form that keeps authentication and the hybrid exchange, and the fix — a reserve/commit
  split on the store — is recorded future work rather than a shipped guarantee.
- **No identity verification.** The protocol produces a fingerprint; deciding that a
  fingerprint belongs to the right person is a UI and human problem. Without out-of-band
  verification, a malicious prekey server can substitute a bundle (MITM).
- **No group messaging.** Two parties only. Group use requires MLS (RFC 9420).
- **No multi-device sync.** One identity per device; there is no device-linking protocol.
- **`ml-kem` is unaudited.** The RustCrypto `ml-kem` crate states it has never been
  independently audited. The hybrid construction means a *break* of ML-KEM alone does not
  break the protocol, but a *memory-safety bug* in the implementation is outside the
  hybrid argument entirely.
- **No instant, both-directions post-compromise security.** §8 states the measured property:
  healing takes one full round trip, and a state captured immediately before a ratchet step
  can still read the first message the victim receives in that step, in that direction, until
  the peer takes its own next ratchet step. An attacker who retains the captured state gets
  one direction of that one step, not the session.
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

`tests/vectors/ratchet_v4.json` ships with this revision and is the published, machine-readable
vector set for wire v4. It is **generated, not hand-written**: `examples/vectors.rs` derives every
value from the fixed inputs listed in its `fixtures` array, and nothing in it draws randomness —
no `getrandom`, no clock, no counter — so regenerating produces a byte-identical file that can be
diffed in review. It contains 34 vectors in five groups:

| Group | Vectors | Spec | Covers |
|---|---|---|---|
| `g1-identity-and-prekeys` | 5 | §3, §3.1, §3.3 | A 128-byte identity seed and every derived public component; the §3 fingerprint; `spk_sig` over `spk_id ‖ spk_dh`; both `PreKeyBundle` encodings at 1349 and 1385 bytes |
| `g2-pqxdh-handshake` | 2 | §5.1, §5.2, §5.2.1 | Both handshake shapes: `DH1`–`DH4`, `ss_kem`, `SK`, `K_conf`, the derived `N_conf`, the associated data, the sealed confirmation, the transcript signature, and the full initial message at 2454 and 2458 bytes |
| `g3-ratchet-receiving-a-to-b` | 5 | §4, §6.1, §6.2, §6.3 | The receiving side in delivery order: the §6.1 ratchet step, an in-chain advance, one skipped key, a message recovered from the §6.3 cache, and a replay |
| `g4-ratchet-sending-a-to-b-and-b-to-a` | 13 | §4, §5.3, §6.1, §6.2 | The sending side in both directions: the initiator's first chain, both halves of three ratchet steps, `pn`/`n`/`dh_pub` for every header, the message keys, and the exact packet bytes |
| `g5-rejections` | 9 | §3.1, §4, §5.1, §5.2, §5.2.1 | Inputs a conforming implementation MUST refuse: truncation before the header and inside the tag, a flipped ciphertext byte at packet offset 42 (header and tag untouched), a wrong version, a reserved flag bit, a short and a wrong-version initial message, a flipped `kem_ct`, and a short bundle |

Every vector names the spec section it exercises and states its inputs and outputs as hex (or as
a decimal for counters and lengths), with integers in the byte order the wire uses. Fixed inputs
such as identity seeds and ratchet secrets appear once in `fixtures` and are referenced by name,
so a reader can follow any vector without this crate's source. `expect_error` values are this
implementation's typed refusal; any implementation must refuse the same input, but the variant
name is this crate's vocabulary and not a protocol requirement.

Not every published value is an independent derivation of this document, and §10 is the place to
say which is which. The generator **re-derives and asserts** everything the document gives an
equation for: the four §5.1 DH outputs, `SK`, `K_conf`, the derived `N_conf`, the §3
fingerprint (`HKDF-SHA256(salt = 32 × 0x00, ikm = ik_dh ‖ ik_kem ‖ ik_sig, info =
"CN4:fingerprint")`), the §5.2.1 associated data and transcript, every §6.1 `KDF_RK` and §6.2
`KDF_CK` output, the `CN4:ratchet:msgkey` expansion, and every §4 packet — a disagreement
aborts generation instead of baking a wrong file. The remaining values in `g1` are **emitted by
the crate and pinned, not re-derived**: `ik_kem_encapsulation_key`, `ik_sig_public`,
`signed_prekey_signature` and the two `prekey_bundle` encodings. FIPS 203 seed expansion and
RFC 8032 signing are library primitives this crate does not restate, so `g1` pins that the
identity, signature and bundle bytes stay what the crate produced, and it is a self-consistency
check for those four values rather than a second implementation of them.

### 10.1 Two commands, and what each one proves

The groups split along the one asymmetry the implementation has, and the split is a
`requires_feature` marker in the file, not a comment:

```
cargo test --test pq_vectors                          # verifies the 21 deterministic vectors
cargo test --features test-vectors --test pq_vectors  # verifies all 34, sending half included
```

Without the `test-vectors` feature, the crate draws the ML-KEM encapsulation seed of §5.1 and
every ratchet keypair from `getrandom`, so no *sending*-side byte is reproducible at all and no
file could pin them (decision D8). The default run therefore verifies `g1`, `g2`, `g3` and `g5`:
identity and prekeys, the responder side of the handshake — decapsulation is deterministic, so
`accept_initial` reproduces `SK`, `K_conf`, the derived nonce and the transcript signature from
the published message alone — the receiving chains, packets through `open`, and every rejection.

`cargo test --features test-vectors` additionally verifies `g4` byte for byte, with the crate as
the *producer*: each message key, each header field, each `pn`/`n`, and each packet from `seal`
is compared against the published bytes, and each published intermediate (`KDF_RK` outputs, chain
keys) is re-derived from the document's own equations and checked against them.

Enabling `test-vectors` in a release profile is a **compile error**, not a convention: the crate
raises `compile_error!` whenever the feature is on with `debug_assertions` off, so a deterministic
seam cannot be linked into a published artifact. Conformance runs are debug-only.

### 10.2 Nothing is skipped silently

A gated group is announced, never quietly dropped. `gated_groups_are_present_and_announced` runs
in both builds and fails if the gated groups are missing from the file, if a group is gated on an
unknown feature, or if a gated group declares no vectors; in a build without the feature it prints
the exact command above and states that 13 sending-side vectors were not verified. In the build
with the feature, the gated runner additionally asserts that it verified every gated vector the
file declares, so "the feature was forgotten" cannot present itself as success. This is
deliberately the opposite of E5 in the task log, where a suite that never ran reported green for
months.

The counts above are themselves a test. `the_file_declares_exactly_the_published_counts` asserts
the exact per-group totals (5, 2, 5, 13, 9 — 21 deterministic and 13 gated), so appending a vector
without updating this section, or losing one that this section still promises, fails the default
suite. The file's reader is hardened for the same reason: a repeated object key is refused rather
than resolved to its first value, and nesting deeper than 32 levels is an error instead of a stack
overflow, so an ambiguous or hostile file fails as a test rather than passing half-verified.

### 10.3 How a second implementation consumes the file

1. Read `fixtures` first; every `{"name": …, "fixture": …}` reference resolves to it.
2. For each group, check the `requires_feature` marker against what your implementation can
   reproduce. If your implementation accepts caller-supplied randomness, run every group; if it
   can only be driven through its own screen, run `g1`, `g2`, `g3` and `g5` and treat `g4` as the
   specification of the sending half rather than as runnable output.
3. Assert byte equality on every `outputs` entry, in the order the vectors appear: `g3` opens in
   document order against one session, because each vector records the counters the previous one
   left behind.
4. Compare `expect_error` only for the input/refusal pairing, not for the wording.

### 10.4 What the file still does not cover

- **No negative vectors beyond `g5`.** Unbounded fuzzing of the parser, the §6.3 bounds at their
exact edges (`MAX_SKIP` = 1000 accepted, 1001 refused, the 2000-entry cache) and the §7 sealed
state are not in the file. `g5` is a spot check, not a coverage claim.
- **No §7 persistence vectors.** Sealed state is keyed by a caller-supplied wrap key and the
  specification deliberately derives nothing, so a vector would pin this implementation's
  encoding rather than a protocol value.
- **No cross-implementation differential.** The file is produced by the reference implementation
  and checked against it. It proves the reference is reproducible, not that an independent
  implementation agrees — that requires one, which is the point of publishing the file.
- **`g4` is unreachable without the deterministic seam.** A second implementation that cannot
  inject its own ratchet keypairs and encapsulation seed can verify every value in `g4` by hand
  from the §6.1 and §6.2 equations, but cannot reproduce the packets without implementing those
  equations itself.

---

## 11. References

- FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*.
- RFC 7748, *Elliptic Curves for Security* (X25519).
- RFC 8032, *Edwards-Curve Digital Signature Algorithm* (Ed25519).
- NIST SP 800-38D, *Galois/Counter Mode*.
- Signal, *The Double Ratchet Algorithm*.
- Signal, *The PQXDH Key Agreement Protocol*.
- Signal, *SPQR*: the sparse post-quantum ratchet line of work, cited as future work in §9
  and not implemented here.
- RFC 9420, *The Messaging Layer Security Protocol*.
