//! Target bodies for every parser in this crate that consumes bytes it did not produce.
//!
//! Each `fuzz_targets/*.rs` file is a two-line wrapper around one function here, so the
//! libFuzzer target and the deterministic fallback harness (`src/bin/deterministic.rs`) run
//! *the same* body from *the same* seeds and cannot drift apart.
//!
//! Every function returns an outcome label rather than a `bool`: the harness buckets labels to
//! report which rejection paths a campaign actually reached, which is the only coverage signal
//! available on a host where sanitizer coverage cannot be built. Labels are the error's variant
//! name with its payload stripped, so one bucket is not created per byte value.
//!
//! Invariants asserted here are properties the protocol states, not conveniences: a parsed
//! message must re-encode to the exact bytes it was parsed from, a replay must be refused, an
//! accepted sealed state must be re-sealable at a higher epoch. A violated invariant is a
//! finding, so these are plain `assert!`s inside the target body.
//!
//! Nothing here allocates unbounded state or writes files: a target body is a pure function of
//! its input plus a fixed fixture.

use cripto_endevs_comunity::pq::{
    HEADER_BYTES, Header, IDENTITY_SEED_BYTES, Identity, InitialMessage, PreKeyBundle,
    SessionState, X25519_KEY_BYTES, X25519SecretKey, accept_initial, open as pq_open,
};
use cripto_endevs_comunity::{ChronoMeshNode, CryptoNugget, DualSlotContainer, MasterSeed, Packet};

// ---------------------------------------------------------------------------------------
// Fixtures. Everything below is derived from `tests/vectors/ratchet_v4.json`, which is the
// published conformance file of `docs/PROTOCOL.md` §10, or is a fixed constant chosen once.
// ---------------------------------------------------------------------------------------

/// `signed_prekey_id` of the published fixture (§10 g1).
pub const SIGNED_PREKEY_ID: u32 = 7;

/// `signed_prekey_b_secret` of the published fixture: 32 bytes of `0x77`.
pub const SIGNED_PREKEY_SECRET_BYTE: u8 = 0x77;

/// The wrap key of §7's sealed state. A fuzz corpus must not depend on the caller's storage
/// secret, so it is pinned; nothing here is secret.
pub const WRAP_KEY: [u8; 32] = [0x5c; 32];

/// The caller context of the snapshot frame (`import_state_monotonic`).
pub const SNAPSHOT_CONTEXT: &[u8] = b"t9/fuzz";

/// The §7 rollback floor. Seeds carry epoch 1, so the floor of 0 lets them through and any
/// mutated epoch of 0 is refused.
pub const MIN_STATE_EPOCH: u64 = 0;

/// Fixed wall clock for the wire-v3 path: the drift check of `open_realtime` is compared
/// against this, so a mutated `timestamp_ms` exercises both sides of it.
pub const CHRONO_NOW_MS: u64 = 1_700_000_000_000;

/// The node identity that *receives* v3 packets. Seeds are sealed by node `9`, so the
/// self-reflection rejection (`packet.node_id == self.node_id`) is a reachable branch rather
/// than a constant.
pub const CHRONO_NODE_ID: u32 = 7;

/// Maximum accepted clock drift for the v3 live path.
pub const CHRONO_MAX_DRIFT_MS: u64 = 60_000;

/// Context that scopes the v3 mesh root key.
pub const CHRONO_CONTEXT: &[u8] = b"t9/chrono";

/// The fixed `MasterSeed` the v3 nodes are built from.
///
/// `MasterSeed::from_bytes` rejects an all-zero or constant seed (it is meant to catch an
/// uninitialised FFI buffer), so this is a counted pattern rather than `[0x2a; 32]`.
pub const fn chrono_seed_bytes() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        bytes[i] = i as u8;
        i += 1;
    }
    bytes
}

/// The fixed v3 `MasterSeed`.
pub const CHRONO_SEED: [u8; 32] = chrono_seed_bytes();

/// Node identity that *sends* the v3 seeds, deliberately different from
/// [`CHRONO_NODE_ID`].
pub const CHRONO_SENDER_NODE_ID: u32 = 9;

/// The user AAD the published vectors use for the "from cache" message (§10 g3).
pub const VECTOR_USER_AAD: &[u8] = b"CN4:vector:aad";

/// B's identity seed of the published fixture (§10 `identity_seed_b`):
/// `0x44 × 32 ‖ 0x55 × 64 ‖ 0x66 × 32`, which is `ik_dh ‖ ik_kem seed ‖ ik_sig` per §3.3.
const fn responder_identity_seed() -> [u8; IDENTITY_SEED_BYTES] {
    let mut seed = [0u8; IDENTITY_SEED_BYTES];
    let mut i = 0;
    while i < 32 {
        seed[i] = 0x44; // ik_dh secret
        seed[32 + i] = 0x55; // first half of the ML-KEM seed
        seed[64 + i] = 0x55; // second half of the ML-KEM seed
        seed[96 + i] = 0x66; // ik_sig secret
        i += 1;
    }
    seed
}

/// The responder identity of the published vectors.
pub const RESPONDER_IDENTITY_SEED: [u8; IDENTITY_SEED_BYTES] = responder_identity_seed();

/// `handshake_initial_message` of the published fixture: 2454 bytes, no one-time prekey.
pub const VECTOR_INITIAL_MESSAGE_HEX: &str = concat!(
    "04007b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13ba193836cff1f4e866c139715d30",
    "6408d26a76f76d638a39afc1001084d25411bb0c5edacb5afaa31ff6e035e7d42fca4446c5e8423882b6be153618b9b8",
    "d2f1c983f85eb2ea5cc45bc4b2563767d2a573290269856060673731207bb18721a0b9991f2a941509ac5d29068cba61",
    "f2cb1d8c102c3d167a4a03b79f38960e094f3791505e36ad179a173d38741db880c0a9551799036d0432b389b6e0cc1f",
    "06f72cc507b35f759e11ca5b413456d05b6bd1a38a72d98cd43c4ab71cc59573ba11e7662154715b61172d7588035661",
    "5d910f5954beff0056dcb0a14f8c7837090bb6d11d258651e894b10e807f0e37206dbc5fe0db798f18b125850d2c3cb0",
    "852c895a9b4416a3c3bd624c09a95675005e3e9b86cb72bda225bbc4f5597ba3a6290056753ca6f3794924e6710776aa",
    "7fca26ff780025fb80d199ccf6da25ea6952c367bfd5ba0015106030320da71bbb47259a792c4abce85e8b563be0e249",
    "6fcb853a404a121a01df3b7b9b07b0e392a61d4892c9b1a41ab33580c9b589d893d787b440c7cd9d5148ff4c3fd29bb9",
    "19e2a6830ca3f201246d03033e508751566713106dcf249bf6a9812e1a87d001394024a29312b0d791c1e4b55b3f90b0",
    "78d15b7e8b0c23e6bdfc500c49d6cd80090e4a0751112a41dee698bcf01a176bc3b88b455225a8ef3cc696db672a5829",
    "a7635e40fc571ac10b3de28bec1a2517c49fe478114f22bf7465bc30f47907133aac9b59d9393152512d8aa08b1ae37a",
    "c369733136743912099951342bb462a50b8e0a112650c1806d8338cd7105d1f17f4249a4690c73f3a115de535bb86ab5",
    "78956e8ad45ace9bb4d4437b079372a9d4862b954757f5b18be2a736e2664fe272d1d313e652bea40a482f09ca47390b",
    "7335a22fe25fd91abb94651f001d06463652573466f15c732a7c6897378592c29f4df323787b2f3f30325da7a6ac9395",
    "53b585e665441fbb5bef033708b920a07b7890a8a9c89571f879af7ff7b5a94685eeb86b47a218b971b96a683ead037b",
    "baf51cecc08f15532c26a2b2a65b5662422a5ce34930a59f726608d8a97738e9cf58c52a2249c2fa35bb273b47be060e",
    "a395bd4b9a625009324cb64a8f55740e0393f510848684438524850745c6e1914a43e9b5d8c462e3226f7697a0e44b61",
    "4bf9af2f468b6227a8def936aae06cf43c6c67ab5cda30bb940a1f886cb0bd487ad4525482603125e2c7dfd218a6d330",
    "6cd832552650c99b354eca68d77ac1b6968ea3f25bf0929ed155af01da6ac795203821a008211ddcd9062e000c10283d",
    "9db586e47c572280b460484290b2b8f9ba2feb36441e4486ffd7b3faa9181789909449901ac5748264ae131264a56530",
    "00901b92144a1c7415603287040c17f6a07980a0593da382f38a527d04a00ae71b3ab8aa45f777987ab0cd14a57af1b3",
    "7c77a06a3b5ecd7121e7b46de91ca9f925856078809641986ac6ca3f83a6dbdaa111767a776864f4426960ac1321b23b",
    "79fc68250b42e6034d6a57677bb6c4559835f47915b0760abe66336f644141e737bf2945464335e936587c36b1257b08",
    "5265bd4e66626cd93095116429501f227480d5467b4d35224df831acfa3a66d08a7eb7798ac120dff9c592c2751e063f",
    "a459aaf3ab8e38b21281e893d06682a651bd10c724c85cd36f855f53ac7efac1fe0eff14fca0e9823a2a824a44254178",
    "2432000000076010899cf9d6e9f2f33207e2fd3218e57134737fa9ccec9f03be5765bc79d867b51f6a24d74bee17f892",
    "f5dbf2045d1128811ba903584125d2e2e0f662e0560a886db60edb279d1d6a33c382a7a262be0162bcf1f030389dc952",
    "6e149f7caac7e6a966388d31c95750090de0ffa18d9ead6823bdc44cbc507b9b4b70ab76930b714c499ec8e9e01d305c",
    "8fe10d91cdcac6b5896488aa3ee3475cd96883e2c254badf36a201b39119d0339e101d426fabb46635dcc4dba1fdfea2",
    "aeeaf4c27d7713a78b86b7ea80170f4f13702e6cfd9c1d18ea416c462de46373fa298c471691c2bd522747d0e5e976c5",
    "bd7e9dc2972c1b8993d750eebf3b5d618a5bbec3d12aacf6c413934b027ff64a19994de48343f1378d06f7fdd51cdec4",
    "110f8e7cb05fca20714b2fa264673d306de58cbfb23d08ed9036376519a6cf57a2d1b4f9e1e3e6e42e06c55811ec1c28",
    "2fd733a87cea530850fd619938f5f53d6a01a337a2babc682d714b190362046380e02ee274e3459b4e8a00308d31e8f1",
    "77803b2871a7a2835f06c56b17eee883168f334360df6ea3a3382ec31bbfd65b477b9ee7f3760717c5c2fe74f63ff8e4",
    "53e9a861fcaeb2cb9223d8ab6d1269826df8cf535f6b9f947e186f0a7ab032a319c560e88d71afacf13daa1d508b9193",
    "e67dfc300f4c2597bdcaf7da2bd3e917a5db357f1e22594099e93e99fae8d57d7c658d2cff7e95082680a8fb880b2a8c",
    "42f3d47f56d475ba434ab8111a13f3f9726444a386e970544eac50574a2556e2ce9738cf50e6374abb54a7fc9abe6096",
    "564247312bd6a83ee6c6c31a6c43f000b9bdb5e08b4c502bec8b3e85109af3db9dcacc106b3c244fb4ed5ed44fbb8e6b",
    "5455f876889e9681e50ba356612979e6d4bb8b232ee31e2aef5c73b61e1a333b7f8b7ec8481f9cf41047d05b988b4d89",
    "de6abe9362570dad5deb41d6f704264b06c160f885f782bb08a5f2b794bcac89ab735a795118f5f925ffa21d5ba9f9a3",
    "587da651a88a1318d14bb70357522aec48ff4f053f8246bbd898805cdf577bb3e6e93358ba27f995a12b6211b6ce4773",
    "df46c1d4e895c1c9b9e9d5480a753fc75a4b38906df196b4a0d5f80fb9c84241aa917df3c031e8a5426e2814a538c2d9",
    "15d145aef513d49d4e0dd9fe5ee2bd762c27c56599f3530c439591d5a7728c6d2e8ae9cfe42fe562efe5d0e0f44834db",
    "1d1140218aaf8535e06ac08b6b070726a0f15d03ec00f509d549c1e8b46a13d8f2a17072eccdd88b9cf0b5ff41447bcb",
    "d975d4127b55f5b19aedaed090e9bed71c9a15b904650354485a17c99001ad173727b128bc7262db3f8b616b10d33ad1",
    "17c4d268697c0e26053f65b8873112358f6bdcf61fc0a73d95d0872f0cbd40d8d23ca353d095fa1dcdcfafa918417efe",
    "51ce0b666d039d75bce0c27149615696a0622557bf35439f83f19abea007b5cf8d772b02964603d1fa6147a592d220da",
    "9d251b0e06415cd115a9560ded532c18888e288328c5127e28a8ed613ca5bd598e369487c772758c68c308d82235b778",
    "5d3e0cda55de86299125a56634287ee9a25ffd5784a8f0375b720d2b343c0af27d9276101d52bcb3c1beb1fd80b8c165",
    "6cfcae39005eca840f3a3414ec4b4e5b909ef21f8d81348f4f6a93385c4fb11b293618c5f52a9a8514e35ce059ddd737",
    "e09efcfe8812"
);

/// The four `packet` inputs of §10 g3 (86, 86, 86 and 100 bytes).
pub const VECTOR_PACKET_A2B_0_HEX: &str = "040042575d5c8a93833255e09f04054a4f6246d36ed163c1c7f80c1fc9a58a0e912d0000000000000000faf4d051abc5464113553500f2659c71986c5fdb01f61a898cebf45478c279a7f8f02f3c6d25394e70d2b1d7";
pub const VECTOR_PACKET_A2B_1_HEX: &str = "040042575d5c8a93833255e09f04054a4f6246d36ed163c1c7f80c1fc9a58a0e912d000000000000000111766185c27cab1e027c2fd2ed8a36c6d90893ddc1aabdcc9b9d327c74846797033322b6642681009a12700a";
pub const VECTOR_PACKET_A2B_3_HEX: &str = "040042575d5c8a93833255e09f04054a4f6246d36ed163c1c7f80c1fc9a58a0e912d00000000000000030c646d3a2f1f294fddc41611cee2aa56794d9865253e56206f389173556413e0ce216fdd4f6f1b2670b535ac";
pub const VECTOR_PACKET_A2B_2_CACHED_HEX: &str = "040242575d5c8a93833255e09f04054a4f6246d36ed163c1c7f80c1fc9a58a0e912d00000000000000026330cbba54a537a97a799921a3ddb3b84f0438939b7565b9b47af552a65ce08d6789fb47c4d828093f36c241dbd13078f87a179f2084e3bd8d03";

// ---------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------

/// Decodes a hex string. Panics on malformed input, which is fine: every caller passes a
/// constant.
pub fn hex_to_bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "hex length must be even");
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = nibble(bytes[i]);
        let lo = nibble(bytes[i + 1]);
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("not a hex digit: {}", byte as char),
    }
}

/// The variant name of a rejected input, payload stripped: `TooShort { actual: 3 }` becomes
/// `TooShort`. One bucket per rejection path instead of one per byte value.
pub fn variant_label(debug: &str) -> String {
    let end = debug.find([' ', '{', '(']).unwrap_or(debug.len());
    debug[..end].to_string()
}

/// B's identity of the published vectors.
pub fn responder_identity() -> Identity {
    Identity::from_seed(&RESPONDER_IDENTITY_SEED)
}

/// The signed prekey secret the published initial message was addressed to.
pub fn responder_signed_prekey() -> X25519SecretKey {
    X25519SecretKey::from([SIGNED_PREKEY_SECRET_BYTE; X25519_KEY_BYTES])
}

/// B's §7 session, rebuilt from the published vector the way a real responder reaches it:
/// through §5's `accept_initial`. `SessionSecrets` has no public constructor, so this is the
/// only honest way to obtain the state the published packets were sealed against.
///
/// Deterministic: `for_responder` draws no entropy, so rebuilding it per input reproduces the
/// exact starting point of the conversation.
pub fn vector_session() -> SessionState {
    let message = hex_to_bytes(VECTOR_INITIAL_MESSAGE_HEX);
    let identity = responder_identity();
    let signed_prekey = responder_signed_prekey();
    let accepted = accept_initial(&identity, SIGNED_PREKEY_ID, &signed_prekey, None, &message)
        .expect("the published initial message must be accepted by the published prekey");
    SessionState::for_responder(&accepted.into_session(), &signed_prekey)
        .expect("the responder session must build from the accepted handshake")
}

/// The receiving v3 node, rebuilt per input.
///
/// It is deliberately *not* shared: `open_realtime` records a sequence in a replay window, so a
/// long-lived node would make one input's outcome depend on every earlier input. A target body
/// has to be a function of its bytes alone or a finding cannot be replayed.
fn chrono_node() -> ChronoMeshNode {
    let seed = MasterSeed::from_bytes(CHRONO_SEED).expect("a fixed 32-byte seed is always valid");
    ChronoMeshNode::new(
        &seed,
        CHRONO_CONTEXT,
        CHRONO_NODE_ID,
        1,
        CHRONO_MAX_DRIFT_MS,
    )
}

/// Seals one wire-v3 packet exactly as an application would, for the seed generator.
///
/// `boot_epoch` becomes the sender's epoch, so a seed can carry the peer's current epoch or
/// an older one and reach the `{E, E+1}` acceptance rule of the live path.
pub fn chrono_seed_packet(plaintext: &[u8], timestamp_ms: u64, boot_epoch: u64) -> Vec<u8> {
    let seed = MasterSeed::from_bytes(CHRONO_SEED).expect("a fixed 32-byte seed is always valid");
    let sender = ChronoMeshNode::new(
        &seed,
        CHRONO_CONTEXT,
        CHRONO_SENDER_NODE_ID,
        boot_epoch,
        CHRONO_MAX_DRIFT_MS,
    );
    sender
        .seal_realtime(plaintext, b"", timestamp_ms)
        .expect("sealing under a fixed in-memory key cannot fail")
        .to_bytes()
}

// ---------------------------------------------------------------------------------------
// 1. `pq::handshake::InitialMessage::from_bytes` — 2454/2458 bytes straight off the network
// ---------------------------------------------------------------------------------------

/// §5.2 initial message parsing.
pub fn initial_message(data: &[u8]) -> String {
    match InitialMessage::from_bytes(data) {
        Ok(message) => {
            // §5.2.1: the layout is order-normative and the totals are fixed, so a parsed
            // message has exactly one encoding and it is the one it was parsed from.
            assert_eq!(
                message.to_bytes(),
                data,
                "a parsed §5.2.1 initial message does not re-encode to its own input"
            );
            "ok".to_string()
        }
        Err(error) => variant_label(&format!("{error:?}")),
    }
}

// ---------------------------------------------------------------------------------------
// 2. `pq::ratchet::Header::from_bytes` — the 42-byte header every inbound packet starts with
// ---------------------------------------------------------------------------------------

/// §4 header parsing.
pub fn ratchet_header(data: &[u8]) -> String {
    match Header::from_bytes(data) {
        Ok(header) => {
            let encoded = header.to_bytes();
            // §4 fixes the header at 42 bytes: parsing consumes exactly the prefix it read and
            // the re-encoding must be byte-identical.
            assert_eq!(
                &encoded[..],
                &data[..HEADER_BYTES],
                "a parsed §4 header does not re-encode to its own input bytes"
            );
            assert_eq!(
                Header::from_bytes(&encoded).expect("a re-encoded header must parse"),
                header,
                "re-parsing a re-encoded §4 header changed it"
            );
            "ok".to_string()
        }
        Err(error) => variant_label(&format!("{error:?}")),
    }
}

// ---------------------------------------------------------------------------------------
// 3. `pq::prekey::PreKeyBundle::from_bytes` — the published bundle, 1349/1385 bytes
// ---------------------------------------------------------------------------------------

/// §3 prekey bundle parsing, including the signature check that runs inside it.
pub fn prekey_bundle(data: &[u8]) -> String {
    match PreKeyBundle::from_bytes(data) {
        Ok(bundle) => {
            assert_eq!(
                bundle.to_bytes(),
                data,
                "a parsed §3 prekey bundle does not re-encode to its own input"
            );
            "ok".to_string()
        }
        Err(error) => variant_label(&format!("{error:?}")),
    }
}

// ---------------------------------------------------------------------------------------
// 4. `pq::state::SessionState::import_sealed` — the sealed state blob
// ---------------------------------------------------------------------------------------

/// §7 sealed state import: length bounds first, then magic, version, epoch and AEAD.
pub fn sealed_state(data: &[u8]) -> String {
    match SessionState::import_sealed(data, &WRAP_KEY, MIN_STATE_EPOCH) {
        Ok((state, epoch)) => {
            assert!(
                epoch > MIN_STATE_EPOCH,
                "§7 accepted a state at or below its rollback floor"
            );
            // §7: an accepted state must be sealable again, and the re-sealed blob at a higher
            // epoch must import above the floor the old one returned.
            let resealed = state
                .export_sealed(&WRAP_KEY, epoch + 1)
                .expect("re-sealing an accepted §7 state must not fail");
            SessionState::import_sealed(&resealed, &WRAP_KEY, epoch)
                .expect("a re-sealed §7 state must import above its own epoch");
            "ok".to_string()
        }
        Err(error) => variant_label(&format!("{error:?}")),
    }
}

// ---------------------------------------------------------------------------------------
// 5. `pq::packet::open` against the published vector session — parse, derive, authenticate
// ---------------------------------------------------------------------------------------

/// §4 packet open against a session rebuilt from the published vectors.
///
/// Both AADs a peer can realistically use are tried: the empty one and the one the published
/// "from cache" vector carries, so a seed for either shape is accepted.
pub fn packet_open(data: &[u8]) -> String {
    let mut last = String::from("rejected");
    for user_aad in [&[][..], VECTOR_USER_AAD] {
        let mut session = vector_session();
        match pq_open(&mut session, data, user_aad) {
            Ok(_plaintext) => {
                // §4: `n` never repeats, so the same packet presented twice must be refused.
                // §7.1: the refusal must be a commit-level replay, not a re-derivation.
                assert!(
                    pq_open(&mut session, data, user_aad).is_err(),
                    "a replayed §4 packet opened twice against the same session"
                );
                return "ok".to_string();
            }
            Err(error) => last = variant_label(&format!("{error:?}")),
        }
    }
    last
}

// ---------------------------------------------------------------------------------------
// 6. `Packet::from_bytes` / `Packet::from_base64` — the legacy v1/v2/v3 inbound codec
// ---------------------------------------------------------------------------------------

/// The legacy packet codec, both entry points into it.
pub fn legacy_packet(data: &[u8]) -> String {
    let packet = match Packet::from_bytes(data) {
        Ok(packet) => {
            // The v1/v2/v3 layouts are fixed-width headers plus "the rest", so a parsed packet
            // has exactly one encoding.
            assert_eq!(
                packet.to_bytes(),
                data,
                "a parsed legacy Packet does not re-encode to its own input"
            );
            packet
        }
        Err(error) => {
            // The base64 entry point is the other way untrusted text reaches the same parser.
            if let Ok(text) = core::str::from_utf8(data)
                && let Ok(decoded) = Packet::from_base64(text)
            {
                assert_eq!(
                    decoded.to_base64(),
                    text,
                    "a base64 packet accepted by from_base64 does not re-encode to its input"
                );
            }
            return variant_label(&format!("{error:?}"));
        }
    };
    Packet::from_base64(&packet.to_base64())
        .expect("base64 of a packet this crate produced must parse back");
    "ok".to_string()
}

// ---------------------------------------------------------------------------------------
// 7. `ChronoMeshNode::{open_realtime, open_persisted_record}` — wire v3
// ---------------------------------------------------------------------------------------

/// Wire-v3 inbound: the live path (replay window, drift check, self-reflection rejection) and
/// the persisted-record path (no window, no drift, `node_id` allowed to be our own).
pub fn chrono_wire(data: &[u8]) -> String {
    let packet = match Packet::from_bytes(data) {
        Ok(packet) => packet,
        Err(error) => return variant_label(&format!("{error:?}")),
    };
    let node = chrono_node();

    if node.open_realtime(&packet, &[], CHRONO_NOW_MS).is_ok() {
        // The replay window is the only thing that makes a v3 sequence single-use on the live
        // path; presenting the same packet again must be refused, not decrypted again.
        assert!(
            node.open_realtime(&packet, &[], CHRONO_NOW_MS).is_err(),
            "a replayed wire-v3 packet opened twice on the live path"
        );
        // A packet the live path authenticated must also decrypt out of the log: the two paths
        // derive the same key, and `open_persisted_record` deliberately has no origin check.
        node.open_persisted_record(&packet, &[])
            .expect("a packet the live path accepted must also open from the log");
        return "ok".to_string();
    }

    match node.open_persisted_record(&packet, &[]) {
        Ok(_) => "ok:persisted-only".to_string(),
        Err(error) => variant_label(&format!("{error:?}")),
    }
}

// ---------------------------------------------------------------------------------------
// 8. `persistence::import_state_monotonic` — the snapshot frame
// ---------------------------------------------------------------------------------------

/// Snapshot import with the monotonic epoch rule.
pub fn snapshot_import(data: &[u8]) -> String {
    match CryptoNugget::import_state_monotonic(data, &WRAP_KEY, SNAPSHOT_CONTEXT, MIN_STATE_EPOCH) {
        Ok(mut nugget) => {
            // Anything this parser accepts must be a state a node can keep running with, so it
            // must also be exportable. A parser that accepts bytes the writer cannot reproduce
            // would lose the node's state on the next write.
            nugget
                .export_state(&WRAP_KEY)
                .expect("an accepted snapshot must be re-exportable");
            "ok".to_string()
        }
        Err(error) => variant_label(&format!("{error:?}")),
    }
}

// ---------------------------------------------------------------------------------------
// 9. `DualSlotContainer::from_bytes` — the container header outside the AEAD
// ---------------------------------------------------------------------------------------

/// Dual-slot container parsing plus the recovery rule built on top of it. The generation
/// prefixes sit outside the AEAD, so these bytes are the only thing a caller can act on without
/// a key.
pub fn dual_slot(data: &[u8]) -> String {
    match DualSlotContainer::from_bytes(data) {
        Ok(container) => {
            // A container is a byte envelope and its serializer is a plain re-framing, so
            // parsing and re-emitting must be lossless even for the truncated shapes the parser
            // is documented to salvage.
            let reencoded = container
                .to_bytes()
                .expect("re-encoding an in-memory container must not fail");
            assert_eq!(
                DualSlotContainer::from_bytes(&reencoded)
                    .expect("a re-encoded container must parse"),
                container,
                "a parsed dual-slot container changed when re-encoded and parsed again"
            );
            // Recovery is the caller's next step and must never panic on parsed input.
            let _ = container.recover_latest_valid(&WRAP_KEY);
            "ok".to_string()
        }
        Err(error) => variant_label(&format!("{error:?}")),
    }
}

// ---------------------------------------------------------------------------------------
// Registry used by the deterministic harness, so adding a target is a one-line change there
// and a one-line wrapper in `fuzz_targets/`.
// ---------------------------------------------------------------------------------------

/// One fuzz target: its name, its body, and the total lengths worth jumping to.
///
/// The lengths are the ones the format declares (`§5.2.1` totals, the 42-byte header, the two
/// bundle sizes). A mutation engine that only appends and flips bytes would spend its budget on
/// the length gate and never reach the parsing behind it, so the harness snaps inputs to these
/// lengths on purpose.
pub struct Target {
    pub name: &'static str,
    pub body: fn(&[u8]) -> String,
    pub interesting_lengths: &'static [usize],
}

/// Every target, in the priority order of the task that asked for them.
pub const TARGETS: &[Target] = &[
    Target {
        name: "initial_message",
        body: initial_message,
        interesting_lengths: &[0, 1, 2, 34, 2453, 2454, 2455, 2457, 2458, 2459, 4096],
    },
    Target {
        name: "ratchet_header",
        body: ratchet_header,
        interesting_lengths: &[0, 1, 41, 42, 43, 58, 86],
    },
    Target {
        name: "prekey_bundle",
        body: prekey_bundle,
        interesting_lengths: &[0, 1, 1348, 1349, 1350, 1384, 1385, 1386],
    },
    Target {
        name: "sealed_state",
        body: sealed_state,
        interesting_lengths: &[0, 1, 40, 41, 42, 60, 200],
    },
    Target {
        name: "packet_open",
        body: packet_open,
        interesting_lengths: &[0, 41, 42, 57, 58, 86, 100, 200],
    },
    Target {
        name: "legacy_packet",
        body: legacy_packet,
        interesting_lengths: &[0, 20, 21, 22, 29, 42, 58, 86, 100],
    },
    Target {
        name: "chrono_wire",
        body: chrono_wire,
        interesting_lengths: &[0, 41, 42, 57, 58, 86, 100],
    },
    Target {
        name: "snapshot_import",
        body: snapshot_import,
        interesting_lengths: &[0, 1, 5, 33, 200],
    },
    Target {
        name: "dual_slot",
        body: dual_slot,
        interesting_lengths: &[0, 3, 4, 15, 16, 40, 100],
    },
];
