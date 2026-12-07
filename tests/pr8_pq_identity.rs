//! T4 — identity and prekey layer (`docs/PROTOCOL.md` §3).
//!
//! The whole module is gated behind the default-on `pq` cargo feature, so this file is
//! gated too: `cargo test --no-default-features` must still build.
#![cfg(feature = "pq")]

use cripto_endevs_comunity::MasterSeed;
use cripto_endevs_comunity::pq::{
    ED25519_KEY_BYTES, ED25519_SIGNATURE_BYTES, Error, FINGERPRINT_BYTES, IDENTITY_SEED_BYTES,
    Identity, IdentitySeed, ML_KEM_768_CIPHERTEXT_BYTES, ML_KEM_768_ENCAPSULATION_KEY_BYTES,
    ML_KEM_768_SEED_BYTES, OneTimePreKeyStore, PRE_KEY_BUNDLE_BYTES, PRE_KEY_BUNDLE_WITH_OPK_BYTES,
    PreKeyBundle, SIGNED_PREKEY_SIGNING_INPUT_BYTES, SignedPreKey, X25519_KEY_BYTES,
    X25519SecretKey,
};

/// `spk_dh` starts right after `ik_dh ‖ ik_kem ‖ ik_sig` in the bundle encoding.
const SPK_DH_OFFSET: usize =
    X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES + ED25519_KEY_BYTES;
/// `spk_kem` starts right after `spk_dh`.
const SPK_KEM_OFFSET: usize = SPK_DH_OFFSET + X25519_KEY_BYTES;

fn fixed_identity() -> Identity {
    Identity::from_seed(&[7u8; IDENTITY_SEED_BYTES])
}

fn sample_bundle() -> PreKeyBundle {
    let identity = fixed_identity();
    let spk_dh = X25519SecretKey::from([2u8; X25519_KEY_BYTES]).public_bytes();
    let spk_kem = *identity.kem_encapsulation_key();
    let spk = SignedPreKey::sign(&identity, 9, spk_dh, spk_kem);
    let opk = Some((
        X25519SecretKey::from([3u8; X25519_KEY_BYTES]).public_bytes(),
        77u32,
    ));
    PreKeyBundle::new(&identity, &spk, opk).expect("a freshly signed bundle is valid")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn prekey_bundle_round_trips_byte_for_byte() {
    let bundle = sample_bundle();
    let encoded = bundle.to_bytes();

    assert_eq!(encoded.len(), PRE_KEY_BUNDLE_WITH_OPK_BYTES);
    let decoded = PreKeyBundle::from_bytes(&encoded).expect("bundle decodes");

    assert_eq!(decoded, bundle);
    assert_eq!(decoded.to_bytes(), encoded);
    assert_eq!(decoded.opk_id(), Some(77));
    assert_eq!(decoded.fingerprint(), bundle.fingerprint());
}

#[test]
fn prekey_bundle_without_opk_round_trips() {
    let identity = fixed_identity();
    let spk_dh = X25519SecretKey::from([2u8; X25519_KEY_BYTES]).public_bytes();
    let spk = SignedPreKey::sign(&identity, 1, spk_dh, *identity.kem_encapsulation_key());
    let bundle = PreKeyBundle::new(&identity, &spk, None).expect("bundle");

    let encoded = bundle.to_bytes();
    assert_eq!(encoded.len(), PRE_KEY_BUNDLE_BYTES);
    assert_eq!(
        encoded[PRE_KEY_BUNDLE_BYTES - 1],
        0,
        "opk flag byte must be 0"
    );
    assert_eq!(PreKeyBundle::from_bytes(&encoded).expect("decodes"), bundle);
    assert_eq!(bundle.opk_id(), None);
}

#[test]
fn tampered_spk_dh_fails_signature_verification() {
    let bundle = sample_bundle();
    assert_eq!(bundle.verify(), Ok(()));

    // The bundle's fields are private, so a tampered bundle can only exist as bytes: there
    // is no way to build one that skipped verification.
    let mut encoded = bundle.to_bytes();
    encoded[SPK_DH_OFFSET] ^= 0x01;
    assert_eq!(
        PreKeyBundle::from_bytes(&encoded),
        Err(Error::InvalidSignature),
        "the wire form must be rejected, not only an in-memory bundle"
    );
}

#[test]
fn tampered_spk_kem_fails_signature_verification() {
    let bundle = sample_bundle();
    let mut encoded = bundle.to_bytes();
    encoded[SPK_KEM_OFFSET] ^= 0x01;
    assert_eq!(
        PreKeyBundle::from_bytes(&encoded),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn every_truncation_is_rejected_without_panicking() {
    let encoded = sample_bundle().to_bytes();
    for len in 0..encoded.len() {
        match PreKeyBundle::from_bytes(&encoded[..len]) {
            Err(Error::InvalidBundleLength { actual }) => assert_eq!(actual, len),
            other => panic!("truncation to {len} bytes was not rejected: {other:?}"),
        }
    }
}

#[test]
fn trailing_bytes_are_rejected() {
    let mut encoded = sample_bundle().to_bytes();
    encoded.push(0);
    let total = encoded.len();
    assert_eq!(
        PreKeyBundle::from_bytes(&encoded),
        Err(Error::InvalidBundleLength { actual: total }),
        "trailing bytes after the bundle must be rejected, never silently ignored"
    );
}

#[test]
fn wrong_length_identity_input_is_rejected_with_typed_errors() {
    // Every strict prefix of every fixed-size input must fail with a typed error, never a
    // panic and never a silently truncated key.
    for len in 0..IDENTITY_SEED_BYTES {
        let bytes = vec![0x11u8; len];

        assert!(
            matches!(
                IdentitySeed::from_bytes(&bytes),
                Err(Error::InvalidLength { field: "identity seed", expected: IDENTITY_SEED_BYTES, actual }) if actual == len
            ),
            "identity seed of {len} bytes must be rejected"
        );
        // The three secret components have different lengths, so handing the same slice to
        // all three can never succeed.
        assert!(
            matches!(
                Identity::from_secret_bytes(&bytes, &bytes, &bytes),
                Err(Error::InvalidLength { .. })
            ),
            "secret components of {len} bytes must be rejected"
        );
    }

    for len in 0..X25519_KEY_BYTES {
        assert!(
            matches!(
                X25519SecretKey::from_bytes(&[0x11u8; 32][..len]),
                Err(Error::InvalidLength { field: "x25519 secret key", expected: X25519_KEY_BYTES, actual }) if actual == len
            ),
            "x25519 secret of {len} bytes must be rejected"
        );
    }

    // The `ml-kem seed` field is the 64-byte one, so check it explicitly against neighbours.
    let dh = [0x11u8; X25519_KEY_BYTES];
    let sig = [0x11u8; ED25519_KEY_BYTES];
    assert!(matches!(
        Identity::from_secret_bytes(&dh, &[0u8; ML_KEM_768_SEED_BYTES - 1], &sig),
        Err(Error::InvalidLength { field: "ml-kem seed", expected: ML_KEM_768_SEED_BYTES, actual }) if actual == ML_KEM_768_SEED_BYTES - 1
    ));
    assert!(Identity::from_secret_bytes(&dh, &[0u8; ML_KEM_768_SEED_BYTES], &sig).is_ok());
    assert!(X25519SecretKey::from_bytes(&dh).is_ok());
    assert!(IdentitySeed::from_bytes(&[0x11u8; IDENTITY_SEED_BYTES]).is_ok());
}

#[test]
fn non_canonical_ik_kem_is_rejected() {
    let mut encoded = sample_bundle().to_bytes();
    // 12-bit coefficients above q = 3329 do not round-trip, so this is not a canonical key.
    encoded[..ML_KEM_768_ENCAPSULATION_KEY_BYTES]
        .copy_from_slice(&[0xFFu8; ML_KEM_768_ENCAPSULATION_KEY_BYTES]);

    assert_eq!(
        PreKeyBundle::from_bytes(&encoded),
        Err(Error::InvalidEncapsulationKey)
    );
}

#[test]
fn non_canonical_spk_kem_is_rejected_by_the_owner_signed_bundle() {
    let identity = fixed_identity();
    let spk_dh = X25519SecretKey::from([2u8; X25519_KEY_BYTES]).public_bytes();
    let spk_kem = [0xFFu8; ML_KEM_768_ENCAPSULATION_KEY_BYTES];

    // The owner really signs these bytes, so a rejection is about the key and not about the
    // signature: §3.2 requires `spk_kem` to decode as a canonical ML-KEM-768 key too.
    let spk = SignedPreKey::sign(&identity, 9, spk_dh, spk_kem);
    assert_eq!(spk.verify(&identity.signing_public()), Ok(()));
    let bundle = PreKeyBundle::new(&identity, &spk, None).expect("the owner can publish it");
    let encoded = bundle.to_bytes();
    assert_eq!(
        &encoded[SPK_KEM_OFFSET..SPK_KEM_OFFSET + ML_KEM_768_ENCAPSULATION_KEY_BYTES],
        &spk_kem[..],
        "the signed non-canonical key is what goes on the wire"
    );

    assert_eq!(
        PreKeyBundle::from_bytes(&encoded),
        Err(Error::InvalidEncapsulationKey)
    );
}

#[test]
fn signed_prekey_signature_covers_spk_id_big_endian() {
    let identity = fixed_identity();
    let spk_dh = X25519SecretKey::from([2u8; X25519_KEY_BYTES]).public_bytes();
    let spk_kem = *identity.kem_encapsulation_key();
    // Chosen so that its big-endian and little-endian encodings differ byte for byte.
    let spk_id = 0x0102_0304u32;
    let spk = SignedPreKey::sign(&identity, spk_id, spk_dh, spk_kem);

    let message = |words: [u8; 4]| {
        let mut message = Vec::with_capacity(SIGNED_PREKEY_SIGNING_INPUT_BYTES);
        message.extend_from_slice(&words);
        message.extend_from_slice(&spk_dh);
        message.extend_from_slice(&spk_kem);
        message
    };
    let big_endian = message(spk_id.to_be_bytes());
    assert_eq!(big_endian.len(), SIGNED_PREKEY_SIGNING_INPUT_BYTES);
    assert_eq!(
        identity.verify(&big_endian, spk.signature()),
        Ok(()),
        "§3 signs spk_id || spk_dh || spk_kem with spk_id big-endian"
    );
    assert_eq!(
        identity.verify(&message(spk_id.to_le_bytes()), spk.signature()),
        Err(Error::InvalidSignature),
        "a little-endian spk_id is a different message, so the signature must not verify"
    );

    // The verified constructor reproduces exactly that prekey, and refuses the same swap.
    let rebuilt = SignedPreKey::verify_parts(
        &identity.signing_public(),
        spk_id,
        spk_dh,
        spk_kem,
        *spk.signature(),
    )
    .expect("a valid signature yields a verified prekey");
    assert_eq!(rebuilt, spk);
    assert_eq!(rebuilt.verify(&identity.signing_public()), Ok(()));

    let mut bad_signature = *spk.signature();
    bad_signature[0] ^= 0x01;
    assert_eq!(
        SignedPreKey::verify_parts(
            &identity.signing_public(),
            spk_id,
            spk_dh,
            spk_kem,
            bad_signature
        ),
        Err(Error::InvalidSignature),
        "a raw part-assembly path may only return a prekey whose signature verified"
    );
}

#[test]
fn only_verified_construction_yields_a_bundle_and_every_field_is_readable() {
    let identity = fixed_identity();
    let spk_dh = X25519SecretKey::from([2u8; X25519_KEY_BYTES]).public_bytes();
    let spk_kem = *identity.kem_encapsulation_key();
    let spk = SignedPreKey::sign(&identity, 9, spk_dh, spk_kem);
    let opk_key = X25519SecretKey::from([3u8; X25519_KEY_BYTES]).public_bytes();

    // `new` signs, `from_bytes` verifies; those are the only two public ways to get here.
    let bundle = PreKeyBundle::new(&identity, &spk, Some((opk_key, 77))).expect("signed bundle");
    let decoded = PreKeyBundle::from_bytes(&bundle.to_bytes()).expect("verified parse");

    for bundle in [&bundle, &decoded] {
        // Every field a later handshake needs is readable, without exposing mutability.
        assert_eq!(bundle.ik_dh(), &identity.dh_public());
        assert_eq!(bundle.ik_kem(), identity.kem_encapsulation_key());
        assert_eq!(bundle.ik_sig(), &identity.signing_public());
        assert_eq!(bundle.spk_dh(), &spk_dh);
        assert_eq!(bundle.spk_kem(), &spk_kem);
        assert_eq!(bundle.spk_id(), 9);
        assert_eq!(bundle.spk_sig(), spk.signature());
        assert_eq!(bundle.opk(), Some((opk_key, 77)));
        assert_eq!(bundle.opk_id(), Some(77));
        assert_eq!(bundle.opk_public_key(), Some(opk_key));
        assert_eq!(bundle.fingerprint(), identity.fingerprint());
        assert_eq!(bundle.verify(), Ok(()));
        assert_eq!(bundle.spk(), spk);
    }

    // A tampered bundle cannot become a bundle: the parser refuses it instead.
    let spk_id_offset = SPK_KEM_OFFSET + ML_KEM_768_ENCAPSULATION_KEY_BYTES;
    let spk_sig_offset = spk_id_offset + 4;
    for (offset, described) in [
        (SPK_DH_OFFSET, "spk_dh"),
        (SPK_KEM_OFFSET, "spk_kem"),
        (spk_id_offset, "spk_id"),
        (spk_sig_offset, "spk_sig"),
    ] {
        let mut tampered = bundle.to_bytes();
        tampered[offset] ^= 0x01;
        assert_eq!(
            PreKeyBundle::from_bytes(&tampered),
            Err(Error::InvalidSignature),
            "a tampered {described} must not parse"
        );
    }
}

#[test]
fn one_time_prekey_is_consumed_exactly_once() {
    let mut store = OneTimePreKeyStore::new();
    let public = store
        .generate(42)
        .expect("opk generated from the OS entropy source");
    assert_eq!(store.public_key(42), Some(public));

    let secret = store.take(42).expect("first take succeeds");
    assert_eq!(secret.public_bytes(), public);

    assert_eq!(
        store.take(42).unwrap_err(),
        Error::OneTimePreKeyAlreadyUsed(42)
    );
    assert_eq!(store.public_key(42), None);
    assert!(store.is_consumed(42));
    assert!(store.is_empty());
}

#[test]
fn one_time_prekey_store_rejects_unknown_and_duplicate_ids() {
    let mut store = OneTimePreKeyStore::new();

    assert_eq!(store.take(5).unwrap_err(), Error::OneTimePreKeyNotFound(5));

    let secret = [9u8; X25519_KEY_BYTES];
    store.insert(5, &secret).expect("insert");
    assert_eq!(
        store.insert(5, &secret).unwrap_err(),
        Error::DuplicateOneTimePreKeyId(5)
    );

    assert_eq!(store.take(5).expect("take").to_bytes(), secret);
    assert_eq!(
        store.insert(5, &secret).unwrap_err(),
        Error::OneTimePreKeyAlreadyUsed(5),
        "a consumed id must never be re-armed"
    );
}

#[test]
fn fingerprint_is_stable_for_fixed_seed_material() {
    let a = Identity::from_seed(&[5u8; IDENTITY_SEED_BYTES]);
    let b = Identity::from_seed(&[5u8; IDENTITY_SEED_BYTES]);

    assert_eq!(a.fingerprint(), b.fingerprint());
    assert_eq!(a.public_keys().fingerprint(), a.fingerprint());
    assert_eq!(a.fingerprint().len(), FINGERPRINT_BYTES);
}

#[test]
fn fingerprint_differs_between_identities() {
    let a = Identity::from_seed(&[5u8; IDENTITY_SEED_BYTES]);
    let b = Identity::from_seed(&[6u8; IDENTITY_SEED_BYTES]);
    assert_ne!(a.fingerprint(), b.fingerprint());

    let generated = Identity::generate().expect("entropy from the OS source");
    assert_ne!(generated.fingerprint(), a.fingerprint());
}

#[test]
fn identity_secret_seed_round_trips() {
    let identity = fixed_identity();
    let seed = identity.secret_seed();

    let from_seed = Identity::from_seed(seed.as_bytes());
    assert_eq!(from_seed.fingerprint(), identity.fingerprint());

    let (dh, rest) = seed.as_bytes().split_at(X25519_KEY_BYTES);
    let (kem, sig) = rest.split_at(ML_KEM_768_SEED_BYTES);
    let imported = Identity::from_secret_bytes(dh, kem, sig).expect("components import");
    assert_eq!(imported.fingerprint(), identity.fingerprint());
}

#[test]
fn debug_output_never_contains_secret_bytes() {
    let seed = [0x5Au8; IDENTITY_SEED_BYTES];
    let identity = Identity::from_seed(&seed);
    let text = format!("{identity:?}");

    assert!(
        text.contains("redacted"),
        "identity Debug must redact: {text}"
    );
    let probe: Vec<String> = seed.iter().take(8).map(u8::to_string).collect();
    assert!(
        !text.contains(&probe.join(", ")),
        "identity Debug leaked seed bytes: {text}"
    );
    assert!(
        !text.contains(&hex(&seed)),
        "identity Debug leaked seed hex: {text}"
    );

    let secret = X25519SecretKey::from([0x5Au8; X25519_KEY_BYTES]);
    let text = format!("{secret:?}");
    assert!(
        text.contains("redacted"),
        "x25519 Debug must redact: {text}"
    );
    assert!(!text.contains(&hex(&[0x5Au8; X25519_KEY_BYTES])));

    let text = format!("{:?}", identity.secret_seed());
    assert!(text.contains("redacted"), "seed Debug must redact: {text}");
    assert!(!text.contains(&hex(&seed)));

    let mut store = OneTimePreKeyStore::new();
    store
        .insert(1, &[0x5Au8; X25519_KEY_BYTES])
        .expect("insert");
    let text = format!("{store:?}");
    assert!(text.contains("redacted"), "store Debug must redact: {text}");
    assert!(!text.contains(&hex(&[0x5Au8; X25519_KEY_BYTES])));
}

#[test]
fn key_sizes_match_the_protocol() {
    assert_eq!(X25519_KEY_BYTES, 32);
    assert_eq!(ED25519_KEY_BYTES, 32);
    assert_eq!(ED25519_SIGNATURE_BYTES, 64);
    assert_eq!(ML_KEM_768_SEED_BYTES, 64);
    assert_eq!(ML_KEM_768_ENCAPSULATION_KEY_BYTES, 1184);
    assert_eq!(ML_KEM_768_CIPHERTEXT_BYTES, 1088);
    assert_eq!(IDENTITY_SEED_BYTES, 128);
    assert_eq!(SIGNED_PREKEY_SIGNING_INPUT_BYTES, 1220);
    assert_eq!(PRE_KEY_BUNDLE_BYTES, 2533);
    assert_eq!(PRE_KEY_BUNDLE_WITH_OPK_BYTES, 2569);

    let identity = fixed_identity();
    assert_eq!(identity.kem_encapsulation_key().len(), 1184);
    assert_eq!(identity.dh_public().len(), 32);
    assert_eq!(identity.signing_public().len(), 32);
}

#[test]
fn existing_api_is_unaffected_by_the_pq_feature() {
    let seed = MasterSeed::generate();
    let token = seed.export_for_transfer();
    let restored = MasterSeed::from_transfer_token(&token).expect("token round-trip");

    assert_eq!(restored.export_for_transfer(), token);
    assert_eq!(seed.derive_wrap_key(b"storage").len(), 32);
    assert_ne!(seed.derive_wrap_key(b"a"), seed.derive_wrap_key(b"b"));
}
