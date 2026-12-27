//! The signer gives the bytes the big-integer signer before it gave.

use core::convert::TryFrom;

use ed448_goldilocks_plus::{Scalar, ScalarBytes, WideScalarBytes};
use num_bigint::{BigInt, Sign};
use sha3::{
    digest::{ExtendableOutput, Update},
    Shake256,
};

use crate::{
    init_sig, point::Point, shake256, PreHash, PrivateKey, PublicKey, KEY_LENGTH, SIG_LENGTH,
};

/// The signer this crate had before: RFC 8032, 5.2.5 and 5.2.6, on big
/// integers.
struct Reference {
    scalar: BigInt,
    prefix: Vec<u8>,
    public: [u8; KEY_LENGTH],
}

impl Reference {
    fn new(seed: &[u8; KEY_LENGTH]) -> Self {
        let mut scalar = varied(seed, SIG_LENGTH);
        let prefix = scalar.split_off(KEY_LENGTH);
        scalar[0] &= 0b1111_1100;
        scalar[55] |= 0b1000_0000;
        scalar[56] = 0;
        let scalar = BigInt::from_bytes_le(Sign::Plus, &scalar);
        let public = (Point::default() * scalar.clone()).encode();
        Self {
            scalar,
            prefix,
            public,
        }
    }

    fn sign(&self, msg: &[u8], ctx: Option<&[u8]>, pre_hash: PreHash) -> Vec<u8> {
        let (ctx, msg) = init_sig(ctx, pre_hash, msg).unwrap();
        let r = shake256(vec![&self.prefix, &msg], &ctx, pre_hash);
        let r = BigInt::from_bytes_le(Sign::Plus, &r) % Point::l();
        let R = (Point::default() * r.clone()).encode();
        let h = shake256(vec![&R, &self.public, &msg], &ctx, pre_hash);
        let h = BigInt::from_bytes_le(Sign::Plus, &h) % Point::l();
        let S = encoded(&((r + h * &self.scalar) % Point::l()));
        [&R[..], &S].concat()
    }
}

/// `n` as the 57 little-endian bytes of a scalar.
fn encoded(n: &BigInt) -> Vec<u8> {
    let mut bytes = n.to_bytes_le().1;
    bytes.resize(KEY_LENGTH, 0);
    bytes
}

/// `len` bytes of SHAKE256 of `label`.
fn varied(label: &[u8], len: usize) -> Vec<u8> {
    Shake256::default()
        .chain(label)
        .finalize_boxed(len)
        .into_vec()
}

fn assert_same(seed: [u8; KEY_LENGTH], msg: &[u8], ctx: Option<&[u8]>, what: &str) {
    let (reference, key) = (Reference::new(&seed), PrivateKey::from(seed));
    let public = PublicKey::from(&key);
    assert_eq!(
        public.as_byte(),
        reference.public,
        "another public key: {what}"
    );
    let signature = key.sign(msg, ctx).unwrap();
    assert_eq!(
        signature[..],
        reference.sign(msg, ctx, PreHash::False),
        "another signature: {what}"
    );
    public.verify(msg, &signature, ctx).unwrap();
    let signature = key.sign_ph(msg, ctx).unwrap();
    assert_eq!(
        signature[..],
        reference.sign(msg, ctx, PreHash::True),
        "another pre-hashed signature: {what}"
    );
    public.verify_ph(msg, &signature, ctx).unwrap();
}

#[test]
fn edge_seeds_sign_as_before() {
    for byte in [0x00, 0x01, 0x03, 0x55, 0x7f, 0x80, 0xaa, 0xfe, 0xff] {
        assert_same(
            [byte; KEY_LENGTH],
            b"message",
            None,
            &format!("seed of {byte:#04x}"),
        );
    }
    for at in [0, 55, 56] {
        let mut seed = [0; KEY_LENGTH];
        seed[at] = 1;
        assert_same(seed, b"message", None, &format!("seed with byte {at} set"));
    }
}

#[test]
fn every_context_length_signs_as_before() {
    let context = varied(b"context", 255);
    for len in 0..=context.len() {
        let mut seed = [0x5a; KEY_LENGTH];
        seed[0] = u8::try_from(len).unwrap();
        assert_same(
            seed,
            b"message",
            Some(&context[..len]),
            &format!("context of {len} bytes"),
        );
    }
}

/// SHAKE256 takes 136 bytes a block; the context and the key's prefix or
/// the encoded points go in before the message.
#[test]
fn messages_of_many_blocks_sign_as_before() {
    let message = varied(b"message", 70_000);
    for len in [
        0, 1, 11, 12, 68, 69, 70, 135, 136, 137, 271, 272, 273, 1_000, 4_096, 70_000,
    ] {
        assert_same(
            [0xc3; KEY_LENGTH],
            &message[..len],
            Some(b"context"),
            &format!("message of {len} bytes"),
        );
    }
}

/// Where a reduction can go wrong by one group order, against values worked
/// out apart from this crate, and against the big integers.
#[test]
fn scalars_reduce_at_the_edges_of_the_group_order() {
    let order = "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c\
                 ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f00";
    let below = "f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c\
                 ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f00";
    let full_448 = "33ec9e52b5f51c72abc2e9c835f64c7abf25a744d992c4ee5870d70c\
                    0200000000000000000000000000000000000000000000000000000000";
    let full_896 = "5f9b9b04579253e3d995b1c14b2cf37a5918ea8823de660d38d8e45e\
                    72cf17ae447cc4a34bc19c1aaf70d0e4b7bc522029b723f839a9023400";
    let full_912 = "81dee731a93f88112e1dad8707160f80293ea637fb19e320c5b624bb\
                    85c972cf17ae447cc4a34bc19c1aaf70d0e4b7bc522029b723f8392900";
    let zero = "00".repeat(KEY_LENGTH);
    let unit = format!("01{}", "00".repeat(KEY_LENGTH - 1));
    let one = BigInt::from(1);
    let ones = |bits: usize| (BigInt::from(1) << bits) - 1;
    assert_eq!(encoded(Point::l()), hex::decode(order).unwrap());
    for (name, value, expected) in [
        ("0", BigInt::from(0), zero.as_str()),
        ("l-1", Point::l() - &one, below),
        ("l", Point::l().clone(), zero.as_str()),
        ("l+1", Point::l() + &one, unit.as_str()),
        ("2^448-1", ones(448), full_448),
        ("2^896-1", ones(896), full_896),
        ("2^912-1, all bytes 0xff", ones(912), full_912),
    ] {
        let expected = hex::decode(expected).unwrap();
        assert_eq!(
            encoded(&(&value % Point::l())),
            expected,
            "reference reduction of {name}"
        );
        let mut bytes = value.to_bytes_le().1;
        bytes.resize(SIG_LENGTH, 0);
        let wide = Scalar::from_bytes_mod_order_wide(WideScalarBytes::from_slice(&bytes));
        assert_eq!(
            wide.to_bytes_rfc_8032()[..],
            expected,
            "wide reduction of {name}"
        );
        if value <= ones(448) {
            let narrow = Scalar::from_bytes_mod_order(ScalarBytes::from_slice(&bytes[..57]));
            assert_eq!(
                narrow.to_bytes_rfc_8032()[..],
                expected,
                "reduction of {name}"
            );
        }
    }
}
