//! What a caller of the crate can and cannot do with a key.

use std::convert::TryFrom;
use std::marker::PhantomData;

use ed448_rust::{Ed448Error, PrivateKey, PublicKey, SIG_LENGTH};
use num_bigint::BigInt;

struct Conversions<T>(PhantomData<T>);

trait FromNoInteger {
    fn takes_an_integer(&self) -> bool {
        false
    }
}

impl<T> FromNoInteger for Conversions<T> {}

/// Taken before the trait's method, but there only for a `T` made from a
/// `BigInt`.
impl<T: From<BigInt>> Conversions<T> {
    fn takes_an_integer(&self) -> bool {
        true
    }
}

/// A key comes from its bytes, never from a bare scalar.
#[test]
fn no_key_is_made_from_an_integer() {
    assert!(
        Conversions(PhantomData::<BigInt>).takes_an_integer(),
        "setup: the check sees a conversion"
    );
    assert!(
        !Conversions(PhantomData::<PublicKey>).takes_an_integer(),
        "a public key is made from an integer"
    );
    assert!(
        !Conversions(PhantomData::<PrivateKey>).takes_an_integer(),
        "a private key is made from an integer"
    );
}

/// Seeds with the public keys earlier releases derive from them.
#[test]
fn fixed_seeds_keep_their_public_keys() {
    let counting: [u8; 57] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    for (name, seed, expected) in [
        (
            "zeros",
            [0x00; 57],
            "5b3afe03878a49b28232d4f1a442aebde109f807acef7dfd9a7f65b9\
             62fe52d6547312cacecff04337508f9d2529a8f1669169b21c32c48000",
        ),
        (
            "ones",
            [0xff; 57],
            "b9a5f530a156f166413bf82aeb0137c42376011583fe53f12ed15303\
             00248e808369d2d0672fd7a25cfb5c0fe1220b508248bb226e7e26dc80",
        ),
        (
            "counting",
            counting,
            "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66\
             b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
        ),
    ] {
        let public = PublicKey::from(&PrivateKey::from(seed)).as_byte();
        assert_eq!(
            hex::encode(public),
            expected,
            "another public key for the seed of {name}"
        );
    }
}

type Sign = fn(&PrivateKey, &[u8], Option<&[u8]>) -> ed448_rust::Result<[u8; SIG_LENGTH]>;

#[test]
fn a_context_takes_255_bytes_and_none_is_empty() {
    let key = PrivateKey::from([0x42; 57]);
    let context: [u8; 256] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let ways: [(&str, Sign); 2] = [("sign", PrivateKey::sign), ("sign_ph", PrivateKey::sign_ph)];
    for (name, sign) in ways {
        assert_eq!(
            sign(&key, b"message", Some(&context[..255])).err(),
            None,
            "{name}: a context of 255 bytes is refused"
        );
        assert_eq!(
            sign(&key, b"message", Some(&context)).unwrap_err(),
            Ed448Error::ContextTooLong,
            "{name}: a context of 256 bytes"
        );
        assert_eq!(
            sign(&key, b"message", None).unwrap()[..],
            sign(&key, b"message", Some(b"")).unwrap()[..],
            "{name}: no context is not the empty one"
        );
    }
}
