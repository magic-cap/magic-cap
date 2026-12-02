#![allow(warnings)]

use crate::ImmutableReadCap;
use crate::err::MagicCapError;
use crate::vec_to_array;
use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::VerifyingKey;
use mainline::Dht;
use mainline::MutableItem;
use mainline::SigningKey;
use std::fmt::{Display, Formatter};

use tracing::debug;


//
// notes:
//
// tahoe does mutables roughly like this (high level):
// - priv+pub keypair (RSA though gross)
// - writekey: tagged-hash of privkey (encrypted by privkey)
// - readkey: tagged-hash of writekey (for symmetric AES)
// - storage-index: tagged-hash of read-key (for locating data)
//
// Mutable Write Cap: master secret + fingerprint
// Mutable Read Cap: read-key + fingerprint
// Mutable Verify Cap: storage-index + fingerprint
//
// fingerprint is a tagged-hash of the pubkey
// the actual privkey isn't in the NURL seems to be stored somewhere on server? (where? why?)
//  -> probably because "rsa privkey is too big for url" I suspect
//
// - we can't store more than ~1000 bytes in a DHT mutable (nodes "MAY" reject these)
// - ...so we can't store big keys, like RSA or anything post-quantuum
// - we CAN do some symmetric crypto with AES, and put the AES keys in the Cap though
// - it's likely we need TWO (or three?) separately encrypted pieces in the mutable:
//   - an Immutable Read Cap for the latest version of the data (aes key1)
//   - an Immutable Verify Cap derived from above (aes key0)
//   - an Immutable Read Cap for the signing key (aes key2)
//
// then:
// - an Immutable Write Cap is "aes key2" + DHT signing key
// - an Immutable Read Cap is "aes key1" + DHT public key
// - and Immutable Verify Cap is "aes key0" + DHT public key
//
// Likely we can derive everything from "aes key2" as Tahoe does, basically:
//
// - create a DHT signing key
// - create a random AES key ("key2") ("master symmetric key")
// - aes key1 is tagged-hash of "key2"
// - aes key0 is tagged-hash of "key1"
//
// Therefore if you know a "higher numbered" key you can derive the lower-number ones.
// (This is good: Write Cap can derive Read Cap which can in turn derive Verify Cap)
//
// Q: do we need signatures?? That is, separate from what Mainline does?
// A: probably? especially "if post-quantuum" since those keys are huge.
//
// Amount of data put into DHT is:
// - Read Cap of latest version, encrypted with aes-key1
// - Verify Cap of latest version, encrypted with aes-key0
// - Read Cap of additional data, encrypted with aes-key2
//    - this is where e.g. we can put a (huge) signing key
//    - ...but do we have room for the signature in Mainline??
//    - if we follow Tahoe, that's RSA ... so 256-*byte* signatures for 2048-bit keys?
//    - if we use ML-DSA / Dilithium that's 2420 bytes


pub struct MutablePublisher {
    client: mainline::Dht,
}

#[derive(Clone, Debug)]
/// encapsulates the write side of a Mainline DHT mutable entry
/// (usually only one computer should ever hold this key)
pub struct MutableWriteCap {
    signing_key_bytes: [u8; 32], // secret key
}

#[derive(Clone, Debug)]
/// encapsulates the read-only side of a Mainline DHT mutable entry
pub struct MutableReadCap {
    public_key_bytes: [u8; 32], // public key, paired to MutableWriteCap.signing_key_bytes
}

// todo: MutableWriteCap -> MutableReadCap converter
// todo: str -> MutableReadCap

impl std::convert::TryFrom<&str> for MutableWriteCap {
    type Error = MagicCapError;

    fn try_from(uri: &str) -> Result<MutableWriteCap, Self::Error> {
        if !uri.starts_with("mcap0w") {
            return Err(MagicCapError::InvalidCap(uri.to_string()));
        }

        let binary_data = BASE64URL_NOPAD.decode(&uri.as_bytes()[6..])?;
        assert_eq!(binary_data.len(), 32); // todo: nice error

        let signing_key_bytes = vec_to_array(binary_data[0..32].to_vec())?;
        Ok(MutableWriteCap { signing_key_bytes })
    }
}

impl std::convert::From<MutableWriteCap> for MutableReadCap {
    fn from(writable: MutableWriteCap) -> MutableReadCap {
        let signing = SigningKey::from_bytes(&writable.signing_key_bytes);
        MutableReadCap {
            public_key_bytes: signing.verifying_key().to_bytes(),
        }
    }
}

impl std::convert::From<&MutableWriteCap> for MutableReadCap {
    fn from(writable: &MutableWriteCap) -> MutableReadCap {
        let signing = SigningKey::from_bytes(&writable.signing_key_bytes);
        MutableReadCap {
            public_key_bytes: signing.verifying_key().to_bytes(),
        }
    }
}

impl std::convert::TryFrom<&str> for MutableReadCap {
    type Error = MagicCapError;

    fn try_from(uri: &str) -> Result<MutableReadCap, Self::Error> {
        if !uri.starts_with("mcap0m") {
            return Err(MagicCapError::InvalidCap(uri.to_string()));
        }

        let binary_data = BASE64URL_NOPAD.decode(&uri.as_bytes()[6..])?;
        assert_eq!(binary_data.len(), 32); // todo: nice error

        let public_key_bytes = vec_to_array(binary_data[0..32].to_vec())?;
        Ok(MutableReadCap { public_key_bytes })
    }
}

impl Display for MutableWriteCap {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let private_key: String = BASE64URL_NOPAD.encode(&self.signing_key_bytes);
        write!(f, "mcap0w{}", private_key)?;
        Ok(())
    }
}

impl Display for MutableReadCap {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let public_key: String = BASE64URL_NOPAD.encode(&self.public_key_bytes);
        write!(f, "mcap0m{}", public_key)?;
        Ok(())
    }
}

impl std::str::FromStr for MutableWriteCap {
    type Err = MagicCapError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        MutableWriteCap::try_from(s)
    }
}

impl MutablePublisher {
    pub fn connect_mainline() -> Result<MutablePublisher, MagicCapError> {
        let client = Dht::client()?;
        debug!("connect_mainline(): {:?}", client);
        Ok(MutablePublisher { client })
    }

    pub fn create(
        self: &mut Self,
        initial_value: &ImmutableReadCap,
    ) -> Result<MutableWriteCap, MagicCapError> {
        let value = format!("{}", initial_value);
        // todo: double-check that arbitrary bytes are sufficient for this signing key (must be, given api?)
        let mut signing_key_bytes = [0u8; 32];
        getrandom::fill(&mut signing_key_bytes)?;
        let item = MutableItem::new(
            SigningKey::from_bytes(&signing_key_bytes),
            &value.into_bytes(),
            1i64, // does 0 have special meaning?
            None,
        );
        self.client.put_mutable(item, None)?;
        Ok(MutableWriteCap { signing_key_bytes })
    }

    pub fn get(
        self: &mut Self,
        mutable: &MutableReadCap,
    ) -> Result<ImmutableReadCap, MagicCapError> {
        debug!("MutablePublisher::get()");
        let verifier = VerifyingKey::from_bytes(&mutable.public_key_bytes)?;
        debug!("MutablePublisher::get(): verifier={:?}", verifier);
        let item = self
            .client
            .get_mutable_most_recent(verifier.as_bytes(), None)
            .ok_or(MagicCapError::GenericError(
                "failed to fetch mutable DHT slot".to_string(),
            ))?;
        debug!("MutablePublisher::get(): item={:?}", item);
        let capstr = String::from_utf8(item.value().to_vec())?;
        //let capstr = item.value().try_from()?;
        let readcap = ImmutableReadCap::try_from(capstr.as_str())?;
        Ok(readcap)
    }
}

impl MutableWriteCap {
    pub fn update(
        self: &Self,
        publisher: &MutablePublisher,
        new_value: &ImmutableReadCap,
    ) -> Result<(), MagicCapError> {
        let value = format!("{}", new_value);
        let signer = SigningKey::from_bytes(&self.signing_key_bytes);

        let item = publisher
            .client
            .get_mutable_most_recent(signer.verifying_key().as_bytes(), None)
            .ok_or(MagicCapError::GenericError(
                "failed to get current value of mutable".to_string(),
            ))?;
        let newitem = MutableItem::new(signer, value.as_bytes(), item.seq() + 1, None);
        publisher.client.put_mutable(newitem, None)?;
        Ok(())
    }
}
