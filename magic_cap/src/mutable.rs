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
