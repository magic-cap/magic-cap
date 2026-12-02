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

// need a threat-model for all of this stuff, but also for mutables
// rough first cut:
//
// - kind-of punt on networking stuff, but you "somehow" have access to a Catalog that holds ciphertext
// - anyone with a Read Cap string may retrieve plaintext
// - anyone without such a string learns nothing about the plaintext, except it's size (quantized on blocks)
// - a holder of a Read Cap string may verify the authenticity of server-provided ciphertext (BEFORE decryption)
// - all server-provided data is untrusted; only the Cap strings are considered "valid"
//
// - further, for write-caps:
//   - only the holder of a Write Cap maybe alter contents
//   - only a holder of a Read Cap may read contents
//   - someone with neither learns nothing about the plaintext (except possibly its size)
//   - a malicious server may not substitute alternate plaintext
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
//  -> effectively the priv/pub keys are "too big" and so we're caching them on the server
//  -> shae: can we effectively use Unicode as compression?
//
// - we can't store more than ~1000 bytes in a DHT mutable (nodes "MAY" reject these)
// - ...so we can't store big keys, like anything post-quantuum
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
//
// talking through this more with Shae December 15:
// - we can use the core of Pete's idea and store all the "big" data in the Catalog
// - that is, all the data that constitutes "the write cap" goes in an Immutable
// - so anyone who holds that Immutable can immediately GET the write-cap data, and write stuff
// - so on the DHT we need:
//   - symmetric encrypted read-cap string (containing the write-cap)
//   - symmetric encrypted read-cap string (containing the read-cap)
//   - symmetric encrypted read-cap string (containing the verify-cap)
//
// - the keys for above are "master secret" for the first
// - ... read-cap secret, tagged-hash of master secret
// - ... verify-cap secret, tagged-hash of read-cap secret
//
// - so write-cap is "master secret + DHT pubkey"
//
// to create a mutable:
//  1. collect ALL the data you need (including any server-side stuff from Tahoe)
//  2. encode it (json say)
//  3. put it into the Catalog
//    -> now have an Imutable Read Cap
//  4. repeat for the corresponding Mutable Read Cap and Mutable Verify Cap
//  5. now you have three Immutable caps, one for Mutable Write, Read and Verify
//  6. make a master symmetric secret
//  7. tagged-hash ^ into the mutable read secret
//  8. tagged-hash ^ into the mutable verify secret
//  9. encrypt the corresponding Immutable Caps with their secrets
// 10. put all 3 of those into the DHT slot
//
// So then the things are:
//   Mutable Write Cap: master symmetric secret + DHT slot
//   Mutable Read Cap: read secret + DHT slot
//   Mutable Verify Cap: verify secret secret + DHT slot
//
// TODO: fingerprint?
//  - We probably burn the tagged-hash of the (possibly huge) public-key into the read-cap
//
// the "encoded data" for the Mutable Write Cap is:
//  - DHT private key
//  - signing key (RSA to follow tahoe, or Dilithium to be fancy)
//
// the "encoded data" for the Mutable Read Cap:
//  - public-key for the data-signing (RSA or Dilithium)
//  - Immutable Read Cap for the actual data
//  - signature over that Cap with the Dilithium key
//
// the Verify Cap could just be encoded directly?
//
// to create a brand new mutable:
//  1. create a random 32-byte master secret
//  2. create new random RSA signing key (same way tahoe does)
//  3. derive or create a DHT keypair
//  4. encode actual data as an Immutable.
//  5. follow steps 6. onwards below to encode everything.
//  6. keep the Mutable Write Cap secret
//  7. derive a Mutable Read Cap from it and distribute
//
// to write a new value to a mutable:
//  1. fetch the DHT slot
//  2. decrypt the first entry, yielding Immutable Read Cap of the "encoded data"
//  3. fetch the "encoded data" for the mutable
//  4. now you have private-key for the DHT slot and private-key for signing
//  5. encode your real data (yielding Immutable Read Cap)
//  6. sign the ^ Read Cap (with the private signing key)
//     - data is approx: {"read-cap": "actual-data read-cap string", "signature": "...", "pub-key": "rsa public key"}
//  7. derive the Mutable Read Cap secret
//  8. encode 5 + 6 + pubkey into "encoded data" for Mutable Read Cap
//  9. publish ^ into Catalog yielding Immutable Read Cap
// 10. encrypt above Immutable Read Cap with mutable-read-cap-secret
// 11. similarly, encode the Verify stuff (TBD)
// 12. replace the DHT slot with the above
//
// to read a mutable:
//  1. fetch DHT slot, using the DHT pubkey that's in the Cap
//  2. you decrypt the middle thing with the "read secret" (AES)
//  3. ^ Immutable Read Cap for the Mutable Read Cap "encoded data"
//     - public-key for data-signing
//     - (alleged) Immutable Read Cap of the data
//  4. confirm that public data-signing key matches the fingerprint in your Cap string
//  5. confirm the Immutable Read Cap is signed by the privkey
//  6. fetch and decode it.
//
// leave Verify stuff as exercise to the reader. kind of the same but different keys/caps.
//
// simpler?
// - shae pointing out last-month meejah said "if you can publish, you can write like /my-mutable-slot"
//   (careful: these are "discoverable" and not really secret so need a) well-known hierarchy and ... something else?)
// - then, inside THAT you put the data you wanted to put in the DHT above
// - so, no DHT priv/pub keypair and no "fetch + update" DHT slots
//
// - so maybe Catalogs with mutable-capability have a like "/mutables/*" hierarchy that has large-random-numbers in them
// - basically we're replacing "the dht" with "this catalog that you know about somehow".
// - so the Mutable caps gets a "location-id" burned in (in DHT this would be the pubkey)
//
// fingerprint: tagged-hash of PUBLIC key
// allows holders to verify the non-trusted server-provided public-key is the right one
// how about the write-cap holder? do they need a fingerprint of the PRIVATE key? (check Tahoe)


pub struct MutablePublisher {
    client: mainline::Dht,
}

#[derive(Clone, Debug)]
/// encapsulates the write side of a Mainline DHT mutable entry
/// (usually only one computer should ever hold this key)
pub struct MutableWriteCap {
    signing_key_bytes: [u8; 32], // secret key (doubles as DHT privkey? should derive that?)
    // derive read_key from ^
}

#[derive(Clone, Debug)]
/// encapsulates the read-only side of a Mainline DHT mutable entry
pub struct MutableReadCap {
    public_key_bytes: [u8; 32], // public key, paired to MutableWriteCap.signing_key_bytes
    read_key: [u8; 32], // symmetric key for contents of DHT slot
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
