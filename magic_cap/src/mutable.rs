#![allow(warnings)]

use crate::ImmutableReadCap;
use crate::err::MagicCapError;
use crate::tahoe::tagged_hash;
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
//  -> shae: can we effectively use Unicode as compression?
//
// TAHOE:
//
// tahoe does mutables roughly like this (high level):
// - priv+pub keypair (RSA though, yuck?)
// - writekey: tagged-hash of privkey (ONLY USE ONCE, for the private-key encryption)
// - readkey: tagged-hash of writekey (for symmetric AES-CTR of data)
// - storage-index: tagged-hash of read-key (for locating data)
//
// private-key encrypted by writekey in AES-CTR with no IV (because only used once, private key never changes)
// "actual data" encrypted in AES-CTR with random IV (stored nearby) key is tagged-hash of "readkey || IV"
//
// tahoe RW uri: writekey + verification key hash
// tahoe RO uri: readkey + verification key hash
// tahoe verify: storage-index + verification key hash
//
// verification key hash is a tagged-hash of the pubkey
//
// stored on server (tahoe storage server) (don't list everything here):
// - sequence number
// - root hash R
//   - (we want to replace "share data" with "encrypted immutable-read-cap of the actual data")
//   - (so our ciphertext is: symmetric-encrypt the "iv || cap" with read-key)
//   - (thus our root hash is "the tagged-hash of above ciphertext")
// - IV (random, plaintext)
// - signed copy of [seqnum,R,<params>]
// - (encoding <params> stuff not required by us)
// - verification key (plaintext)
// - (some merkle trees, not required)
// - (actual share data)
// - signature private key (encrypted with writekey)
//
// read:
// 1. tagged-hash readkey to get storage-index
// 2. read data from storage-index
// 3. read verification key (plaintext)
// 4. hash ^ and compare to "verification key hash" in Cap
// 5. read seqnum, R, <params>, signature
// 6. verify ^ signature vs. verification key
// 7. read ciphertext (skip: merkle tree computations, ...)
// 8. decrypt ciphertext with read-key
//
// the actual privkey isn't in the NURL seems to be stored somewhere on server? (where? why?)
//  -> probably because "rsa privkey is too big for url" I suspect
//  -> effectively the priv/pub keys are "too big" and so we're caching them on the server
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

// publishing etc
// - scrap the DHT stuff for now
// - insight: "if you can write to a thing, you can update /slot/foo"
// - so, we can provide a like "insert_mutable()" or similar
// - for maximum flexibility, make this optional?
// - (i.e. a trait, so a thing can be "Catalog" or "Catalog + Publisher" or "Catalog + Publisher + MutablePublisher")
// - ... i guess there's a "mutable catalog" too? or it's just trivial
//   "None" impl for something that doesn't want to support that?

// december 16, 2026 pairing
// shae: doesn't necessarily like the idea of storing "meta stuff" on the server
// (or at least, "the blog post" on this would start with storing everything in the cap-string)
// ...thus motivating the "store on server" part as mere optimization


/// needs better name. this is all the data we need about a Mutable
/// which in Tahoe gets stored on the server
pub struct MutableMetadata { // arg better name please
    version: u8,  // so we can change whats in here -- version of this data (only 0 to start) .. or do we lean on 0 in "mcap0"
    sequence_number: u64, // increases on new versions of the data
    initialization_vector: [u8; 16],
    share_data: [u8; 73], // AES-CTR encrypted version of "iv + ImmutableReadCap" using read_key. FIXME: correct size
    root_hash: [u8; 32],
    signature: [u8; (2048/8)], // RSA signature in Tahoe. this signs [seq, root_hash, iv]
    verification_key: [u8; (2048/8)], // RSA public key in Tahoe
    encrypted_private_key: [u8; (2048/8)],
}


// privacy:
// we leak:
//  - how many versions exist (to the server, and anyone observing a storage-index nee identifier)


#[derive(Clone, Debug)]
pub struct MutableReadCap {
    read_key: [u8; 16], // AES-CTR used to encrypt content (the Immutable Read Cap bytes)
    verifier_hash: [u8; 32], // tagged-hash of the public-key
}

#[derive(Clone, Debug)]
pub struct MutableWriteCap {
    ///pub reader: MutableReadCap,  // derived read-cap (could/should this be a method?)
    write_key: [u8; 16], // AES-CTR key used to encrypt actual private-key
    verifier_hash: [u8; 32], // tagged-hash of the public-key
}

#[derive(Debug)]
pub struct MutableIdentifier {
    storage_index: [u8; 16],
}

/// a MutableIdentifier is a tagged-hash of the read-key
impl std::convert::From<&MutableReadCap> for MutableIdentifier {
    fn from(readcap: &MutableReadCap) -> MutableIdentifier {
        let mut storage_index = [0u8; 16];
        storage_index.copy_from_slice(
            &tagged_hash::<32>(b"mutable_readkey_to_storage_index_v1", &readcap.read_key)[0..16],
        );
        MutableIdentifier {
            storage_index
        }
    }
}

/// a MutableReadCap is the tagged-hash of the write-key
impl std::convert::From<&MutableWriteCap> for MutableReadCap {
    fn from(writecap: &MutableWriteCap) -> MutableReadCap {
        let mut read_key = [0u8; 16];
        read_key.copy_from_slice(
            &tagged_hash::<32>(b"mutable_writekey_to_readkey_v1", &writecap.write_key)[0..16],
        );
        MutableReadCap {
            read_key,
            verifier_hash: writecap.verifier_hash,
        }
    }
}


pub trait MutablePublisher {
    fn insert_mutable(
        &mut self,
        contents: &ImmutableReadCap,
    ) -> Result<MutableWriteCap, MagicCapError>;
}


/// mutable write-cap strings look like "mcap0w{write-key}{verifier-hash}"
impl std::convert::TryFrom<&str> for MutableWriteCap {
    type Error = MagicCapError;

    fn try_from(uri: &str) -> Result<MutableWriteCap, Self::Error> {
        if !uri.starts_with("mcap0w") {
            return Err(MagicCapError::InvalidCap(uri.to_string()));
        }

        let binary_data = BASE64URL_NOPAD.decode(&uri.as_bytes()[6..])?;
        assert_eq!(binary_data.len(), 48); // todo: nice error

        let write_key = vec_to_array(binary_data[0..16].to_vec())?;
        let verifier_hash = vec_to_array(binary_data[16..].to_vec())?;
        Ok(MutableWriteCap {
            write_key,
            verifier_hash,
        })
    }
}


/// mutable read-cap strings look like "mcap0m{read-key}{verifier-hash}"
impl std::convert::TryFrom<&str> for MutableReadCap {
    type Error = MagicCapError;

    fn try_from(uri: &str) -> Result<MutableReadCap, Self::Error> {
        if !uri.starts_with("mcap0m") {
            return Err(MagicCapError::InvalidCap(uri.to_string()));
        }

        let binary_data = BASE64URL_NOPAD.decode(&uri.as_bytes()[6..])?;
        assert_eq!(binary_data.len(), 48); // todo: nice error

        let read_key = vec_to_array(binary_data[0..16].to_vec())?;
        let verifier_hash = vec_to_array(binary_data[16..48].to_vec())?;
        Ok(MutableReadCap {
            read_key,
            verifier_hash,
        })
    }
}


/// mutable write-cap strings look like "mcap0w{write-key}{verifier-hash}"
impl Display for MutableWriteCap {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let mut both = vec![];
        both.extend_from_slice(&self.write_key);
        both.extend_from_slice(&self.verifier_hash);
        let cap: String = BASE64URL_NOPAD.encode(&both);
        write!(f, "mcap0w{}", cap)?;
        Ok(())
    }
}


/// mutable read-cap strings look like "mcap0m{read-key}{verifier-hash}"
impl Display for MutableReadCap {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let mut both = vec![];
        both.extend_from_slice(&self.read_key);
        both.extend_from_slice(&self.verifier_hash);
        let cap: String = BASE64URL_NOPAD.encode(&both);
        write!(f, "mcap0m{}", cap)?;
        Ok(())
    }
}

// for clap cli parsing
impl std::str::FromStr for MutableWriteCap {
    type Err = MagicCapError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        MutableWriteCap::try_from(s)
    }
}
