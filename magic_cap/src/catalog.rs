use crate::err::MagicCapError;
use crate::tahoe::tagged_hash;
use crate::{
    EncryptedImmutable, Immutable, ImmutableBuilder, ImmutableDecryptor, ImmutableMetadata,
    ImmutableReadCap, ImmutableVerifyCap, TahoeAesCtr,
};
use data_encoding::HEXLOWER;
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use url::Url;

use tracing::debug;

// todo: might want a more fine-grained API so we do "get_metadata"
// vs. "get_ciphertext" so that a network / storage-server can be
// smarter about the seeks? (speculative)!
pub trait ImmutableCatalog<'a> {
    // todo: probably want "load" vs. "stream" API here
    // todo: and stream() vs stream_async() probably
    fn load(&self, locator: &ImmutableIdentifier) -> Result<Immutable<'a>, MagicCapError>;

    fn stream(&self, locator: &ImmutableIdentifier) -> Result<Immutable<'a>, MagicCapError>;
}

// rejected: making ImmutableCatalog a super-trait probably doesn't
// make sense (for example we could have the Catalog on an https://
// URL but the publisher is git-push or ssh)

pub trait ImmutablePublisher<'a> {
    // todo: we're going to want something more-generic for the return here
    // (see e.g. main_encrypt in mcap)
    // a Web Catalog doesn't want a "BufWriter<File>"
    // can we return like Arc<ImmutableBuilder<dyn Write>> or something??
    fn insert(
        &mut self,
        blocksize: usize,
        private_properties: HashMap<String, String>,
    ) -> Result<ImmutableBuilder, MagicCapError>;
}

#[derive(Debug, PartialEq)]
pub struct ImmutableIdentifier {
    storage_index: [u8; 32], // tagged-hash
}

impl fmt::Display for ImmutableIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", HEXLOWER.encode(&self.storage_index))
    }
}

impl std::convert::From<&ImmutableVerifyCap> for ImmutableIdentifier {
    fn from(cap: &ImmutableVerifyCap) -> ImmutableIdentifier {
        ImmutableIdentifier {
            storage_index: tagged_hash::<32>(b"magic_cap_storage_index_v1", &cap.metadata_hash),
        }
    }
}

impl std::convert::From<&Immutable<'_>> for ImmutableIdentifier {
    fn from(imm: &Immutable) -> ImmutableIdentifier {
        let verify: ImmutableVerifyCap = ImmutableVerifyCap::from(&imm.metadata);
        ImmutableIdentifier {
            storage_index: tagged_hash::<32>(b"magic_cap_storage_index_v1", &verify.metadata_hash),
        }
    }
}

// todo: make a Base32 / Base64 marker-type? That contains a String?
impl std::convert::From<ImmutableIdentifier> for String {
    fn from(val: ImmutableIdentifier) -> String {
        Self::from(&val)
    }
}

impl std::convert::From<&ImmutableIdentifier> for String {
    fn from(val: &ImmutableIdentifier) -> String {
        HEXLOWER.encode(&val.storage_index)
    }
}

impl std::convert::From<ImmutableVerifyCap> for ImmutableIdentifier {
    fn from(cap: ImmutableVerifyCap) -> ImmutableIdentifier {
        ImmutableIdentifier::from(&cap)
    }
}

impl std::convert::From<&ImmutableReadCap> for ImmutableIdentifier {
    fn from(cap: &ImmutableReadCap) -> ImmutableIdentifier {
        ImmutableIdentifier::from(&cap.verify)
    }
}

impl std::convert::From<ImmutableReadCap> for ImmutableIdentifier {
    fn from(cap: ImmutableReadCap) -> ImmutableIdentifier {
        ImmutableIdentifier::from(&cap)
    }
}

// TODO: could have a Default implementation that always says no and
// is an error to insert?
//
// OR: could create a new one in a "well known place" and uses that
// (this is nice because then it actually works)

/// a file-system implementation of [`ImmutableCatalog`] which
/// stores magic-caps in a struture similar to Git
/// (...should it just BE a Git object-store? Put the .cap files in Blobs...?)
#[derive(Debug, Clone)]
pub struct ImmutableDirectoryCatalog {
    root: PathBuf,
}

impl ImmutableDirectoryCatalog {
    // todo: different API for "create a brand-new one" vs. "use an existing one"..?
    pub fn create(root: PathBuf) -> Result<ImmutableDirectoryCatalog, MagicCapError> {
        if !root.is_dir() {
            return Err(MagicCapError::GenericError(format!(
                "{}: not a directory",
                root.as_path().to_str().unwrap_or("weird path")
            )));
        }
        // todo: consider putting a README or similar in here that
        // both more-accurately marks this as an
        // ImmutableDirectoryCatalog and also explains to a human
        // what this is.
        Ok(ImmutableDirectoryCatalog { root })
    }
}

// XXX can we do anything to unify these two things?
// after all, they're both "A Catalog, with some root" (and for now
// are both synchronous -- presumably an async thing would be
// "different"..?)

#[derive(Debug)]
pub struct ImmutableWebCatalog {
    root: Url,
}

impl ImmutableWebCatalog {
    pub fn create(root: Url) -> Result<ImmutableWebCatalog, MagicCapError> {
        debug!("start of ImmutableWebCatalog create");
        // figure out of this looks like a Magic Cap Catalog version 0 REST API
        let mut url = root.clone();
        url.path_segments_mut()
            .expect("Valid base URL")
            .push("magic-cap-catalog");
        debug!("url is {}", url);
        let client = reqwest::blocking::Client::new();
        let result = client.get(url.clone()).send()?;
        if result.status() != reqwest::StatusCode::OK {
            return Err(MagicCapError::GenericError(format!(
                "{}: {}",
                url,
                result.status()
            )));
        }
        let js = result.text()?;
        debug!("{} bytes of metadata JSON", js.len());
        let js: Value = serde_json::from_str(js.as_str())?;
        debug!("before js version check");
        if js["version"] == 0 {
            return Ok(ImmutableWebCatalog { root });
        }
        Err(MagicCapError::GenericError("not a web catalog".to_string()))
    }

    pub fn fetch_metadata(
        &self,
        location: &ImmutableIdentifier,
    ) -> Result<ImmutableMetadata, MagicCapError> {
        let mut url = self.root.clone();
        let id_str: String = location.into();
        url.path_segments_mut()
            .expect("Valid base URL")
            .push(id_str.as_str())
            .push("metadata");
        debug!("fetch: {}", url.as_str());
        let result = reqwest::blocking::Client::new()
            .get(url)
            .send()?
            .error_for_status()?;
        let js = result.bytes()?;
        let slice = &js[0..];
        Ok(rmp_serde::decode::from_read(slice)?)
    }

    pub fn copy_ciphertext_to(
        &self,
        location: &ImmutableIdentifier,
        dest: &mut dyn Write,
    ) -> Result<(), MagicCapError> {
        let mut url = self.root.clone();
        let id_str: String = location.into();
        url.path_segments_mut()
            .expect("Valid base URL")
            .push(id_str.as_str())
            .push("ciphertext");
        debug!("copy: {}", url.as_str());
        let mut result = reqwest::blocking::Client::new().get(url).send()?;
        result.copy_to(dest)?;
        Ok(())
    }
}

// 1. convert identifier to &str (base64? base32?)
// 2. strip first 2 (more?) chars off
// 3. look in root/<2 chars>/<entire id>
/// add the appropriate "subdir" for this [`ImmutableIdentifier`].
/// For example, if ``root`` is ``/tmp/foo`` this would return
/// ``/tmp/foo/ae/ae347359d96..`` for an ImmutableIdentifier whose
/// string starts ``ae347359d96..``
pub fn add_identifier(root: &Path, locator: &ImmutableIdentifier) -> PathBuf {
    let name: String = locator.into();
    let dir = &name[0..2];
    Path::join(&Path::join(root, dir), name)
}

#[derive(Debug, PartialEq)]
/// Access all ciphertext via a [`Read`] provider **alone**
///
/// Note that we have no choice here but to buffer 'skipped' blocks so
/// (worst case) the whole file ends up in memory (e.g. if you read
/// backwards)
pub struct EncryptedImmutableReadAdaptor<R>
where
    R: Read,
{
    provider: R,
    blocks: u64,
    block_size: u32,
    prior_blocks: Vec<Vec<u8>>,
}

impl<R> EncryptedImmutable for EncryptedImmutableReadAdaptor<R>
where
    R: Read,
{
    fn total_blocks(&self) -> usize {
        self.blocks as usize
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn get_block(&mut self, index: usize, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.len() != self.block_size as usize {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("buf is {} but blocksize is {}", buf.len(), self.block_size),
            ))
        } else {
            // todo: this is a naive implementation that will always
            // end up with all the ciphertext in memory -- with
            // penalty of possible panics (if an old block is asked
            // for a second time), we could evict older stuff? perhaps
            // make this optional?
            while self.prior_blocks.len() <= index {
                let mut data = vec![0u8; self.block_size as usize];
                self.provider.read_exact(&mut data)?;
                self.prior_blocks.push(data);
            }

            // we now must contain 'index' or we errored out on a read above
            buf.copy_from_slice(&self.prior_blocks[index]);
            Ok(buf.len())
        }
    }
}

// promote into the trait?
// fn stream_push() that returns ImmutableDecryptor ??
impl ImmutableWebCatalog {
    pub fn stream_push<'b, W: Write>(
        &self,
        key: TahoeAesCtr,
        metadata: &'b ImmutableMetadata,
        plaintext_output: &'b mut W,
    ) -> Result<ImmutableDecryptor<'b, W>, MagicCapError> {
        Ok(ImmutableDecryptor::new(key, metadata, plaintext_output))
    }
}

impl<'a> ImmutableCatalog<'a> for ImmutableWebCatalog {
    fn load(&self, locator: &ImmutableIdentifier) -> Result<Immutable<'a>, MagicCapError> {
        let metadata = self.fetch_metadata(locator)?;
        debug!(
            "load {} * {} = {}",
            metadata.blocks, metadata.block_size, metadata.size
        );
        let size = metadata.blocks * metadata.block_size as u64;
        let mut data: Vec<u8> = Vec::with_capacity(size as usize);
        self.copy_ciphertext_to(locator, &mut data)?;

        Ok(Immutable {
            metadata: metadata.clone(),
            data_provider: Box::new(crate::EncryptedImmutableReader {
                provider: std::io::Cursor::new(data),
                blocks: metadata.blocks,
                offset: 0,
                block_size: metadata.block_size,
            }),
        })
    }

    fn stream(&self, locator: &ImmutableIdentifier) -> Result<Immutable<'a>, MagicCapError> {
        let metadata = self.fetch_metadata(locator)?;
        debug!(
            "load {} * {} = {}",
            metadata.blocks, metadata.block_size, metadata.size
        );
        let _size = metadata.blocks * metadata.block_size as u64;

        // set up a Read for the ciphertext
        let mut url = self.root.clone();
        let id_str: String = locator.into();
        url.path_segments_mut()
            .expect("Valid base URL")
            .push(id_str.as_str())
            .push("ciphertext");
        let result = reqwest::blocking::Client::new().get(url).send()?;

        // result only implements Read, not Seek so we can't use
        // EncryptedImmutableReader directly, we need to remember any
        // "skipped" blocks

        Ok(Immutable {
            metadata: metadata.clone(),
            data_provider: Box::new(EncryptedImmutableReadAdaptor {
                provider: result,
                blocks: metadata.blocks,
                block_size: metadata.block_size,
                prior_blocks: vec![],
            }),
        })
    }
}

impl<'a> ImmutablePublisher<'a> for ImmutableWebCatalog {
    fn insert(
        &mut self,
        _blocksize: usize,
        _private_properties: HashMap<String, String>,
    ) -> Result<ImmutableBuilder, MagicCapError> {
        Err(MagicCapError::GenericError(
            "we cannot write to Web Catalogs yet".to_string(),
        ))
    }
}

// impl Clone for ImmutableDirectoryCatalog {
//     fn clone(&self) -> Self {
//         Self {
//             root: self.root.clone(),
//         }
//     }
// }

impl<'a> ImmutableCatalog<'a> for ImmutableDirectoryCatalog {
    fn load(&self, locator: &ImmutableIdentifier) -> Result<Immutable<'a>, MagicCapError> {
        let fname = add_identifier(&self.root, locator);
        let f = File::open(fname)?;
        let imm = Immutable::read(f)?;
        Ok(imm)
    }

    fn stream(&self, locator: &ImmutableIdentifier) -> Result<Immutable<'a>, MagicCapError> {
        let fname = add_identifier(&self.root, locator);
        let f = File::open(fname)?;
        let imm = Immutable::stream(f)?;
        Ok(imm)
    }
}

impl<'a> ImmutablePublisher<'a> for ImmutableDirectoryCatalog {
    fn insert(
        &mut self,
        blocksize: usize,
        private_properties: HashMap<String, String>,
    ) -> Result<ImmutableBuilder, MagicCapError> {
        // 1. (use collection-builder thing we just built)
        // 2. open an ephemeral file in <root>/INCOMING/<rnd>.mcap
        // 3. return the builder with Write to our ephemeral file
        // 4. when done() called, our Write will be close()'d (right?)
        // 5. ...and so we can then move it to the right spot.
        //   (but how do we get the Immutable / identifier then??)
        //  -> do we have to wrap the BUILDER? (probably)
        let incoming = Path::join(self.root.as_path(), "foo"); // fixme, random ephemeral name
        let uploaded = incoming.clone();
        let writer = File::create(incoming)?;
        let bufwriter = BufWriter::new(writer);
        let mut dir = self.root.clone();
        let completed = Box::new(move |cap: &ImmutableReadCap| {
            let id: ImmutableIdentifier = cap.into();
            let idstr: String = id.into();
            dir.push(&idstr[0..2]);
            let mut fname = dir.clone();
            fname.push(&idstr);

            // maybe create subdir for this hash
            let _ = std::fs::create_dir(dir);

            // move into correct place
            std::fs::rename(uploaded, fname).unwrap();
        });

        let builder = ImmutableBuilder::new(
            blocksize,
            Box::new(bufwriter),
            Some(Box::new(completed)),
            private_properties,
        )?;
        Ok(builder)
    }
}

/**
Create an instance implementing [`ImmutableCatalog`] according to
the configuration string. Currently the following are recognized:

- a local path produces [`ImmutableFileCatalog`]
- a valid HTTP URL produces [`ImmutableWebCatalog`] that uses the ReST API via reqwest

*/
pub fn connect_catalog<'a>(config: &str) -> Result<Box<dyn ImmutableCatalog<'a>>, MagicCapError> {
    if let Ok(url) = Url::parse(config) {
        let catalog = ImmutableWebCatalog::create(url)?;
        Ok(Box::new(catalog))
    } else {
        let path: PathBuf = config.into();
        // think: do we want to see if this path exists first? Then
        // we'd need a different command or option for "create this
        // catalog", perhaps?
        let catalog = ImmutableDirectoryCatalog::create(path)?;
        Ok(Box::new(catalog))
    }
}

/**
Create an instance implementing [`ImmutablePublisher`] according to
the configuration string. Currently the following are recognized:

- a local path produces [`ImmutableFilePublisher`]

*/
pub fn connect_publisher<'a>(
    config: &str,
) -> Result<Box<dyn ImmutablePublisher<'a>>, MagicCapError> {
    // todo: URL -> GitHub? ImmutableGitHubPublisher
    // todo: S3

    let path: PathBuf = config.into();
    // we want to publish; if this path doesn't exist, create a directory
    // if the path _does_ exist, check that it's writable

    if !path.exists() {
        std::fs::create_dir(path.as_path())?;
    }
    if !path.is_dir() {
        return Err(MagicCapError::GenericError(
            "path is not a directory".to_string(),
        ));
    }
    if path.metadata()?.permissions().readonly() {
        return Err(MagicCapError::GenericError("path is read-only".to_string()));
    }

    let publisher = ImmutableDirectoryCatalog::create(path)?;
    Ok(Box::new(publisher))
}
