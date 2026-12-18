use magic_cap::{
    ImmutableCatalog, ImmutableDirectoryCatalog, ImmutableIdentifier, ImmutableReadCap, ReadCap,
};

fn main() {
    // "cargo test --doc" will run this in "<git-root>/magic_cap"
    let mut root = std::path::PathBuf::from("../kitten-catalog");
    if !root.exists() {
        // ..but users probably run from the git checkout root
        root = std::path::PathBuf::from("kitten-catalog");
    }

    // a "Catalog" is a trait allowing us to easily access Data via
    // their "Identifier" (easily found from the capability)
    let catalog = ImmutableDirectoryCatalog::create(root).expect("example catalog");

    // the readcap for "bruennhilde.jpeg" (see README.org for more to try)
    let readcap = ImmutableReadCap::try_from(
        "mcap0rXlih1JRekSh4yVI5FSft-9P6hOaRH-ZSGnmbzDi04eQKJox0kDw597J3vekwhY1v",
    )
    .expect("valid readcap");

    // we can find corresponding Data files inside Catalogs by using
    // the "Identifier". The curious can use "mcap debug id" on the
    // command-line .. and explore like an ".git/objects" directory.
    let mut data = catalog
        .load(&ImmutableIdentifier::from(&readcap))
        .expect("initialized catalog");

    // now we can decrypt the data into memory
    let plaintext: Vec<u8> = readcap.decrypt(&mut data).expect("decrypt");

    // 'plaintext' contains JPEG data, so we should see that in the 3
    // "magic bytes" at the start; see https://en.wikipedia.org/wiki/JPEG
    assert_eq!(b"\xff\xd8\xff", &plaintext.as_slice()[0..3],);
    println!("Loaded {} bytes of JPEG properly.", plaintext.len());
}
