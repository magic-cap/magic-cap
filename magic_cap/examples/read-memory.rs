use magic_cap::{Immutable, ImmutableReadCap, ReadCap};

fn main() {
    // "cargo test --doc" will run this in "<git-root>/magic_cap"
    let mut root = std::path::PathBuf::from("../kitten-catalog");
    if !root.exists() {
        // ..but users probably run from the git checkout root
        root = std::path::PathBuf::from("kitten-catalog");
    }

    // the readcap for "bruennhilde.jpeg"
    let readcap = ImmutableReadCap::try_from(
        "mcap0rXlih1JRekSh4yVI5FSft-9P6hOaRH-ZSGnmbzDi04eQKJox0kDw597J3vekwhY1v",
    )
    .expect("valid readcap");

    // we can find corresponding Data files inside on-disk Catalogs by
    // using the "Identifier", which we can find with "mcap debug id"
    // on the command-line
    root.push("2a");
    root.push("2aa366f523c3e5fd2f602d8a1020932dd99714be9975d82e56d9e566a1ac9726");
    let data = std::io::BufReader::new(std::fs::File::open(root).expect("find Bruennhilde"));

    // now we can decrypt the data into memory
    let mut imm = Immutable::read(data).expect("deserialize Data");
    let plaintext: Vec<u8> = readcap.decrypt(&mut imm).expect("decrypt");

    // 'plaintext' contains JPEG data, so we should see that in the 3
    // "magic bytes" at the start; see https://en.wikipedia.org/wiki/JPEG
    assert_eq!(b"\xff\xd8\xff", &plaintext.as_slice()[0..3],);
    println!("Loaded {} bytes of JPEG properly.", plaintext.len());
}
