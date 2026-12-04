use criterion::{Criterion, criterion_group, criterion_main};
use magic_cap::ImmutableBuilder;
use std::any::Any;
use std::collections::HashMap;
use std::hint::black_box;
use std::io::Write;

fn encode(block_size: usize, num_bytes: usize) {
    let mut plaintext = vec![0u8; num_bytes];
    getrandom::fill(&mut plaintext).unwrap();

    let ciphertext = Box::<Vec<u8>>::new(vec![]);

    // create an encrypted immutable + associated ReadCap
    let mut cryptor = ImmutableBuilder::new(block_size, ciphertext, None, HashMap::new()).unwrap();
    let _written_amount = cryptor.write(&plaintext).unwrap();
    let (_cap, ciphertext) = cryptor.done().unwrap();
    let ciphertext = (ciphertext as Box<dyn Any>).downcast::<Vec<u8>>().unwrap();
    assert!(ciphertext.len() > num_bytes);
}

fn criterion_benchmark(c: &mut Criterion) {
    c.bench_function("encode 1 MiB (4096)", |b| {
        b.iter(|| encode(black_box(4096), black_box(1024 * 1024)))
    });
    c.bench_function("encode 1 MiB (8192)", |b| {
        b.iter(|| encode(black_box(8192), black_box(1024 * 1024)))
    });
}

criterion_group!(benches, criterion_benchmark);
criterion_main!(benches);
