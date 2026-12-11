#![cfg(feature = "std")]

use banderwagon::{platform, salt_committer::Committer, Fr};
use ipa_multipoint::crs::CRS;
use std::time::Instant;

fn main() {
    println!("Benchmarking Pedersen hashing...");
    const N: usize = 5000;
    let crs = CRS::new(256, b"eth_verkle_oct_2021");
    let committer = Committer::new(&crs.G, platform::DEFAULT_PRECOMP_WINDOW_SIZE);
    for shift in 0..=8 {
        let len = 1usize << shift;
        println!("\twith {len} elements... ");
        let vecs: Vec<Vec<Fr>> = (0..N)
            .map(|i| {
                (0..len)
                    .map(|j| Fr::from((i + j + 0x424242) as u128))
                    .collect()
            })
            .collect();
        let start = Instant::now();
        for row in &vecs {
            for (idx, v) in row.iter().enumerate() {
                committer.mul_index(v, idx);
            }
        }
        println!("takes {}µs", start.elapsed().as_micros() / (N as u128));
    }
}
