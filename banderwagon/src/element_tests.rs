extern crate std;
use self::std::println;
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed_on_bls12_381_bandersnatch::BandersnatchConfig;

#[test]
fn hash_commitments_rejects_noncanonical_coordinates() {
    use ark_ff::{BigInteger, PrimeField};
    let valid = Element::prime_subgroup_generator().to_bytes_uncompressed();
    let modulus = Fq::MODULUS.to_bytes_le();
    for n in [1, 7, 8, 9, 16, 17] {
        for index in 0..n {
            for offset in [0, 32] {
                for bad in [modulus.as_slice(), &[0xff; 32]] {
                    let mut bytes = vec![valid; n];
                    bytes[index][offset..offset + 32].copy_from_slice(bad);
                    assert!(
                        std::panic::catch_unwind(|| Element::hash_commitments_scalar(&bytes))
                            .is_err()
                    );
                    assert!(
                        std::panic::catch_unwind(|| Element::hash_commitments(&bytes)).is_err(),
                        "n={n} index={index} offset={offset}"
                    );
                }
            }
        }
    }
}

/// The dispatch returns what arkworks' MSM returns on both sides of the vector path's cutoff,
/// on both sides of its first split, and in pools of one, two and eight threads, which split
/// the sizes from 2,048 points up into one to eight tasks: the affine entry the same curve
/// point, the element entry the same element.
#[cfg(feature = "parallel")]
#[test]
fn msm_pool_crossover_preserves_group_result() {
    use ark_ec::VariableBaseMSM;
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;

    // where CI requires the lanes, the sizes from the cutoff up take them here
    lanes_under_test();
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0xf21);
    let mut bases: Vec<EdwardsAffine> = (0..16385).map(|_| EdwardsAffine::rand(&mut rng)).collect();
    let mut scalars: Vec<Fr> = (0..16385).map(|_| Fr::rand(&mut rng)).collect();
    bases[1] = EdwardsAffine::zero();
    scalars[2] = Fr::zero();
    scalars[3] = -Fr::one();

    let pools = [1, 2, 8].map(|threads| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
    });
    for n in [0, 255, 256, 257, 1024, 2047, 2048, 2049, 4097, 8193, 16385] {
        let reference = EdwardsProjective::msm(&bases[..n], &scalars[..n]).unwrap();
        let projective: Vec<_> = bases[..n]
            .iter()
            .map(|point| Element((*point).into()))
            .collect();
        for pool in &pools {
            let threads = pool.current_num_threads();
            pool.install(|| {
                assert_eq!(
                    msm(&bases[..n], &scalars[..n]),
                    reference,
                    "affine n={n} threads={threads}"
                );
                assert_eq!(
                    multi_scalar_mul(&projective, &scalars[..n]),
                    Element(reference),
                    "projective n={n} threads={threads}"
                );
            });
        }
    }
}

/// `from_bytes_batch` returns `from_bytes`'s elements where it accepts every input, and its
/// error where it rejects one, wherever that one is: a canonical `x` with no square root or
/// off the prime subgroup, or bytes that are not a canonical `x`. `from_bytes_batch_serial`
/// returns the same.
#[test]
fn from_bytes_batch_matches_from_bytes() {
    let (accepted, rejected) = accepted_and_rejected(1500);
    assert!(accepted.len() >= 500, "{} accepted", accepted.len());
    assert!(rejected.len() >= 500, "{} rejected", rejected.len());
    let batch = |inputs: &[[u8; 32]]| {
        let got = outcome(Element::from_bytes_batch(inputs).map(|elements| elements.collect()));
        let serial = outcome(Element::from_bytes_batch_serial(inputs));
        assert_eq!(serial, got, "{} inputs, serial", inputs.len());
        got
    };
    assert_eq!(batch(&accepted), expected(&accepted));

    // one rejected input among accepted ones, at a position that moves through the tasks
    let accepted = &accepted[..300];
    for (k, bad) in rejected.iter().enumerate().take(120) {
        let mut inputs = accepted.to_vec();
        inputs[(k * 37) % accepted.len()] = *bad;
        let got = batch(&inputs);
        assert!(got.is_err(), "rejected input {k}");
        assert_eq!(got, expected(&inputs), "rejected input {k}");
    }

    // and many of them
    let mixed = decode_test_inputs(600);
    let got = batch(&mixed);
    assert!(got.is_err());
    assert_eq!(got, expected(&mixed));
}

/// What a decode returns, comparable: the affine points, or the error's debug form.
fn outcome<P: Into<Element>>(
    decoded: Result<Vec<P>, SerializationError>,
) -> Result<Vec<(Fq, Fq)>, std::string::String> {
    decoded
        .map(|points| {
            points
                .into_iter()
                .map(|point| {
                    let point = point.into().0.into_affine();
                    (point.x, point.y)
                })
                .collect()
        })
        .map_err(|error| std::format!("{error:?}"))
}

/// What `from_bytes` returns for the inputs one by one: every point, or its first error (it
/// has one error for every input it rejects, so whichever a batch decoder meets first is the
/// same).
fn expected(inputs: &[[u8; 32]]) -> Result<Vec<(Fq, Fq)>, std::string::String> {
    outcome(inputs.iter().map(|b| Element::from_bytes(*b)).collect())
}

/// The big-endian bytes of the modulus: the smallest input that is not a canonical `x`.
fn modulus_bytes() -> [u8; 32] {
    use ark_ff::{BigInteger, PrimeField};
    Fq::MODULUS.to_bytes_be().try_into().unwrap()
}

/// `len` inputs of every kind `from_bytes` meets, interleaved so that every chunk holds each:
/// points that decode, the edge `x` of [`decode_test_xs`] (no root, off the subgroup, zero, ±1,
/// powers of two), uniform `x`, and bytes that are not a canonical `x`.
fn decode_test_inputs(len: usize) -> Vec<[u8; 32]> {
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(43);
    let edges = decode_test_xs(0);
    (0..len)
        .map(|i| match i % 12 {
            3 => [0xff; 32],
            7 => modulus_bytes(),
            k if k % 3 == 1 => x_to_bytes(edges[i % edges.len()]),
            k if k % 3 == 2 => x_to_bytes(Fq::rand(&mut rng)),
            _ => (Element::prime_subgroup_generator() * Fr::rand(&mut rng)).to_bytes(),
        })
        .collect()
}

/// The first `len` inputs of [`decode_test_inputs`], split into those `from_bytes` accepts
/// and those it rejects, each in order and so each with its kinds interleaved.
fn accepted_and_rejected(len: usize) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    decode_test_inputs(len)
        .into_iter()
        .partition(|b| Element::from_bytes(*b).is_ok())
}

/// A stand-in for the vector lanes that answers what `from_bytes` answers for every lane's `x`,
/// so its padding lanes (`x = 0`, the identity) return a root the task decoder must discard.
fn stand_in_lanes(xs: &[[Fq; CHUNK]]) -> Vec<ChunkDecode> {
    lanes_answering(xs, |x| decode(x).map(|(_, y)| y))
}

/// A stand-in for the vector lanes that accepts nothing: every input falls back to `from_bytes`.
fn rejecting_lanes(xs: &[[Fq; CHUNK]]) -> Vec<ChunkDecode> {
    lanes_answering(xs, |_| None)
}

/// A stand-in for the vector lanes that returns the negative root where `from_bytes` accepts.
fn negative_root_lanes(xs: &[[Fq; CHUNK]]) -> Vec<ChunkDecode> {
    lanes_answering(xs, |x| decode(x).map(|(_, y)| -y))
}

/// The chunks a lane stand-in returns, `answer` giving each lane's; the task decoder calls the
/// lanes with one to [`TASK_CHUNKS`] chunks.
fn lanes_answering(xs: &[[Fq; CHUNK]], answer: impl Fn(Fq) -> Option<Fq>) -> Vec<ChunkDecode> {
    assert!(
        !xs.is_empty() && xs.len() <= TASK_CHUNKS,
        "{} chunks",
        xs.len()
    );
    xs.iter().map(|chunk| chunk.map(&answer)).collect()
}

/// Each task decoder returns `from_bytes`'s elements, in order, at every length around the
/// chunk, padding and call boundaries, and its error once an input it rejects is put on one of
/// those boundaries: the scalar task, the lane task on stand-in lanes (and on the real lanes
/// where this host has them), and the whole batch, projective and affine. Lanes that return
/// the negative root change nothing.
#[test]
fn decode_tasks_match_from_bytes() {
    let (accepted, rejected) = accepted_and_rejected(1200);
    let mut rejected = rejected.iter().cycle();
    let lengths = (0..=36).chain([
        63, 64, 65, 67, 68, 96, 127, 128, 129, 131, 132, 160, 255, 256, 257,
    ]);
    for len in lengths {
        let valid = &accepted[len % 97..][..len];
        // the accepted inputs, then one rejected input on each boundary in turn
        let mut cases = vec![valid.to_vec()];
        for position in [0, len / 2, len.saturating_sub(1), 31, 32, 127, 128, 129] {
            if position < len {
                let mut input = valid.to_vec();
                input[position] = *rejected.next().unwrap();
                cases.push(input);
            }
        }
        for (case, input) in cases.iter().enumerate() {
            let want = expected(input);
            assert_eq!(want.is_ok(), case == 0, "length {len}, case {case}");
            let check = |decoder: &str, got: Result<Vec<(Fq, Fq)>, std::string::String>| {
                assert_eq!(got, want, "{decoder}, length {len}, case {case}");
            };
            check("scalar task", outcome(Element::decode_task_scalar(input)));
            check(
                "stand-in lanes",
                outcome(Element::decode_task_lanes(input, stand_in_lanes)),
            );
            check(
                "rejecting lanes",
                outcome(Element::decode_task_lanes(input, rejecting_lanes)),
            );
            check(
                "lanes with negative roots",
                outcome(Element::decode_task_lanes(input, negative_root_lanes)),
            );
            if lanes_under_test() {
                let lanes = lane_decoder().expect("the lanes are under test");
                check("lanes", outcome(Element::decode_task_lanes(input, lanes)));
            }
            check(
                "batch",
                outcome(Element::from_bytes_batch(input).map(|elements| elements.collect())),
            );
            check(
                "affine batch",
                outcome(AffineElement::from_bytes_batch(input)),
            );
        }
    }
}

/// The affine element is the projective one on every path: the decode (accepted points, canonical
/// `x` with no square root, off-subgroup points, non-canonical bytes), the batch decode (every
/// accepted point, a short tail included, and the error of a batch holding a rejected one), the
/// compressed and uncompressed bytes, the scalar-field map in batches of every length modulo eight,
/// the multi-scalar multiplication, and equality including the `(x, y) ~ (-x, -y)` identification.
#[test]
fn affine_element_matches_element() {
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(11);
    let inputs = decode_test_inputs(1200);
    let mut accepted: Vec<[u8; 32]> = Vec::new();
    for b in &inputs {
        match (Element::from_bytes(*b), AffineElement::from_bytes(*b)) {
            (Ok(e), Ok(a)) => {
                assert_eq!(a.to_element(), e);
                accepted.push(*b);
            }
            (Err(_), Err(_)) => {}
            (e, a) => panic!("affine {a:?} vs projective {e:?}"),
        }
    }
    assert!(AffineElement::from_bytes_batch(&inputs).is_err());
    let points: Vec<Element> = Element::from_bytes_batch(&accepted).unwrap().collect();
    let affine: Vec<AffineElement> = AffineElement::from_bytes_batch(&accepted).unwrap();
    assert_eq!(affine.len(), points.len());
    for (e, a) in points.iter().zip(&affine) {
        assert_eq!(a.to_element(), *e);
        assert_eq!(AffineElement::from(*e), *a);
        assert_eq!(a.to_bytes(), e.to_bytes());
        assert_eq!(a.to_bytes_uncompressed(), e.to_bytes_uncompressed());
        assert_eq!(a.map_to_scalar_field(), e.map_to_scalar_field());
        assert_eq!(a.is_zero(), e.is_zero());
    }
    assert!(points.len() >= 300);
    for n in [0usize, 1, 7, 8, 9, 15, 16, 17, 100, points.len()] {
        assert_eq!(
            AffineElement::batch_map_to_scalar_field(&affine[..n]),
            Element::batch_map_to_scalar_field(&points[..n]),
            "batch of {n}"
        );
    }
    let scalars: Vec<Fr> = (0..points.len()).map(|_| Fr::rand(&mut rng)).collect();
    assert_eq!(
        multi_scalar_mul_affine(&affine, &scalars),
        multi_scalar_mul(&points, &scalars)
    );
    assert_eq!(
        multi_scalar_mul_affine(&affine[..5], &scalars[..5]),
        multi_scalar_mul(&points[..5], &scalars[..5])
    );
    // the other representative of a point is the same affine element, with the same bytes
    let neg = AffineElement(EdwardsAffine::new_unchecked(-affine[0].0.x, -affine[0].0.y));
    assert_eq!(neg, affine[0]);
    assert_eq!(neg.to_bytes(), affine[0].to_bytes());
    assert_eq!(
        neg.to_bytes_uncompressed(),
        affine[0].to_bytes_uncompressed()
    );
    assert_ne!(affine[0], affine[1]);
    assert_eq!(AffineElement::zero().to_element(), Element::zero());
    assert!(AffineElement::zero().is_zero());
    // a projective point with Z ≠ 1 (a sum) converts by its affine coordinates
    let sum = points[0] + points[1];
    assert_eq!(AffineElement::from(sum).to_element(), sum);
    assert_eq!(AffineElement::from(sum).to_bytes(), sum.to_bytes());
}

/// A last chunk of fewer than [`MIN_PADDED_CHUNK`] points is decoded by the scalar task and
/// does not reach the lanes; a longer one is padded into them.
#[test]
fn a_short_last_chunk_takes_the_scalar_task() {
    let (accepted, _) = accepted_and_rejected(600);
    let call = CHUNK * TASK_CHUNKS;
    for (len, chunks) in [
        (0, 0),
        (1, 0),
        (MIN_PADDED_CHUNK - 1, 0),
        (MIN_PADDED_CHUNK, 1),
        (CHUNK, 1),
        (CHUNK + MIN_PADDED_CHUNK - 1, 1),
        (CHUNK + MIN_PADDED_CHUNK, 2),
        (call, TASK_CHUNKS),
        (call + MIN_PADDED_CHUNK - 1, TASK_CHUNKS),
        (call + MIN_PADDED_CHUNK, TASK_CHUNKS + 1),
    ] {
        let input = &accepted[..len];
        let mut in_lanes = 0;
        let got = Element::decode_task_lanes(input, |xs| {
            in_lanes += xs.len();
            stand_in_lanes(xs)
        });
        assert_eq!(outcome(got), expected(input), "length {len}");
        assert_eq!(in_lanes, chunks, "length {len}");
    }
}

/// A task ends at the first input it rejects: the lanes are not called for a batch whose
/// bytes do not all parse, nor for the calls after the one that holds a rejected point.
#[test]
fn a_task_stops_at_its_first_rejection() {
    let (accepted, _) = accepted_and_rejected(1200);
    let call = CHUNK * TASK_CHUNKS;
    // a canonical `x` that is no point's: the lanes run before it is rejected
    let no_point = x_to_bytes(
        decode_test_xs(64)
            .into_iter()
            .find(|x| decode(*x).is_none())
            .unwrap(),
    );
    for (bad, calls) in [(modulus_bytes(), 0), (no_point, 1)] {
        let mut input = accepted[..3 * call].to_vec();
        input[5] = bad;
        let mut lane_calls = 0;
        let got = Element::decode_task_lanes(&input, |xs| {
            lane_calls += 1;
            stand_in_lanes(xs)
        });
        let want = expected(&input);
        assert!(want.is_err());
        assert_eq!(outcome(got), want);
        assert_eq!(lane_calls, calls);
    }
}

/// The split of a batch into tasks: one thread takes it in the longest tasks, several threads
/// in about four tasks each, never longer than a lane call and never empty, and on the lanes
/// in whole chunks.
#[test]
fn task_length_follows_the_threads() {
    let call = CHUNK * TASK_CHUNKS;
    // one thread: nothing is split below a call
    for (total, len) in [
        (0, 1),
        (1, 1),
        (4, 4),
        (100, 100),
        (call, call),
        (1000, call),
    ] {
        assert_eq!(task_len(total, 1, false), len, "{total} points, one thread");
    }
    // several threads: about `TASKS_PER_THREAD` tasks each
    for (total, threads, len) in [
        (0, 14, 1),
        (1, 14, 1),
        (50, 14, 1),
        (56, 14, 1),
        (57, 14, 2),
        (100, 14, 2),
        (300, 14, 6),
        (1000, 14, 18),
        (20_000, 14, call),
        (9, 2, 2),
        (1000, 2, 125),
        (1025, 2, call),
    ] {
        assert_eq!(
            task_len(total, threads, false),
            len,
            "{total} points, {threads} threads"
        );
    }
    // on the lanes: whole chunks
    for (total, threads, len) in [
        (0, 32, CHUNK),
        (1, 32, CHUNK),
        (50, 32, CHUNK),
        (4096, 32, CHUNK),
        (4097, 32, 2 * CHUNK),
        (20_000, 32, call),
        (40, 1, 2 * CHUNK),
        (1000, 1, call),
    ] {
        assert_eq!(
            task_len(total, threads, true),
            len,
            "{total} points, {threads} threads, lanes"
        );
    }
}

/// The environment variable CI's AVX-512 IFMA job sets, where a lane test that cannot run fails.
const REQUIRE_LANES: &str = "BANDERWAGON_REQUIRE_IFMA";

/// Whether the lane tests run: the batch decode takes the lanes on this host. Where
/// [`REQUIRE_LANES`] is set it fails instead of returning false, so that the lane tests of that
/// job cannot turn into silent skips.
pub(crate) fn lanes_under_test() -> bool {
    let available = lane_decoder().is_some();
    assert!(
        available || std::env::var_os(REQUIRE_LANES).is_none(),
        "{REQUIRE_LANES} is set, but the batch decode does not take the AVX-512 IFMA lanes here"
    );
    available
}

/// Where CI requires the lanes, the batch decode takes them. Unlike the lane module's tests this
/// one is compiled on every target and feature set, so a `cfg` gate or a feature detection that stops
/// selecting the lanes on that runner fails it instead of removing or skipping the lane tests.
#[test]
fn batch_decode_takes_the_lanes_where_required() {
    lanes_under_test();
}

/// `to_affine_bases` gives each point's affine form, whether it has `Z = 1` (decoded,
/// normalized) or not (a sum, a multiple), the identity in either form included.
#[test]
fn to_affine_bases_matches_normalization() {
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(9);
    let g = Element::prime_subgroup_generator();
    let mut points: Vec<Element> = Vec::new();
    for i in 0..40 {
        let p = g * Fr::rand(&mut rng);
        points.push(match i % 4 {
            0 => p,
            1 => Element(p.0.into_affine().into()),
            2 => p + g,
            _ => Element::zero(),
        });
    }
    points.push(g + g - g - g);
    let raw: Vec<EdwardsProjective> = points.iter().map(|p| p.0).collect();
    assert_eq!(
        to_affine_bases(&points),
        EdwardsProjective::normalize_batch(&raw)
    );
    assert!(points.iter().any(|p| p.0.z.is_one()) && points.iter().any(|p| !p.0.z.is_one()));
}

/// `is_positive` is `x > −x` on field elements: on zero, one, the two sides of `(p − 1) / 2`,
/// `p − 1`, and random elements with their negations.
#[test]
fn is_positive_is_the_larger_of_the_pair() {
    use ark_ff::{PrimeField, UniformRand};
    use rand_chacha::rand_core::SeedableRng;
    let half = Fq::from_bigint(Fq::MODULUS_MINUS_ONE_DIV_TWO).unwrap();
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(5);
    let mut xs = vec![Fq::zero(), Fq::one(), half, half + Fq::one(), -Fq::one()];
    for _ in 0..1000 {
        xs.push(Fq::rand(&mut rng));
    }
    for x in xs {
        for v in [x, -x] {
            assert_eq!(is_positive(v), v > -v, "{v}");
        }
    }
    assert!(!is_positive(half) && is_positive(half + Fq::one()));
}

/// `d` is not a square, so no `x` makes the denominator `d·x² − 1` zero (the decoders panic on
/// one all the same: it would mean this no longer holds).
#[test]
fn d_is_not_a_square() {
    assert!(BandersnatchConfig::COEFF_D.legendre().is_qnr());
}

/// Decode cost per point on one thread: `from_bytes`, the scalar task with its shared inversion,
/// and the task this host's batch decode runs (the lanes where it has them) at full length and
/// at a short length padded to a chunk (run with `--ignored --nocapture`).
#[test]
#[ignore]
#[cfg_attr(coverage_nightly, coverage(off))]
fn bench_decode_task() {
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(11);
    let inputs: Vec<[u8; 32]> = (0..4096)
        .map(|_| (Element::prime_subgroup_generator() * Fr::rand(&mut rng)).to_bytes())
        .collect();
    let want = expected(&inputs);
    let ns_per_point = |decode: &dyn Fn() -> Result<Vec<(Fq, Fq)>, std::string::String>| {
        let t = std::time::Instant::now();
        let got = decode();
        let ns = t.elapsed().as_nanos() as f64 / inputs.len() as f64;
        assert_eq!(got, want);
        ns
    };
    // the inputs through `task`, `len` at a time
    type Task = fn(&[[u8; 32]]) -> Result<Vec<AffineElement>, SerializationError>;
    let in_tasks = |len: usize, task: Task| {
        let tasks: Result<Vec<Vec<AffineElement>>, _> = inputs.chunks(len).map(task).collect();
        outcome(tasks.map(|tasks| tasks.into_iter().flatten().collect()))
    };
    let full = CHUNK * TASK_CHUNKS;
    let short = CHUNK / 4;
    for rep in 0..5 {
        let point =
            ns_per_point(&|| outcome(inputs.iter().map(|b| Element::from_bytes(*b)).collect()));
        let scalar = ns_per_point(&|| in_tasks(full, Element::decode_task_scalar));
        let task = ns_per_point(&|| in_tasks(full, Element::decode_task));
        let padded = ns_per_point(&|| in_tasks(short, Element::decode_task));
        println!(
            "decode rep {rep}, one thread, lanes {}: from_bytes {point:.0} ns/point, scalar task of {full} {scalar:.0} (x{:.2}), task of {full} {task:.0} (x{:.2}), task of {short} {padded:.0} (x{:.2})",
            lane_decoder().is_some(),
            point / scalar,
            point / task,
            point / padded,
        );
    }
}

use super::*;
use ark_ff::AdditiveGroup;
use ark_serialize::CanonicalSerialize;
use std::vec;

/// The `x` coordinates a decoder is most likely to get wrong (zero, ±1, small values and
/// their negations, the powers of two with their neighbours, the middle of the field, the
/// `x` of points that decode and its negation), followed by `random` uniform ones.
fn decode_test_xs(random: usize) -> Vec<Fq> {
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(41);
    let mut xs = vec![Fq::zero(), Fq::one(), -Fq::one()];
    for k in 2..=32u64 {
        xs.extend([Fq::from(k), -Fq::from(k)]);
    }
    let mut power = Fq::one();
    for _ in 0..255 {
        power.double_in_place();
        xs.extend([power - Fq::one(), power, power + Fq::one()]);
    }
    let half = Fq::from(2u64).inverse().unwrap();
    xs.extend([half, -half, half - Fq::one()]);
    for _ in 0..64 {
        let x = (Element::prime_subgroup_generator() * Fr::rand(&mut rng))
            .0
            .into_affine()
            .x;
        xs.extend([x, -x]);
    }
    xs.extend((0..random).map(|_| Fq::rand(&mut rng)));
    xs
}

/// The 32 bytes `from_bytes` reads `x` from.
fn x_to_bytes(x: Fq) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    x.serialize_compressed(&mut bytes[..]).unwrap();
    bytes.reverse();
    bytes
}

/// What `from_bytes` returns for `x`, as affine coordinates.
fn decode(x: Fq) -> Option<(Fq, Fq)> {
    Element::from_bytes(x_to_bytes(x)).ok().map(|element| {
        let point = element.0.into_affine();
        (point.x, point.y)
    })
}

/// The decode on arkworks' own square root and Legendre symbol, which `from_bytes` used
/// before `decoder_arithmetic` replaced them.
fn arkworks_decode(x: Fq) -> Option<(Fq, Fq)> {
    let x_sq = x.square();
    let y_squared = (BandersnatchConfig::COEFF_A * x_sq - Fq::one())
        / (BandersnatchConfig::COEFF_D * x_sq - Fq::one());
    let mut y = y_squared.sqrt()?;
    if !is_positive(y) {
        y = -y;
    }
    (Fq::one() - BandersnatchConfig::COEFF_A * x_sq)
        .legendre()
        .is_qr()
        .then_some((x, y))
}

/// `from_bytes` accepts exactly the `x` the arkworks decode accepts and returns the same point.
#[test]
fn from_bytes_matches_the_arkworks_decode() {
    let xs = decode_test_xs(4096);
    let mut accepted = 0;
    for (i, x) in xs.iter().enumerate() {
        let got = decode(*x);
        assert_eq!(got, arkworks_decode(*x), "input {i}");
        accepted += usize::from(got.is_some());
    }
    assert!(accepted > 500, "{accepted} accepted");
    assert!(xs.len() - accepted > 500, "{accepted} accepted");
}

/// The lanes return a root exactly where `from_bytes` accepts, and a root of its point, with
/// every edge `x` in every lane position. `from_bytes_batch` decodes on the scalar path whatever
/// the lanes do not return, which would hide a lane that wrongly returns nothing, and it takes
/// a root they do return as they computed it; this reads the lanes' own answer.
#[test]
fn lane_decode_accepts_exactly_what_from_bytes_accepts() {
    if !lanes_under_test() {
        return;
    }
    let decode_chunks = lane_decoder().expect("the lanes are under test");
    let xs = decode_test_xs(2048);
    // the positive `y` where `from_bytes` accepts
    let expected: Vec<Option<Fq>> = xs.iter().map(|x| decode(*x).map(|(_, y)| y)).collect();
    // Shift the inputs through the lane positions, padding both ends with ones.
    for shift in 0..CHUNK {
        let mut padded = vec![Fq::one(); shift];
        padded.extend_from_slice(&xs);
        padded.resize(padded.len().next_multiple_of(CHUNK), Fq::one());
        for (k, chunk) in padded.chunks_exact(CHUNK).enumerate() {
            let chunk: [Fq; CHUNK] = chunk.try_into().unwrap();
            let roots = decode_chunks(&[chunk])[0];
            for (lane, root) in roots.into_iter().enumerate() {
                let Some(i) = (k * CHUNK + lane).checked_sub(shift) else {
                    continue;
                };
                if let Some(want) = expected.get(i) {
                    // the lanes return a root of either sign
                    let got = root.map(|y| if is_positive(y) { y } else { -y });
                    assert_eq!(got, *want, "input {i} in lane {lane}");
                }
            }
        }
    }
}

#[test]
fn consistent_group_to_field() {
    // In python this is called commitment_to_field
    // print(commitment_to_field(Point(generator=True)).to_bytes(32, "little").hex())
    let expected = "d1e7de2aaea9603d5bc6c208d319596376556ecd8336671ba7670c2139772d14";

    let generator = Element::prime_subgroup_generator();
    let mut bytes = [0u8; 32];
    generator
        .map_to_scalar_field()
        .serialize_compressed(&mut bytes[..])
        .unwrap();
    assert_eq!(hex::encode(bytes), expected);
}

#[test]
fn from_bytes_unchecked_uncompressed_roundtrip() {
    let generator = Element::prime_subgroup_generator();
    let bytes = generator.to_bytes_uncompressed();
    let element = Element::from_bytes_unchecked_uncompressed(bytes);

    assert_eq!(element, generator)
}

#[test]
fn batch_from_bytes_unchecked_uncompressed_matches_scalar() {
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0xB47C);
    for n in [0usize, 1, 7, 8, 9, 15, 16, 17, 24, 64] {
        let mut pts: Vec<Element> = (0..n)
            .map(|i| {
                if i == 0 {
                    Element::zero()
                } else if i == 1 {
                    Element::prime_subgroup_generator()
                } else if i == 2 {
                    -Element::prime_subgroup_generator()
                } else {
                    Element(EdwardsProjective::rand(&mut rng))
                }
            })
            .collect();
        if n > 3 {
            pts[3] = Element::zero();
        }
        let raw = Element::batch_to_commitments(&pts);
        let want = Element::batch_from_bytes_unchecked_uncompressed_scalar(&raw);
        let got = Element::batch_from_bytes_unchecked_uncompressed(&raw);
        assert_eq!(got.len(), want.len());
        for (i, (g, w)) in got.iter().zip(&want).enumerate() {
            assert_eq!(g, w, "mismatch at n={n} i={i}");
            assert_eq!(g.0.x, w.0.x, "x coord mismatch at n={n} i={i}");
            assert_eq!(g.0.y, w.0.y, "y coord mismatch at n={n} i={i}");
            assert_eq!(g.0.t, w.0.t, "t coord mismatch at n={n} i={i}");
            assert_eq!(g.0.z, w.0.z, "z coord mismatch at n={n} i={i}");
        }
    }
}

#[test]
fn test_hash_commitments() {
    let points: Vec<_> = (0..10)
        .map(|i| Element::prime_subgroup_generator() * Fr::from(i))
        .collect();

    let got = Element::hash_commitments(
        &points
            .iter()
            .map(|p| p.to_bytes_uncompressed())
            .collect::<Vec<_>>(),
    );

    for (point, scalar) in points.iter().zip(got) {
        assert_eq!(point.map_to_scalar_field(), scalar);
    }
}

/// The four batch conversions against the conversions one element at a time, at every length up
/// to two groups of eight and a tail and at a large length with a tail: on a host with AVX-512
/// IFMA the lanes take the full groups and the scalar path the tail, elsewhere the scalar path
/// takes all of it.
#[test]
fn batch_conversions_match_single_ones_at_every_tail() {
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(5);
    let g = Element::prime_subgroup_generator();
    // sums keep `Z ≠ 1`, so the projective conversions normalize
    let points: Vec<Element> = (0..2048 + 13).map(|_| g * Fr::rand(&mut rng) + g).collect();
    let affine: Vec<AffineElement> = points.iter().map(|&p| p.into()).collect();
    let records: Vec<[u8; 64]> = points.iter().map(|p| p.to_bytes_uncompressed()).collect();
    let scalars: Vec<Fr> = points.iter().map(|p| p.map_to_scalar_field()).collect();
    for n in (0..=17).chain([2048 + 13]) {
        assert_eq!(
            Element::batch_map_to_scalar_field(&points[..n]),
            scalars[..n],
            "map {n}"
        );
        assert_eq!(
            AffineElement::batch_map_to_scalar_field(&affine[..n]),
            scalars[..n],
            "affine map {n}"
        );
        assert_eq!(
            Element::hash_commitments(&records[..n]),
            scalars[..n],
            "hash {n}"
        );
        assert_eq!(
            Element::batch_to_commitments(&points[..n]),
            records[..n],
            "bytes {n}"
        );
    }
}

/// Tests that `batch_to_commitments` correctly converts elements to 64-byte uncompressed format.
#[test]
fn test_batch_to_commitments() {
    let elements: Vec<_> = (1..16)
        .map(|i| Element::prime_subgroup_generator() * Fr::from(i * 1111))
        .collect();

    let batch_result = Element::batch_to_commitments(&elements);

    for (element, commitment) in elements.iter().zip(batch_result.iter()) {
        assert_eq!(element.to_bytes_uncompressed(), *commitment);
    }
}

// Two torsion point, *not*  point at infinity {0,-1,0,1}
fn two_torsion() -> EdwardsProjective {
    EdwardsProjective::new_unchecked(Fq::zero(), -Fq::one(), Fq::zero(), Fq::one())
}

fn points_at_infinity() -> [EdwardsProjective; 2] {
    let d = BandersnatchConfig::COEFF_D;
    let a = BandersnatchConfig::COEFF_A;
    let sqrt_da = (d / a).sqrt().unwrap();

    let p1 = EdwardsProjective::new_unchecked(sqrt_da, Fq::zero(), Fq::one(), Fq::zero());
    let p2 = EdwardsProjective::new_unchecked(-sqrt_da, Fq::zero(), Fq::one(), Fq::zero());

    [p1, p2]
}

#[test]
fn fixed_test_vectors() {
    let expected_bit_string = [
        "4a2c7486fd924882bf02c6908de395122843e3e05264d7991e18e7985dad51e9",
        "43aa74ef706605705989e8fd38df46873b7eae5921fbed115ac9d937399ce4d5",
        "5e5f550494159f38aa54d2ed7f11a7e93e4968617990445cc93ac8e59808c126",
        "0e7e3748db7c5c999a7bcd93d71d671f1f40090423792266f94cb27ca43fce5c",
        "14ddaa48820cb6523b9ae5fe9fe257cbbd1f3d598a28e670a40da5d1159d864a",
        "6989d1c82b2d05c74b62fb0fbdf8843adae62ff720d370e209a7b84e14548a7d",
        "26b8df6fa414bf348a3dc780ea53b70303ce49f3369212dec6fbe4b349b832bf",
        "37e46072db18f038f2cc7d3d5b5d1374c0eb86ca46f869d6a95fc2fb092c0d35",
        "2c1ce64f26e1c772282a6633fac7ca73067ae820637ce348bb2c8477d228dc7d",
        "297ab0f5a8336a7a4e2657ad7a33a66e360fb6e50812d4be3326fab73d6cee07",
        "5b285811efa7a965bd6ef5632151ebf399115fcc8f5b9b8083415ce533cc39ce",
        "1f939fa2fd457b3effb82b25d3fe8ab965f54015f108f8c09d67e696294ab626",
        "3088dcb4d3f4bacd706487648b239e0be3072ed2059d981fe04ce6525af6f1b8",
        "35fbc386a16d0227ff8673bc3760ad6b11009f749bb82d4facaea67f58fc60ed",
        "00f29b4f3255e318438f0a31e058e4c081085426adb0479f14c64985d0b956e0",
        "3fa4384b2fa0ecc3c0582223602921daaa893a97b64bdf94dcaa504e8b7b9e5f",
    ];

    let mut points = vec![];
    let mut point = Element::prime_subgroup_generator();
    for (i, _) in expected_bit_string.into_iter().enumerate() {
        let byts = hex::encode(point.to_bytes());
        assert_eq!(byts, expected_bit_string[i], "index {i} does not match");

        points.push(point);
        point = Element(point.0.double())
    }
}

#[test]
fn ser_der_roundtrip() {
    let point = EdwardsProjective::generator();

    let two_torsion_point = two_torsion();

    let element1 = Element(point);
    let bytes1 = element1.to_bytes();

    let element2 = Element(point + two_torsion_point);
    let bytes2 = element2.to_bytes();

    assert_eq!(bytes1, bytes2);

    let got = Element::from_bytes(bytes1).expect("points are in the valid subgroup");

    assert!(got == element1);
    assert!(got == element2);
}
#[test]
fn check_infinity_does_not_pass_legendre() {
    // We cannot use the points at infinity themselves
    // as they have Z=0, which will panic when converting to
    // affine co-ordinates. So we create a point which is
    // the sum of the point at infinity and another point
    let point = points_at_infinity()[0];
    let gen = EdwardsProjective::generator();

    // Points at infinity should fail deserialization due to subgroup check
    let invalid_element = Element(point + gen + gen.double().double());

    assert!(
        Element::from_bytes(invalid_element.to_bytes()).is_err(),
        "point containing infinity should fail deserialization"
    );
}

#[test]
fn two_torsion_correct() {
    let two_torsion_point = two_torsion();
    assert!(!two_torsion_point.is_zero());

    let result = two_torsion_point.double();
    assert!(result.is_zero());

    let [inf1, inf2] = points_at_infinity();
    assert!(!inf1.is_zero());
    assert!(!inf2.is_zero());

    assert!(inf1.double().is_zero());
    assert!(inf2.double().is_zero());
}

/// Verifies that the hardcoded constant in `Element::zero_bytes()` matches
/// the canonical serialization of the identity element from `Element::zero()`.
#[test]
fn test_zero_commitment() {
    let zero_bytes = Element::zero_commitment();
    let element_zero = Element::zero().to_bytes_uncompressed();

    assert_eq!(
        zero_bytes, element_zero,
        "Element::zero_bytes() should equal Element::zero().to_bytes_uncompressed()"
    );
}

/// Verifies that Element::eq() rejects the invalid (0, 0) point as a failsafe.
///
/// The point (0, 0) is not on the Bandersnatch curve, but is especially dangerous
/// because it acts as an annihilator in group operations:
/// - (0, 0) + P = (0, 0) for any point P
/// - k × (0, 0) = (0, 0) for any scalar k
///
/// This test ensures that our PartialEq implementation correctly rejects (0, 0),
/// preventing it from trivially satisfying equality checks. This rejection violates
/// reflexivity (x ≠ x), which is why Element only implements PartialEq, not Eq.
#[test]
fn test_eq_failsafe() {
    // Construct the invalid (0, 0) point (bypassing validation via new_unchecked)
    let double_zero = EdwardsAffine::new_unchecked(Fq::ZERO, Fq::ZERO);
    let invalid_element = Element(double_zero.into());

    // Verify (0, 0) is rejected by is_zero() check
    assert!(!invalid_element.is_zero());

    // Verify PartialEq rejects (0, 0), even when compared to itself.
    // This breaks reflexivity (violating Eq trait requirements), but prevents
    // the dangerous (0, 0) point from participating in any equality-based logic.
    assert_ne!(invalid_element, invalid_element);
}
