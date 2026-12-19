use p3_field::PrimeCharacteristicRing;
use rand::{rngs::StdRng, Rng, SeedableRng};

use super::avx2::Tables;
use super::{gate, Kernel, Sampled, LANES};
use crate::storage_hash::{self as hash, Digest, Domain, F, WIDTH};

/// The kernel without its self-test, so a defect shows in the test that looks
/// for it; `None` on a CPU that cannot run it.
pub(crate) fn unchecked() -> Option<Kernel> {
    over(Tables::published())
}

/// A kernel with a wrong round constant that no self-test has refused.
pub(crate) fn wrong() -> Option<Kernel> {
    let [_, partial, _] = Tables::planted();
    over(partial)
}

fn over(tables: Tables) -> Option<Kernel> {
    match gate::untested(&gate::detected, tables) {
        Ok(token) => Some(Kernel::Avx2(token)),
        Err(refused) => {
            eprintln!("SKIPPED: this CPU cannot run the kernel: {refused:?}");
            None
        }
    }
}

pub(crate) fn random_digests(count: usize, seed: u64) -> Vec<Digest> {
    let mut rng = StdRng::seed_from_u64(seed);
    (0..count)
        .map(|_| std::array::from_fn(|_| F::new(rng.gen())))
        .collect()
}

#[test]
fn permutation_equals_the_scalar_one() {
    let Some(Kernel::Avx2(token)) = unchecked() else {
        return;
    };
    let mut rng = StdRng::seed_from_u64(1693);
    let mut states = vec![[F::ZERO; WIDTH], [F::ONE; WIDTH], [-F::ONE; WIDTH]];
    states.extend((0..10_005).map(|_| std::array::from_fn(|_| F::new(rng.gen()))));
    assert_eq!(states.len() % LANES, 0);
    for (group, states) in states.chunks_exact(LANES).enumerate() {
        let mut permuted: [[F; WIDTH]; LANES] = states.try_into().unwrap();
        token.permute(&mut permuted);
        for (lane, state) in states.iter().enumerate() {
            let mut expected = *state;
            hash::permute(&mut expected);
            assert_eq!(
                permuted[lane],
                expected,
                "permutation of state {}",
                group * LANES + lane
            );
        }
    }
}

#[test]
fn compress_and_fold_equal_generic_at_every_tail() {
    let Some(kernel) = unchecked() else {
        return;
    };
    for count in (0..=17).chain([1023, 1024, 1025]) {
        let left = random_digests(count, 1);
        let right = random_digests(count, 2);
        for domain in [Domain::Node, Domain::Column] {
            let mut expected = vec![hash::ZERO; count];
            hash::compress_many(&left, &right, &mut expected, domain);
            let mut out = vec![hash::ZERO; count];
            hash::compress_many_with(kernel, &left, &right, &mut out, domain);
            assert!(out == expected, "compress of {count} in {domain:?}");
        }
        let mut expected = left.clone();
        hash::fold_with(Kernel::Generic, &mut expected, &right);
        let mut columns = left;
        hash::fold_with(kernel, &mut columns, &right);
        assert!(columns == expected, "fold of {count}");
    }
}

#[test]
fn the_gate_needs_every_feature() {
    const FEATURES: [&str; 7] = ["avx2", "avx", "sse4.2", "sse4.1", "ssse3", "sse3", "popcnt"];
    if let Some(absent) = FEATURES.into_iter().find(|f| !gate::detected(f)) {
        eprintln!("this CPU lacks {absent}");
        assert!(matches!(Kernel::detect(), Kernel::Generic));
        assert_eq!(Kernel::reason(), format!("the CPU has no {absent}"));
        return;
    }
    assert!(gate::open(&|_| true, Tables::published()).is_ok());
    for missing in FEATURES {
        let opened = gate::open(&|feature| feature != missing, Tables::published());
        assert_eq!(
            opened.err(),
            Some(gate::Refused::Missing(missing)),
            "the gate without {missing}"
        );
    }
}

#[test]
fn the_self_test_rejects_a_wrong_constant() {
    if unchecked().is_none() {
        return;
    }
    for (kind, tables) in Tables::planted().into_iter().enumerate() {
        assert_eq!(
            gate::open(&gate::detected, tables).err(),
            Some(gate::Refused::Wrong("compress")),
            "a wrong constant in rounds of kind {kind}"
        );
    }
}

#[test]
fn a_wrong_result_turns_the_kernel_off() {
    let Some(kernel @ Kernel::Avx2(token)) = unchecked() else {
        return;
    };
    assert!(matches!(kernel.live(), Kernel::Avx2(_)));
    assert_eq!(kernel.lanes(), LANES);
    assert!(!kernel.is_off());
    token.turn_off("planted");
    assert!(kernel.is_off() && matches!(kernel.live(), Kernel::Generic));
    assert_eq!(kernel.lanes(), hash::packing_width());
}

#[test]
fn the_process_kernel_says_why_it_runs_and_goes_off_for_good() {
    if unchecked().is_none() {
        return;
    }
    assert!(matches!(Kernel::detect(), Kernel::Avx2(_)));
    assert_eq!(Kernel::reason(), super::PASSED);
    Kernel::distrust("planted");
    assert!(matches!(Kernel::detect(), Kernel::Generic), "KERNEL-OFF");
    assert!(Kernel::reason().starts_with("switched off"));
}

#[test]
fn one_digest_in_1025_is_checked_whatever_the_calls_and_in_every_lane() {
    for count in [8, 16, 512, 1000, 1024] {
        std::thread::spawn(move || {
            let mut checked = Vec::new();
            let mut lanes = [0; LANES];
            for call in 0..(64 * gate::SAMPLE).div_ceil(count) {
                if let Some(at) = gate::sample(Sampled::Compress, count) {
                    assert!(at < count);
                    checked.push(call * count + at);
                    lanes[at % LANES] += 1;
                }
                // The other operation has a sample of its own.
                assert_eq!(
                    gate::sample(Sampled::Fold, gate::SAMPLE - 1).is_some(),
                    call % gate::SAMPLE != gate::SAMPLE - 1
                );
            }
            let expected: Vec<_> = (0..checked.len()).map(|i| i * gate::SAMPLE).collect();
            assert!(
                checked.len() >= 64 && checked == expected,
                "SAMPLED in {count}"
            );
            assert!(lanes.iter().all(|&lane| lane >= 8), "{lanes:?} in {count}");
        })
        .join()
        .unwrap();
    }
}

#[test]
fn many_compressions_gone_wrong_are_done_again() {
    for after in [0, 1000, 3000] {
        let Some(kernel) = unchecked() else {
            return;
        };
        let (left, right) = (random_digests(5000, 1), random_digests(5000, 2));
        let mut expected = vec![hash::ZERO; 5000];
        hash::compress_many(&left, &right, &mut expected, Domain::Node);
        kernel.plant_fault(Sampled::Compress, after);
        let mut out = vec![hash::ZERO; 5000];
        hash::compress_many_with(kernel, &left, &right, &mut out, Domain::Node);
        assert!(kernel.is_off() && out == expected, "wrong after {after}");
    }
}
