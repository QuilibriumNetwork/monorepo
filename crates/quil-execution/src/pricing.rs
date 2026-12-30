//! Shared deterministic QUIL fee arithmetic for execution and fee estimation.
//! Estimates require the executor's pricing snapshot; a shard-info summary is
//! not a substitute for that snapshot. Frame inclusion can change the price.

use num_bigint::BigInt;
use num_traits::{One, ToPrimitive, Zero};
pub use quil_types::consensus::ShardRewardDivisor;
use quil_types::error::Result;

/// Shopspring-equivalent working precision: 53 bits.
pub const POMW_SCALE_BITS: u32 = 53;

/// The hard-coded PoMW numerator from
/// `proof_of_meaningful_work.go:95`:
/// `1_125_899_906_842_624 = 2^50`, i.e. the world-state divisor
/// (1 MB = 2^20) scaled by the bytes-in-a-GB (2^30). Go inverts the
/// relation ahead of time for fewer steps and higher precision.
pub const POMW_NUMERATOR: u64 = 1_125_899_906_842_624;

/// QUIL token units: 8_000_000_000 (8 billion sub-units per QUIL).
pub const QUIL_TOKEN_UNITS: u64 = 8_000_000_000;

/// Network selector of mainnet, the only network priced on the PoMW curve.
pub const MAINNET_NETWORK: u8 = 0;

/// Charge per byte of state growth on every non-mainnet network, before the
/// fee-multiplier vote. The PoMW curve is only meaningful at mainnet's world
/// size; a young test network would otherwise price growth beyond any reward.
pub const NON_MAINNET_UNITS_PER_BYTE: u64 = 1;

/// The `u8` network selector of a 32-byte network identifier (big-endian zero
/// extension, see `confidential::transfer::network_identifier`). `None` if
/// the identifier is not such an extension.
pub fn network_selector(identifier: &[u8]) -> Option<u8> {
    let (prefix, last) = identifier.split_at(identifier.len().checked_sub(1)?);
    (identifier.len() == 32 && prefix.iter().all(|b| *b == 0)).then_some(last[0])
}

/// The generation [`pomw_basis`] prices `difficulty` at: the number of
/// 10_000-factor reductions from `difficulty` to below 10_000. Issuance
/// depends on difficulty only through it.
pub fn pomw_generation(difficulty: u64) -> u32 {
    // Count generations: loop `difflog /= 10000` until < 10000.
    let mut difflog = difficulty;
    let mut generation: u32 = 0;
    while difflog >= 10_000 {
        difflog /= 10_000;
        generation += 1;
    }
    generation
}

/// Compute the PoMW basis: `(POMW_NUMERATOR / world_state_bytes) ^
/// (1/2^generation)` x `units`, where `generation` is the number of
/// 10_000-factor reductions from `difficulty` to 0.
///
/// Returns `BigInt::zero()` for degenerate inputs (world_state_bytes = 0).
pub fn pomw_basis(difficulty: u64, world_state_bytes: u64, units: u64) -> BigInt {
    if world_state_bytes == 0 {
        return BigInt::zero();
    }

    let generation = pomw_generation(difficulty);

    // Scaled normalized value: POMW_NUMERATOR / world_state_bytes,
    // multiplied by 2^(2^generation * POMW_SCALE_BITS) so the
    // integer nth-root preserves ~53 bits of fractional precision.
    // For generation=0 the exponent is 0 and we skip the root
    // entirely; for generation=1 it's a square root of the scaled
    // value; for generation=k it's the 2^k-th root.
    let numerator = BigInt::from(POMW_NUMERATOR);
    let denominator = BigInt::from(world_state_bytes);

    if generation == 0 {
        // Pure division by world_state_bytes, no root. Matches
        // `result ^ (1/1) == result`.
        let normalized = &numerator / &denominator;
        return &normalized * BigInt::from(units);
    }

    // Root exponent: 2^generation.
    let exp_denom: u32 = 1u32 << generation;
    // Total pre-root scaling: multiply normalized by 2^(exp_denom *
    // POMW_SCALE_BITS) so the nth-root preserves precision bits.
    let pre_scale_bits: u32 = exp_denom * POMW_SCALE_BITS;
    let pre_scale = BigInt::one() << pre_scale_bits;

    let scaled = (&numerator << pre_scale_bits) / &denominator;
    let rooted = scaled.nth_root(exp_denom);

    // After the root, the result has `POMW_SCALE_BITS` fractional
    // bits. Multiply by units, then shift right to remove them.
    let mul = &rooted * BigInt::from(units);
    let _ = pre_scale; // kept for clarity; shift is equivalent
    mul >> POMW_SCALE_BITS
}

/// The PoMW basis in QUIL units of a frame priced at `difficulty` and
/// `world_state_bytes`, as frame execution carries it
/// (`FrameExecutionContext::pomw_basis`): the application creation floor is a
/// quarter of it. At most `POMW_NUMERATOR * QUIL_TOKEN_UNITS`, so it always
/// fits.
pub fn frame_pomw_basis(difficulty: u64, world_state_bytes: u64) -> Result<u128> {
    pomw_basis(difficulty, world_state_bytes, QUIL_TOKEN_UNITS)
        .to_u128()
        .ok_or_else(|| {
            quil_types::error::QuilError::InvalidArgument(
                "PoMW basis outside the u128 range".into(),
            )
        })
}

/// The world's byte chunks under [`ShardRewardDivisor::ByteChunks`]: a shard
/// holding `S` of the world's `W` bytes holds `K x S / W` chunks, and its
/// reward is divided by the square root of that, at least one.
pub const SHARE_DIVISOR_CHUNKS: u64 = 1024;

/// PoMW reward for one allocation's ring, before dividing among its eight
/// prover slots. This is the issuance arithmetic: retain 53 fractional bits
/// for the divisor's square root, fuse divisions, and truncate only at the
/// end. `DataObjects` divides by sqrt(data_shards); `ByteChunks` by
/// max(1, sqrt(SHARE_DIVISOR_CHUNKS x state_size / world_bytes)).
/// Rings above 62 retain issuance's historical clamp. Nonpositive sizes,
/// basis or world size and zero data-shard counts have no reward.
pub fn allocation_ring_reward(
    basis: &BigInt,
    state_size: &BigInt,
    world_bytes: &BigInt,
    ring: u8,
    data_shards: u64,
    divisor: ShardRewardDivisor,
) -> BigInt {
    if basis <= &BigInt::zero()
        || state_size <= &BigInt::zero()
        || world_bytes <= &BigInt::zero()
        || data_shards == 0
    {
        return BigInt::zero();
    }
    let ring_divisor = BigInt::from(1u64 << (u32::from(ring.min(62)) + 1));
    let sqrt = match divisor {
        ShardRewardDivisor::DataObjects => {
            (BigInt::from(data_shards) << (2 * POMW_SCALE_BITS)).sqrt()
        }
        ShardRewardDivisor::ByteChunks => {
            let scaled = BigInt::from(SHARE_DIVISOR_CHUNKS) * state_size;
            let chunks = (scaled << (2 * POMW_SCALE_BITS)) / world_bytes;
            chunks.sqrt().max(BigInt::one() << POMW_SCALE_BITS)
        }
    };
    let numerator = (state_size * basis) << POMW_SCALE_BITS;
    numerator / (world_bytes * ring_divisor * sqrt)
}

/// Project one prover slot's share using the same allocation arithmetic as
/// issuance. Even a partially filled ring splits its reward by eight.
/// Callers supply the confirmed ring for a holding or predicted ring for a
/// candidate; this function does not infer membership or eligibility.
pub fn allocation_prover_reward(
    basis: &BigInt,
    state_size: &BigInt,
    world_bytes: &BigInt,
    ring: u8,
    data_shards: u64,
    divisor: ShardRewardDivisor,
) -> BigInt {
    allocation_ring_reward(basis, state_size, world_bytes, ring, data_shards, divisor) / 8
}

/// Scaled baseline fee. Mirror of
/// `node/consensus/reward/baseline_fee.go::GetBaselineFee`.
///
/// The math is:
/// ```text
/// current = pomw_basis(difficulty, world_state_bytes, units)
/// affected = pomw_basis(difficulty, world_state_bytes + total_added, units)
/// delta = current - affected
/// lhs = delta^2 / world_state_bytes
/// rhs = total_added
/// result = max(lhs, rhs)
/// ```
pub fn get_baseline_fee(
    difficulty: u64,
    world_state_bytes: u64,
    total_added: u64,
    units: u64,
) -> BigInt {
    let current = pomw_basis(difficulty, world_state_bytes, units);
    let affected = pomw_basis(difficulty, world_state_bytes + total_added, units);
    let delta = &current - &affected;

    if world_state_bytes == 0 {
        return BigInt::from(total_added);
    }
    let num = &delta * &delta;
    let denom = BigInt::from(world_state_bytes);
    let lhs = num / denom;
    let rhs = BigInt::from(total_added);
    if lhs >= rhs {
        lhs
    } else {
        rhs
    }
}

/// Shared frame-execution pricing conversion. Do not truncate a BigInt cost,
/// substitute a default for overflow, or let world-state addition wrap.
/// `vote` is one for global frames and the existing multiplier vote for app frames.
/// `world_state_bytes` must be the network size certified by global consensus
/// (the anchored global frame's `world_state_size`), never a local CRDT size.
pub fn fee_multiplier_for_cost(
    network: u8,
    difficulty: u64,
    world_state_bytes: u64,
    cost: &BigInt,
    vote: u64,
) -> Result<BigInt> {
    if cost.is_zero() {
        return Ok(BigInt::zero());
    }
    let invalid = || {
        quil_types::error::QuilError::InvalidArgument(
            "fee cost is outside the supported u64 state-size range".into(),
        )
    };
    let added = cost.to_u64().ok_or_else(invalid)?;
    world_state_bytes.checked_add(added).ok_or_else(invalid)?;
    if network != MAINNET_NETWORK {
        return Ok(BigInt::from(NON_MAINNET_UNITS_PER_BYTE) * BigInt::from(vote));
    }
    let baseline = get_baseline_fee(difficulty, world_state_bytes, added, QUIL_TOKEN_UNITS);
    // An integral price per cost unit must cover the baseline when multiplied
    // back by the cost. Flooring here undercharges every non-divisible case.
    // BigInt keeps the ceiling addition exact even at the u64 cost boundary.
    let per_unit = (baseline + cost - BigInt::one()) / cost;
    Ok(per_unit * BigInt::from(vote))
}

/// Conservative fee budget for a standalone operation whose eventual encoded
/// cost is in `1..=payload_limit`, at a fixed pricing snapshot and vote.
///
/// Native proof lengths need not be known before selecting inputs and binding
/// the fee. Baseline(c) is nondecreasing in c: the PoMW basis is nonincreasing
/// with positive world size, so its nonnegative squared decrease is nondecreasing.
/// At zero world size the baseline is exactly the cost.
/// Integer ceiling adds at most c-1 units to baseline(c). Thus this bound covers
/// every permitted cost, including rounding. It is not an inclusion guarantee,
/// a mixed-bundle quote, or permission to debit the wallet automatically.
pub fn fee_budget_for_payload_limit(
    network: u8,
    difficulty: u64,
    world_state_bytes: u64,
    payload_limit: u64,
    vote: u64,
) -> Result<BigInt> {
    if payload_limit == 0 {
        return Ok(BigInt::zero());
    }
    world_state_bytes
        .checked_add(payload_limit)
        .ok_or_else(|| {
            quil_types::error::QuilError::InvalidArgument(
                "fee payload limit exceeds state-size range".into(),
            )
        })?;
    if network != MAINNET_NETWORK {
        return Ok(BigInt::from(payload_limit)
            * BigInt::from(NON_MAINNET_UNITS_PER_BYTE)
            * BigInt::from(vote));
    }
    let baseline = get_baseline_fee(
        difficulty,
        world_state_bytes,
        payload_limit,
        QUIL_TOKEN_UNITS,
    );
    Ok((baseline + BigInt::from(payload_limit - 1)) * BigInt::from(vote))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocation_reward_vectors_cover_fractional_roots_and_rounding() {
        // Independent integer expectations: basis=1600, size=world gives
        // floor(800/sqrt(shards)) ring units, then eight prover slots.
        for (shards, ring_reward, prover_reward) in [
            (1, 800, 100),
            (2, 565, 70),
            (3, 461, 57),
            (4, 400, 50),
            (5, 357, 44),
            (7, 302, 37),
            (9, 266, 33),
        ] {
            assert_eq!(
                allocation_ring_reward(&1600.into(), &100.into(), &100.into(), 0, shards, OBJECTS),
                ring_reward.into()
            );
            assert_eq!(
                allocation_prover_reward(
                    &1600.into(),
                    &100.into(),
                    &100.into(),
                    0,
                    shards,
                    OBJECTS
                ),
                prover_reward.into()
            );
        }
        // Dividing size*basis/world first loses a reward unit here.
        assert_eq!(
            allocation_prover_reward(&229.into(), &1.into(), &10.into(), 0, 2, OBJECTS),
            1.into()
        );
    }

    const OBJECTS: ShardRewardDivisor = ShardRewardDivisor::DataObjects;
    const CHUNKS: ShardRewardDivisor = ShardRewardDivisor::ByteChunks;

    /// A snapshot of mainnet (2026-12-18): 81,496,773,413 bytes in 165 data
    /// shards of 738,782 objects of 668 bytes on average, priced in the
    /// square-root generation.
    const SNAPSHOT_WORLD: u64 = 81_496_773_413;
    const MEAN_OBJECTS: u64 = 738_782;
    const OBJECT_BYTES: u64 = 668;

    fn snapshot_basis() -> BigInt {
        pomw_basis(50_000, SNAPSHOT_WORLD, QUIL_TOKEN_UNITS)
    }

    /// Below the share divisor epoch issuance is today's, to the unit: golden
    /// values from the code before the divisor existed.
    #[test]
    fn data_objects_divisor_keeps_todays_issuance() {
        let basis = snapshot_basis();
        assert_eq!(basis, BigInt::from(940_307_004_511u64));
        let world = BigInt::from(SNAPSHOT_WORLD);
        let mean = BigInt::from(SNAPSHOT_WORLD / 165);
        for (ring, expected) in [(0, 3_315_107u64), (3, 414_388)] {
            assert_eq!(
                allocation_ring_reward(&basis, &mean, &world, ring, MEAN_OBJECTS, OBJECTS),
                BigInt::from(expected),
                "ring {ring}"
            );
        }
        assert_eq!(
            allocation_prover_reward(&basis, &mean, &world, 0, MEAN_OBJECTS, OBJECTS),
            BigInt::from(3_315_107u64 / 8)
        );
    }

    /// The design's table at K = 1024: below one chunk (W/K bytes) a group
    /// of k objects earns k times one object; a mean shard of the snapshot
    /// earns 345 times what it earns by its object count.
    #[test]
    fn byte_chunk_divisor_matches_the_design_table() {
        let basis = snapshot_basis();
        let world = BigInt::from(SNAPSHOT_WORLD);
        let pay =
            |bytes: u64| allocation_ring_reward(&basis, &BigInt::from(bytes), &world, 0, 1, CHUNKS);
        let one = pay(OBJECT_BYTES);
        assert_eq!(one, BigInt::from(3_853));
        for (k, expected) in [(4u64, 15_414u64), (16, 61_658), (64, 246_635)] {
            let group = pay(k * OBJECT_BYTES);
            assert_eq!(group, BigInt::from(expected), "k {k}");
            // k times one object, up to one unit of truncation per object.
            assert!(group >= &one * k && group <= (&one + 1) * k, "k {k}");
        }

        let mean = BigInt::from(SNAPSHOT_WORLD / 165);
        let chunked = allocation_ring_reward(&basis, &mean, &world, 0, MEAN_OBJECTS, CHUNKS);
        assert_eq!(chunked, BigInt::from(1_143_793_764u64));
        let today = allocation_ring_reward(&basis, &mean, &world, 0, MEAN_OBJECTS, OBJECTS);
        assert_eq!(&chunked / &today, BigInt::from(345), "x345 at the snapshot");
        // Ring halving and the eight slots are unchanged.
        assert_eq!(
            allocation_ring_reward(&basis, &mean, &world, 3, MEAN_OBJECTS, CHUNKS),
            BigInt::from(142_974_220u64)
        );
        assert_eq!(
            allocation_prover_reward(&basis, &mean, &world, 0, MEAN_OBJECTS, CHUNKS),
            chunked / 8
        );
    }

    /// Below one chunk the divisor is one: pay is linear in the shard's
    /// bytes and never above the undivided curve; from one chunk it grows as
    /// the square root of the shard's bytes.
    #[test]
    fn byte_chunk_divisor_floors_at_one_chunk() {
        let basis = BigInt::one() << 60;
        // Half a chunk of a 2,048-byte world: basis x 1/2048 / 2.
        assert_eq!(
            allocation_ring_reward(&basis, &1.into(), &2048.into(), 0, 1, CHUNKS),
            &basis / 4096
        );
        let world = BigInt::from(SNAPSHOT_WORLD);
        let chunk = SNAPSHOT_WORLD / SHARE_DIVISOR_CHUNKS;
        let pay = |bytes: u64| {
            allocation_ring_reward(
                &snapshot_basis(),
                &BigInt::from(bytes),
                &world,
                0,
                1,
                CHUNKS,
            )
        };
        assert_eq!(pay(chunk / 2) * 2 + 1, pay(chunk));
        // Four chunks: four times the bytes, twice the pay.
        assert_eq!(pay(chunk), BigInt::from(459_134_275u64));
        assert_eq!(pay(4 * chunk), BigInt::from(918_268_554u64));
        // Data objects never enter it.
        assert_eq!(
            allocation_ring_reward(&basis, &1.into(), &2048.into(), 0, u64::MAX, CHUNKS),
            &basis / 4096
        );
    }

    #[test]
    fn allocation_reward_boundaries_and_monotonicity() {
        for (basis, size, world, shards) in [
            (0, 1, 1, 1),
            (1, 0, 1, 1),
            (1, 1, 0, 1),
            (1, 1, 1, 0),
            (-1, 1, 1, 1),
            (1, 1, -1, 1),
        ] {
            for divisor in [OBJECTS, CHUNKS] {
                assert!(allocation_ring_reward(
                    &basis.into(),
                    &size.into(),
                    &world.into(),
                    0,
                    shards,
                    divisor
                )
                .is_zero());
            }
        }
        let basis = BigInt::one() << 100;
        // Preserve issuance's ring clamp, including unusual legacy inputs.
        for ring in [62, 63, 255] {
            assert_eq!(
                allocation_ring_reward(&basis, &1.into(), &1.into(), ring, 1, OBJECTS),
                BigInt::one() << 37
            );
        }
        let mut previous =
            allocation_prover_reward(&basis, &100.into(), &1000.into(), 0, 1, OBJECTS);
        for count in 2..=256 {
            let next =
                allocation_prover_reward(&basis, &100.into(), &1000.into(), 0, count, OBJECTS);
            assert!(next <= previous, "count={count}");
            previous = next;
        }
    }

    #[test]
    fn payload_budget_covers_every_cost_at_the_same_snapshot() {
        for difficulty in [5_000, 50_000, 100_000_000] {
            for world in [0, 1, 1 << 20, 1 << 30] {
                for vote in [0, 1, 100] {
                    let budget =
                        fee_budget_for_payload_limit(MAINNET_NETWORK, difficulty, world, 128, vote)
                            .unwrap();
                    for size in 1..=128u64 {
                        let cost = BigInt::from(size);
                        let charge = fee_multiplier_for_cost(
                            MAINNET_NETWORK,
                            difficulty,
                            world,
                            &cost,
                            vote,
                        )
                        .unwrap()
                            * cost;
                        assert!(
                            budget >= charge,
                            "difficulty={difficulty} world={world} vote={vote} size={size}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn non_mainnet_prices_growth_at_a_small_fixed_rate() {
        for network in [1u8, 2, 255] {
            for world in [0, 1, 1 << 20, 1 << 40] {
                let multiplier =
                    fee_multiplier_for_cost(network, 50_000, world, &BigInt::from(16_053), 1)
                        .unwrap();
                assert_eq!(multiplier, BigInt::from(NON_MAINNET_UNITS_PER_BYTE));
                assert_eq!(
                    fee_multiplier_for_cost(network, 50_000, world, &BigInt::from(16_053), 7)
                        .unwrap(),
                    multiplier * 7
                );
                let budget = fee_budget_for_payload_limit(network, 50_000, world, 128, 3).unwrap();
                for size in 1..=128u64 {
                    let cost = BigInt::from(size);
                    assert!(
                        budget
                            >= fee_multiplier_for_cost(network, 50_000, world, &cost, 3).unwrap()
                                * cost
                    );
                }
            }
            assert!(fee_multiplier_for_cost(network, 50_000, u64::MAX, &BigInt::one(), 1).is_err());
        }
        // Mainnet keeps the PoMW curve: a 1 MB world prices 16 KB far above
        // the fixed rate.
        assert!(
            fee_multiplier_for_cost(MAINNET_NETWORK, 50_000, 1 << 20, &BigInt::from(16_053), 1)
                .unwrap()
                > BigInt::from(NON_MAINNET_UNITS_PER_BYTE)
        );
    }

    #[test]
    fn payload_budget_checks_bounds_and_recorded_transaction_sizes() {
        assert_eq!(
            fee_budget_for_payload_limit(MAINNET_NETWORK, 50_000, u64::MAX, 0, 1).unwrap(),
            BigInt::zero()
        );
        assert!(fee_budget_for_payload_limit(MAINNET_NETWORK, 50_000, u64::MAX, 1, 1).is_err());
        let limit = (1 << 20) - 1;
        for world in [0, 1 << 30] {
            let budget =
                fee_budget_for_payload_limit(MAINNET_NETWORK, 50_000, world, limit, 100).unwrap();
            for size in [1, 195_907, 198_948, 200_771, 256 * 1024, limit] {
                let cost = BigInt::from(size);
                assert!(
                    budget
                        >= fee_multiplier_for_cost(MAINNET_NETWORK, 50_000, world, &cost, 100)
                            .unwrap()
                            * cost
                );
            }
        }
    }
}

/// Inputs actually used by a durably materialized global frame while QUIL was
/// eligible for uncovered-application execution. Advisory, not consensus state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalQuilFeeSnapshot {
    pub frame_number: u64,
    pub difficulty: u64,
    pub world_state_bytes: u64,
}

/// Pricing inputs observed during an application frame's successful state commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppFeeSnapshot {
    pub application: [u8; 32],
    pub frame_number: u64,
    pub global_frame_number: u64,
    pub difficulty: u64,
    pub world_state_bytes: u64,
    pub fee_multiplier_vote: u64,
}
