//! Storage hashing eight lanes at a time on a CPU with AVX2, in a binary
//! built for any x86-64 CPU. [`crate::storage_hash`] picks its SIMD width
//! when it is compiled, so a generic build hashes one lane at a time; this
//! kernel is compiled for AVX2 whatever the build and chosen at run time.
//!
//! [`Kernel::detect`] is the only way to it: each CPU feature the kernel
//! needs is there and a self-test matched the generic hash. Every result is
//! the generic one, element for element. Verifiers never use it.

/// Lanes the kernel hashes together.
pub(crate) const LANES: usize = 8;
/// Parents a label absorbs: the DRG's in its own layer, then the expander's
/// in the layer below.
#[cfg(target_arch = "x86_64")]
const PARENTS: usize = 14;
#[cfg(target_arch = "x86_64")]
const DRG_PARENTS: usize = 6;

/// What a storage producer hashes with.
#[derive(Clone, Copy)]
pub enum Kernel {
    /// [`crate::storage_hash`] as compiled.
    Generic,
    /// The AVX2 kernel, its gate passed.
    Avx2(Token),
}

/// One member's part of a label block.
// Only the AVX2 kernel reads it.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) struct Lane<'a> {
    pub key: &'a crate::storage_hash::Digest,
    /// The parents of this lane's nodes in the block, 14 each. A lane that
    /// ends within or before the block has fewer, or none.
    pub rows: &'a [u32],
    /// The whole layer below.
    pub below: &'a [crate::storage_hash::Digest],
    /// The whole layer being labelled, done up to the block.
    pub layer: &'a mut [crate::storage_hash::Digest],
}

/// What the kernel computes. Folds and tree nodes are sampled, each apart;
/// labels are checked in every block by who asks for them.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub enum Sampled {
    Fold,
    Compress,
    #[cfg(any(test, feature = "test-utils"))]
    Label,
}

/// Why the AVX2 kernel runs, when it does.
#[cfg(target_arch = "x86_64")]
const PASSED: &str = "the CPU has every feature it needs and its self-test passed";

impl Kernel {
    /// The fastest kernel this process may use, checked once. A CPU without
    /// it, a failed self-test or a wrong result since gives the generic one.
    pub fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        if let Ok(token) = gate::checked() {
            return Self::Avx2(*token).live();
        }
        Self::Generic
    }

    /// Why [`Self::detect`] gives the kernel it does.
    pub fn reason() -> String {
        #[cfg(target_arch = "x86_64")]
        match gate::checked() {
            Ok(token) if token.is_on() => PASSED.into(),
            Ok(_) => "switched off until a restart after a wrong result".into(),
            Err(refused) => refused.to_string(),
        }
        #[cfg(not(target_arch = "x86_64"))]
        "no kernel but the generic one on this architecture".into()
    }

    /// Hash with the generic kernel from now on: a result of this process
    /// was wrong, as `why` says, and the AVX2 kernel may have made it.
    pub fn distrust(why: &'static str) {
        if let Self::Avx2(token) = Self::detect() {
            token.turn_off(why);
        }
    }

    /// What `work` gives with this kernel, or with the generic one should
    /// this one go off before the work ends, here or on another thread.
    pub(crate) fn trusted<R>(self, mut work: impl FnMut(Self) -> R) -> R {
        let kernel = self.live();
        let result = work(kernel);
        if !kernel.is_off() {
            return result;
        }
        drop(result);
        work(Self::Generic)
    }

    /// From `after` more digests of `operation` on, get each one wrong.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn plant_fault(self, operation: Sampled, after: usize) {
        #[cfg(target_arch = "x86_64")]
        if let Self::Avx2(token) = self {
            token.plant_fault(operation, after);
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = (operation, after);
    }

    /// Whether it is the AVX2 kernel, turned off since.
    pub(crate) fn is_off(self) -> bool {
        matches!(self, Self::Avx2(token) if !token.is_on())
    }

    /// Itself, or the generic kernel once this one gave a wrong result.
    pub(crate) fn live(self) -> Self {
        match self {
            Self::Avx2(token) if token.is_on() => self,
            _ => Self::Generic,
        }
    }

    /// Labels one thread computes together.
    pub(crate) fn lanes(self) -> usize {
        match self.live() {
            Self::Generic => crate::storage_hash::packing_width(),
            Self::Avx2(_) => LANES,
        }
    }

    /// Whether both hash alike: labels batch only with their own kernel's.
    pub(crate) fn same(self, other: Self) -> bool {
        match (self, other) {
            (Self::Generic, Self::Generic) => true,
            (Self::Avx2(a), Self::Avx2(b)) => a.same(b),
            _ => false,
        }
    }
}

impl std::fmt::Debug for Kernel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Generic => "generic",
            Self::Avx2(_) => "avx2",
        })
    }
}

#[cfg(target_arch = "x86_64")]
pub use gate::Token;

/// No kernel but the generic one on this architecture.
#[cfg(not(target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct Token(std::convert::Infallible);

#[cfg(not(target_arch = "x86_64"))]
mod absent {
    use super::{Lane, Token};
    use crate::storage_hash::{Digest, Domain};

    impl Token {
        pub(super) fn is_on(self) -> bool {
            match self.0 {}
        }
        pub(super) fn same(self, _: Self) -> bool {
            match self.0 {}
        }
        pub(crate) fn turn_off(self, _: &'static str) {
            match self.0 {}
        }
        pub(crate) fn compress(
            self,
            _: &[Digest],
            _: &[Digest],
            _: usize,
            _: &mut [Digest],
            _: Domain,
        ) {
            match self.0 {}
        }
        pub(crate) fn fold(self, _: &mut [Digest], _: &[Digest]) {
            match self.0 {}
        }
        pub(crate) fn label_block(self, _: &mut [Lane<'_>], _: usize, _: usize) {
            match self.0 {}
        }
    }
}

/// Who may use the kernel, and its safe entry points.
#[cfg(target_arch = "x86_64")]
mod gate {
    use std::cell::Cell;
    #[cfg(any(test, feature = "test-utils"))]
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{avx2, Lane, Sampled, DRG_PARENTS, LANES, PARENTS};
    use crate::sdr::SdrParams;
    use crate::storage_hash::{self as hash, Digest, Domain, F};

    /// Every feature the compiler may use in the kernel: AVX2 and all it
    /// implies. A masked or virtual CPU can have one without another.
    const REQUIRED: [&str; 7] = ["avx2", "avx", "sse4.2", "sse4.1", "ssse3", "sse3", "popcnt"];

    /// Leave to call the kernel: one exists only where the CPU has each of
    /// [`REQUIRED`].
    #[derive(Clone, Copy)]
    pub struct Token(&'static Engine);

    struct Engine {
        tables: avx2::Tables,
        /// Set for good by a wrong result.
        off: AtomicBool,
        /// Digests of each [`Sampled`] operation still right.
        #[cfg(any(test, feature = "test-utils"))]
        right: [AtomicUsize; 3],
    }

    /// Most digests hashed between two looks at the sample.
    const BLOCK: usize = 1024;
    /// One digest in this many is checked against the generic hash: more
    /// than a block, which thus holds one at most, and odd, so that the
    /// checked digests visit every lane.
    pub(super) const SAMPLE: usize = BLOCK + 1;

    thread_local! {
        /// Digests until the next one this thread checks, by operation. A
        /// thread checks its first.
        static NEXT: [Cell<usize>; 2] = const { [const { Cell::new(0) }; 2] };
    }

    /// Which of the next `count` digests of `operation` to check, if any.
    pub(super) fn sample(operation: Sampled, count: usize) -> Option<usize> {
        NEXT.with(|next| {
            let next = &next[operation as usize];
            let at = next.get();
            let due = at < count;
            next.set(if due { at + SAMPLE } else { at } - count);
            due.then_some(at)
        })
    }

    const WRONG_FOLD: &str = "a column digest differs from the generic one; one in 1,025 is \
         checked, which finds a kernel or CPU that computes wrongly, not a single wrong digest";
    const WRONG_PARENT: &str = "a tree node differs from the generic one; one in 1,025 is \
         checked, which finds a kernel or CPU that computes wrongly, not a single wrong node";

    /// Why the gate stays shut.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Refused {
        Missing(&'static str),
        /// The operation whose result is not the generic one.
        Wrong(&'static str),
    }

    impl std::fmt::Display for Refused {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Missing(feature) => write!(f, "the CPU has no {feature}"),
                Self::Wrong(operation) => {
                    write!(f, "the AVX2 kernel failed its self-test: {operation}")
                }
            }
        }
    }

    /// The gate's answer for this process, found and logged once.
    pub(super) fn checked() -> &'static Result<Token, Refused> {
        static CHECKED: std::sync::OnceLock<Result<Token, Refused>> = std::sync::OnceLock::new();
        CHECKED.get_or_init(|| {
            let checked = open(&detected, avx2::Tables::published());
            match &checked {
                Ok(_) => tracing::info!(
                    kernel = "avx2",
                    reason = super::PASSED,
                    "storage hashing kernel chosen"
                ),
                Err(reason @ Refused::Missing(_)) => {
                    tracing::info!(kernel = "generic", %reason, "storage hashing kernel chosen")
                }
                Err(reason @ Refused::Wrong(_)) => tracing::warn!(
                    kernel = "generic",
                    %reason,
                    action = "check this host's CPU and memory",
                    "storage hashing kernel chosen"
                ),
            }
            checked
        })
    }

    pub(super) fn detected(feature: &str) -> bool {
        match feature {
            "avx2" => is_x86_feature_detected!("avx2"),
            "avx" => is_x86_feature_detected!("avx"),
            "sse4.2" => is_x86_feature_detected!("sse4.2"),
            "sse4.1" => is_x86_feature_detected!("sse4.1"),
            "ssse3" => is_x86_feature_detected!("ssse3"),
            "sse3" => is_x86_feature_detected!("sse3"),
            "popcnt" => is_x86_feature_detected!("popcnt"),
            _ => false,
        }
    }

    /// A token for a kernel over `tables` that passed every check. `has` may
    /// hide a feature this CPU has, never claim one it lacks: a feature
    /// counts only when [`detected`] agrees.
    pub(super) fn open(has: &dyn Fn(&str) -> bool, tables: avx2::Tables) -> Result<Token, Refused> {
        let token = untested(has, tables)?;
        match self_test(token) {
            None => Ok(token),
            Some(operation) => Err(Refused::Wrong(operation)),
        }
    }

    /// [`open`] without the self-test.
    pub(super) fn untested(
        has: &dyn Fn(&str) -> bool,
        tables: avx2::Tables,
    ) -> Result<Token, Refused> {
        for feature in REQUIRED {
            if !has(feature) || !detected(feature) {
                return Err(Refused::Missing(feature));
            }
        }
        // Leaked once in a process: the gate is checked once.
        Ok(Token(Box::leak(Box::new(Engine {
            tables,
            off: AtomicBool::new(false),
            #[cfg(any(test, feature = "test-utils"))]
            right: [const { AtomicUsize::new(usize::MAX) }; 3],
        }))))
    }

    impl Token {
        pub(super) fn is_on(self) -> bool {
            !self.0.off.load(Ordering::Relaxed)
        }

        pub(super) fn same(self, other: Self) -> bool {
            std::ptr::eq(self.0, other.0)
        }

        /// Generic from now on, `why` said once.
        pub(crate) fn turn_off(self, why: &'static str) {
            if !self.0.off.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    why,
                    action = "check this host's CPU and memory",
                    "the AVX2 storage kernel is off until a restart: the work under way with it \
                     is done again without it, and storage work goes on more slowly"
                );
            }
        }

        /// Compress `left[i * step]` with `right[i * step]` into `out[i]`.
        /// Sampled: a wrong result turns the kernel off, and the caller drops
        /// the output of one that is off ([`super::Kernel::trusted`]).
        pub(crate) fn compress(
            self,
            left: &[Digest],
            right: &[Digest],
            step: usize,
            out: &mut [Digest],
            domain: Domain,
        ) {
            for (block, out) in out.chunks_mut(BLOCK).enumerate() {
                let start = block * BLOCK * step;
                let (left, right) = (&left[start..], &right[start..]);
                self.compress_unsampled(left, right, step, out, domain);
                #[cfg(any(test, feature = "test-utils"))]
                self.spoil(Sampled::Compress, out);
                // Fewer are hashed by the generic hash.
                if out.len() < LANES {
                    continue;
                }
                if let Some(i) = sample(Sampled::Compress, out.len()) {
                    if out[i] != hash::compress(&left[i * step], &right[i * step], domain) {
                        self.turn_off(WRONG_PARENT);
                    }
                }
            }
        }

        /// Fold a layer's labels into the column digests of the same nodes.
        /// Sampled as [`Self::compress`] is: the columns of a kernel that is
        /// off are folded again from the first layer.
        pub(crate) fn fold(self, columns: &mut [Digest], layer: &[Digest]) {
            for (columns, layer) in columns.chunks_mut(BLOCK).zip(layer.chunks(BLOCK)) {
                let checked = (columns.len() >= LANES)
                    .then(|| sample(Sampled::Fold, columns.len()))
                    .flatten()
                    .map(|i| (i, hash::compress(&columns[i], &layer[i], Domain::Column)));
                self.fold_unsampled(columns, layer);
                #[cfg(any(test, feature = "test-utils"))]
                self.spoil(Sampled::Fold, columns);
                if checked.is_some_and(|(i, expected)| columns[i] != expected) {
                    self.turn_off(WRONG_FOLD);
                }
            }
        }

        #[cfg(any(test, feature = "test-utils"))]
        pub(super) fn plant_fault(self, operation: Sampled, after: usize) {
            self.0.right[operation as usize].store(after, Ordering::Relaxed);
        }

        #[cfg(any(test, feature = "test-utils"))]
        fn spoil(self, operation: Sampled, out: &mut [Digest]) {
            let right = (self.0.right[operation as usize])
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |right| {
                    Some(right.saturating_sub(out.len()))
                })
                .expect("always updated");
            for digest in out.iter_mut().skip(right) {
                digest[0] += F::new(1);
            }
        }

        fn compress_unsampled(
            self,
            left: &[Digest],
            right: &[Digest],
            step: usize,
            out: &mut [Digest],
            domain: Domain,
        ) {
            // SAFETY: a token exists only where `untested` detected AVX2 and
            // every feature it implies, all the callee enables.
            unsafe { avx2::compress(&self.0.tables, left, right, step, out, domain) }
        }

        fn fold_unsampled(self, columns: &mut [Digest], layer: &[Digest]) {
            // SAFETY: as in `compress_unsampled`.
            unsafe { avx2::fold(&self.0.tables, columns, layer) }
        }

        /// Label each lane's nodes of the block starting at node `at`.
        pub(crate) fn label_block(self, lanes: &mut [Lane<'_>], layer: usize, at: usize) {
            // SAFETY: as in `compress_unsampled`.
            unsafe { avx2::label_block(&self.0.tables, lanes, layer, at) }
            #[cfg(any(test, feature = "test-utils"))]
            for lane in lanes {
                let count = lane.rows.len() / PARENTS;
                if count > 0 {
                    self.spoil(Sampled::Label, &mut lane.layer[at..at + count]);
                }
            }
        }

        #[cfg(test)]
        pub(super) fn permute(self, states: &mut [[F; hash::WIDTH]; LANES]) {
            // SAFETY: as in `compress_unsampled`.
            unsafe { avx2::permute_states(&self.0.tables, states) }
        }
    }

    /// `count` digests of fixed elements: the edges 0, 1 and p - 1 among
    /// values from a linear congruential sequence.
    fn fixed(count: usize, mut seed: u32) -> Vec<Digest> {
        let edges = [F::new(0), F::new(1), -F::new(1)];
        let mut digests = vec![hash::ZERO; count];
        for (i, value) in digests.iter_mut().flatten().enumerate() {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *value = match i % 5 {
                edge @ 0..=2 => edges[edge],
                _ => F::new(seed >> 2),
            };
        }
        digests
    }

    /// The first operation whose result on fixed inputs is not the generic
    /// hash's.
    fn self_test(token: Token) -> Option<&'static str> {
        const NODES: usize = 24;
        let count = 2 * LANES + 3;
        let (left, right) = (fixed(count, 1), fixed(count, 2));

        let mut out = vec![hash::ZERO; count];
        token.compress_unsampled(&left, &right, 1, &mut out, Domain::Node);
        let expected = |domain| -> Vec<Digest> {
            (left.iter().zip(&right))
                .map(|(l, r)| hash::compress(l, r, domain))
                .collect()
        };
        if out != expected(Domain::Node) {
            return Some("compress");
        }

        let mut columns = left.clone();
        token.fold_unsampled(&mut columns, &right);
        if columns != expected(Domain::Column) {
            return Some("fold");
        }

        // Any earlier node serves as a DRG parent, any node as an expander's.
        let rows: Vec<u32> = (0..NODES * PARENTS)
            .map(|i| match (i / PARENTS, i % PARENTS) {
                (v, parent) if parent < DRG_PARENTS => (i * 7 % v.max(1)) as u32,
                _ => (i * 11 % NODES) as u32,
            })
            .collect();
        let params = SdrParams::default();
        let keys = fixed(LANES, 3);
        let below: Vec<_> = (0..LANES as u32).map(|i| fixed(NODES, 4 + i)).collect();
        for layer in 0..2 {
            let mut labels = vec![vec![hash::ZERO; NODES]; LANES];
            let mut lanes: Vec<_> = (labels.iter_mut().zip(&keys).zip(&below))
                .map(|((layer, key), below)| Lane {
                    key,
                    rows: &rows,
                    below,
                    layer,
                })
                .collect();
            token.label_block(&mut lanes, layer, 0);
            for ((labels, key), below) in labels.iter().zip(&keys).zip(&below) {
                let mut expected = vec![hash::ZERO; NODES];
                for v in 0..NODES {
                    let (drg, expander) =
                        rows[v * PARENTS..(v + 1) * PARENTS].split_at(DRG_PARENTS);
                    expected[v] = crate::storage_proof::label(
                        key,
                        layer,
                        v as u64,
                        &mut drg.iter().map(|&p| expected[p as usize]),
                        &mut expander.iter().map(|&p| below[p as usize]),
                        &params,
                    );
                }
                if *labels != expected {
                    return Some("label");
                }
            }
        }
        None
    }
}

/// Poseidon2 of width 24 over KoalaBear, one state a lane. Elements are in
/// Montgomery form, `x * 2^32 mod P`, and canonical (below `P`) wherever a
/// comment does not say signed. The arithmetic follows Plonky3's, which is
/// compiled in only when the whole build targets AVX2.
#[cfg(target_arch = "x86_64")]
mod avx2 {
    use std::arch::x86_64::*;

    use p3_field::PrimeField32;
    use p3_koala_bear::{
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_24_INTERNAL,
    };

    use super::{Lane, DRG_PARENTS, LANES, PARENTS};
    use crate::storage_hash::{self as hash, Digest, Domain, DIGEST_ELEMS, F, RATE, WIDTH};

    /// `2^31 - 2^24 + 1`, so `127 * 2^24 = -1`.
    const P: i32 = F::ORDER_U32 as i32;
    /// `P^-1 mod 2^32`.
    const MU: i32 = 0x8100_0001u32 as i32;
    const _: () = assert!((P as u32).wrapping_mul(MU as u32) == 1);
    // A digest is one vector of raw Montgomery values.
    const _: () = assert!(size_of::<Digest>() == size_of::<__m256i>() && LANES == DIGEST_ELEMS);

    /// The round constants, each less `P`: in `[-P, 0)`.
    pub(super) struct Tables {
        first: [[i32; WIDTH]; 4],
        partial: [i32; 23],
        last: [[i32; WIDTH]; 4],
    }

    impl Tables {
        /// Plonky3's, which the generic hash uses.
        pub(super) fn published() -> Self {
            let less_p = |c: F| c.to_unique_u32() as i32 - P;
            Self {
                first: KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL.map(|round| round.map(less_p)),
                partial: KOALABEAR_POSEIDON2_RC_24_INTERNAL.map(less_p),
                last: KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL.map(|round| round.map(less_p)),
            }
        }

        /// [`Self::published`] with one constant of each kind of round in
        /// turn wrong.
        #[cfg(test)]
        pub(super) fn planted() -> [Self; 3] {
            let mut tables = [(); 3].map(|()| Self::published());
            for (kind, tables) in tables.iter_mut().enumerate() {
                let constant = match kind {
                    0 => &mut tables.first[0][0],
                    1 => &mut tables.partial[11],
                    _ => &mut tables.last[3][23],
                };
                *constant = if *constant == -1 { -2 } else { *constant + 1 };
            }
            tables
        }
    }

    type State = [__m256i; WIDTH];

    #[inline]
    #[target_feature(enable = "avx2")]
    fn load(digest: &Digest) -> __m256i {
        // SAFETY: the reference covers 32 readable bytes (asserted above) and
        // the load needs no alignment. `F` is a transparent `u32`.
        unsafe { _mm256_loadu_si256(std::ptr::from_ref(digest).cast()) }
    }

    /// `value` must be canonical, as an `F` is.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn store(digest: &mut Digest, value: __m256i) {
        // SAFETY: the unique reference covers 32 writable bytes (asserted
        // above) and the store needs no alignment. `F` is a transparent
        // `u32`, for which every bit pattern is valid.
        unsafe { _mm256_storeu_si256(std::ptr::from_mut(digest).cast(), value) }
    }

    /// `value` in every lane.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn splat(value: F) -> __m256i {
        _mm256_set1_epi32(value.to_unique_u32() as i32)
    }

    /// Row `i`'s element `j` to row `j`'s element `i`: eight digests to eight
    /// state elements, and back.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn transpose(r: [__m256i; 8]) -> [__m256i; 8] {
        let half = |a: __m256i, b: __m256i, c: __m256i, d: __m256i| {
            let (ab_low, ab_high) = (_mm256_unpacklo_epi32(a, b), _mm256_unpackhi_epi32(a, b));
            let (cd_low, cd_high) = (_mm256_unpacklo_epi32(c, d), _mm256_unpackhi_epi32(c, d));
            [
                _mm256_unpacklo_epi64(ab_low, cd_low),
                _mm256_unpackhi_epi64(ab_low, cd_low),
                _mm256_unpacklo_epi64(ab_high, cd_high),
                _mm256_unpackhi_epi64(ab_high, cd_high),
            ]
        };
        let [a0, a1, a2, a3] = half(r[0], r[1], r[2], r[3]);
        let [b0, b1, b2, b3] = half(r[4], r[5], r[6], r[7]);
        [
            _mm256_permute2x128_si256::<0x20>(a0, b0),
            _mm256_permute2x128_si256::<0x20>(a1, b1),
            _mm256_permute2x128_si256::<0x20>(a2, b2),
            _mm256_permute2x128_si256::<0x20>(a3, b3),
            _mm256_permute2x128_si256::<0x31>(a0, b0),
            _mm256_permute2x128_si256::<0x31>(a1, b1),
            _mm256_permute2x128_si256::<0x31>(a2, b2),
            _mm256_permute2x128_si256::<0x31>(a3, b3),
        ]
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn add(a: __m256i, b: __m256i) -> __m256i {
        // Below 2P; a sum below P wraps to a larger number when P is taken.
        let sum = _mm256_add_epi32(a, b);
        _mm256_min_epu32(sum, _mm256_sub_epi32(sum, _mm256_set1_epi32(P)))
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn sub(a: __m256i, b: __m256i) -> __m256i {
        canonical(_mm256_sub_epi32(a, b))
    }

    /// A signed value in `(-P, P)` made canonical.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn canonical(signed: __m256i) -> __m256i {
        _mm256_min_epu32(signed, _mm256_add_epi32(signed, _mm256_set1_epi32(P)))
    }

    /// `a + signed`, `signed` in `(-P, P)`.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn add_signed(a: __m256i, signed: __m256i) -> __m256i {
        let sum = _mm256_add_epi32(a, signed);
        let p = _mm256_sign_epi32(_mm256_set1_epi32(P), signed);
        _mm256_min_epu32(sum, _mm256_sub_epi32(sum, p))
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn halve(a: __m256i) -> __m256i {
        let odd = _mm256_and_si256(a, _mm256_set1_epi32(1));
        // (a + P) / 2 for an odd a.
        let carry = _mm256_sign_epi32(_mm256_set1_epi32((P + 1) / 2), odd);
        _mm256_add_epi32(_mm256_srli_epi32::<1>(a), carry)
    }

    /// `-a / 2^N`, signed in `(-P, P)`, for `N` up to 15 and `M = 24 - N`.
    /// With `a = high * 2^N + low` and `1 = -127 * 2^24`, `a / 2^N` is
    /// `high - low * 127 * 2^M`.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn minus_shifted<const N: i32, const M: i32>(a: __m256i) -> __m256i {
        const { assert!(N + M == 24 && N <= 15) };
        let high = _mm256_srli_epi32::<N>(a);
        let low = _mm256_and_si256(a, _mm256_set1_epi32((1 << N) - 1));
        let low = _mm256_madd_epi16(low, _mm256_set1_epi32(127));
        _mm256_sub_epi32(_mm256_slli_epi32::<M>(low), high)
    }

    /// `-a / 2^24`, signed in `(-P, P)`: [`minus_shifted`] with `M = 0`.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn minus_shifted_24(a: __m256i) -> __m256i {
        let high = _mm256_srli_epi32::<24>(a);
        let low = _mm256_and_si256(a, _mm256_set1_epi32((1 << 24) - 1));
        let low = _mm256_sub_epi32(_mm256_slli_epi32::<7>(low), low);
        _mm256_sub_epi32(low, high)
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn negate(signed: __m256i) -> __m256i {
        _mm256_sub_epi32(_mm256_setzero_si256(), signed)
    }

    /// The high half of each 64-bit lane copied to its low half.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn high_to_low(a: __m256i) -> __m256i {
        _mm256_castps_si256(_mm256_movehdup_ps(_mm256_castsi256_ps(a)))
    }

    /// The product of the signed low halves of each 64-bit lane over `2^32`,
    /// in `(-P, P)` in the high half. Factors are within `[-P, P]`, so the
    /// product is below `2^31 * P`.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn multiply(a: __m256i, b: __m256i) -> __m256i {
        let product = _mm256_mul_epi32(a, b);
        let q = _mm256_mul_epi32(product, _mm256_set1_epi32(MU));
        // The low halves are equal: the difference of the high ones is exact.
        _mm256_sub_epi32(product, _mm256_mul_epi32(q, _mm256_set1_epi32(P)))
    }

    /// `(a + constant)^3`, `constant` as in [`Tables`].
    #[inline]
    #[target_feature(enable = "avx2")]
    fn add_cube(a: __m256i, constant: i32) -> __m256i {
        // In [-P, P).
        let even = _mm256_add_epi32(a, _mm256_set1_epi32(constant));
        let odd = high_to_low(even);
        let even_cube = multiply(high_to_low(multiply(even, even)), even);
        let odd_cube = multiply(high_to_low(multiply(odd, odd)), odd);
        canonical(_mm256_blend_epi32::<0b1010_1010>(
            high_to_low(even_cube),
            odd_cube,
        ))
    }

    /// The external linear layer: `circ(2 M, M, ..)` with the 4x4 matrix
    /// `M = circ(2, 3, 1, 1)`.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn mix(state: &mut State) {
        let mut sums = [_mm256_setzero_si256(); 4];
        for x in state.chunks_exact_mut(4) {
            let t01 = add(x[0], x[1]);
            let t23 = add(x[2], x[3]);
            let all = add(t01, t23);
            let with_1 = add(all, x[1]);
            let with_3 = add(all, x[3]);
            x[3] = add(with_3, add(x[0], x[0]));
            x[1] = add(with_1, add(x[2], x[2]));
            x[0] = add(with_1, t01);
            x[2] = add(with_3, t23);
            for (sum, &x) in sums.iter_mut().zip(x.iter()) {
                *sum = add(*sum, x);
            }
        }
        for (i, x) in state.iter_mut().enumerate() {
            *x = add(*x, sums[i % 4]);
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn full_round(state: &mut State, constants: &[i32; WIDTH]) {
        for (x, &constant) in state.iter_mut().zip(constants) {
            *x = add_cube(*x, constant);
        }
        mix(state);
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn partial_round(s: &mut State, constant: i32) {
        let cube = add_cube(s[0], constant);
        // Summed as a tree, so the additions overlap.
        let mut sums: [__m256i; 12] = [_mm256_setzero_si256(); 12];
        for (i, sum) in sums.iter_mut().enumerate().skip(1) {
            *sum = add(s[2 * i], s[2 * i + 1]);
        }
        sums[0] = s[1];
        for i in 0..6 {
            sums[i] = add(sums[i], sums[i + 6]);
        }
        for i in 0..3 {
            sums[i] = add(sums[i], sums[i + 3]);
        }
        let rest = add(add(sums[0], sums[1]), sums[2]);
        let sum = add(rest, cube);

        // The diagonal: -2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/4, 1/8,
        // 1/16, 1/32, 1/64, 1/2^24, -1/2^8, -1/8, -1/16, -1/32, -1/64,
        // -1/2^7, -1/2^9, -1/2^24.
        s[0] = sub(rest, cube);
        s[1] = add(sum, s[1]);
        s[2] = add(sum, add(s[2], s[2]));
        s[3] = add(sum, halve(s[3]));
        s[4] = add(sum, add(add(s[4], s[4]), s[4]));
        let double = add(s[5], s[5]);
        s[5] = add(sum, add(double, double));
        s[6] = sub(sum, halve(s[6]));
        s[7] = sub(sum, add(add(s[7], s[7]), s[7]));
        let double = add(s[8], s[8]);
        s[8] = sub(sum, add(double, double));
        s[9] = add_signed(sum, negate(minus_shifted::<8, 16>(s[9])));
        s[10] = add_signed(sum, negate(minus_shifted::<2, 22>(s[10])));
        s[11] = add_signed(sum, negate(minus_shifted::<3, 21>(s[11])));
        s[12] = add_signed(sum, negate(minus_shifted::<4, 20>(s[12])));
        s[13] = add_signed(sum, negate(minus_shifted::<5, 19>(s[13])));
        s[14] = add_signed(sum, negate(minus_shifted::<6, 18>(s[14])));
        s[15] = add_signed(sum, negate(minus_shifted_24(s[15])));
        s[16] = add_signed(sum, minus_shifted::<8, 16>(s[16]));
        s[17] = add_signed(sum, minus_shifted::<3, 21>(s[17]));
        s[18] = add_signed(sum, minus_shifted::<4, 20>(s[18]));
        s[19] = add_signed(sum, minus_shifted::<5, 19>(s[19]));
        s[20] = add_signed(sum, minus_shifted::<6, 18>(s[20]));
        s[21] = add_signed(sum, minus_shifted::<7, 17>(s[21]));
        s[22] = add_signed(sum, minus_shifted::<9, 15>(s[22]));
        s[23] = add_signed(sum, minus_shifted_24(s[23]));
    }

    #[target_feature(enable = "avx2")]
    fn permute(tables: &Tables, state: &mut State) {
        mix(state);
        for constants in &tables.first {
            full_round(state, constants);
        }
        for &constant in &tables.partial {
            partial_round(state, constant);
        }
        for constants in &tables.last {
            full_round(state, constants);
        }
    }

    /// `state`'s first digest of each lane.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn digests(s: &State) -> [__m256i; LANES] {
        transpose([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }

    /// [`hash::compress`] of eight pairs.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn compress_eight(
        tables: &Tables,
        left: [__m256i; LANES],
        right: [__m256i; LANES],
        domain: __m256i,
    ) -> [__m256i; LANES] {
        let mut state = [_mm256_setzero_si256(); WIDTH];
        state[..DIGEST_ELEMS].copy_from_slice(&transpose(left));
        state[DIGEST_ELEMS..RATE].copy_from_slice(&transpose(right));
        state[RATE] = domain;
        permute(tables, &mut state);
        digests(&state)
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn compress(
        tables: &Tables,
        left: &[Digest],
        right: &[Digest],
        step: usize,
        out: &mut [Digest],
        domain: Domain,
    ) {
        let zero = _mm256_setzero_si256();
        let lane_domain = splat(hash::felt(domain as u32));
        let mut groups = out.chunks_exact_mut(LANES);
        let mut at = 0;
        for group in &mut groups {
            let (mut l, mut r) = ([zero; LANES], [zero; LANES]);
            for lane in 0..LANES {
                l[lane] = load(&left[(at + lane) * step]);
                r[lane] = load(&right[(at + lane) * step]);
            }
            let nodes = compress_eight(tables, l, r, lane_domain);
            for (slot, node) in group.iter_mut().zip(nodes) {
                store(slot, node);
            }
            at += LANES;
        }
        for (i, slot) in groups.into_remainder().iter_mut().enumerate() {
            *slot = hash::compress(&left[(at + i) * step], &right[(at + i) * step], domain);
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn fold(tables: &Tables, columns: &mut [Digest], layer: &[Digest]) {
        assert_eq!(columns.len(), layer.len());
        let zero = _mm256_setzero_si256();
        let domain = splat(hash::felt(Domain::Column as u32));
        let mut groups = columns.chunks_exact_mut(LANES);
        let mut labels = layer.chunks_exact(LANES);
        for (group, labels) in (&mut groups).zip(&mut labels) {
            let (mut l, mut r) = ([zero; LANES], [zero; LANES]);
            for lane in 0..LANES {
                l[lane] = load(&group[lane]);
                r[lane] = load(&labels[lane]);
            }
            let nodes = compress_eight(tables, l, r, domain);
            for (slot, node) in group.iter_mut().zip(nodes) {
                store(slot, node);
            }
        }
        for (column, label) in groups.into_remainder().iter_mut().zip(labels.remainder()) {
            *column = hash::compress(column, label, Domain::Column);
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn label_block(tables: &Tables, lanes: &mut [Lane<'_>], layer: usize, at: usize) {
        assert!(lanes.len() <= LANES, "{} lanes", lanes.len());
        let zero = _mm256_setzero_si256();
        let mut keys = [zero; LANES];
        for (slot, lane) in keys.iter_mut().zip(lanes.iter()) {
            *slot = load(lane.key);
        }
        let keys = transpose(keys);
        let domain = splat(hash::felt(Domain::Label as u32));
        let length = splat(hash::felt((DIGEST_ELEMS * (2 + PARENTS)) as u32));
        let layer_number = splat(hash::felt(layer as u32));
        let nodes = lanes.iter().map(|lane| lane.rows.len() / PARENTS).max();
        for offset in 0..nodes.unwrap_or(0) {
            let v = at + offset;
            // The first block: the key, then the layer and the node.
            let mut state = [zero; WIDTH];
            state[..DIGEST_ELEMS].copy_from_slice(&keys);
            state[DIGEST_ELEMS] = layer_number;
            state[DIGEST_ELEMS + 1] = splat(hash::felt(v as u32));
            state[RATE] = domain;
            state[RATE + 1] = length;
            permute(tables, &mut state);
            // Then two parents a block, a zero digest for an absent one.
            for parent in 0..PARENTS {
                let same_layer = parent < DRG_PARENTS;
                let present = if same_layer { v > 0 } else { layer > 0 };
                if present {
                    let mut rows = [zero; LANES];
                    for (slot, lane) in rows.iter_mut().zip(lanes.iter()) {
                        if let Some(&p) = lane.rows.get(offset * PARENTS + parent) {
                            let from = if same_layer { &*lane.layer } else { lane.below };
                            *slot = load(&from[p as usize]);
                        }
                    }
                    let half = parent % 2 * DIGEST_ELEMS;
                    for (x, value) in state[half..].iter_mut().zip(transpose(rows)) {
                        *x = add(*x, value);
                    }
                }
                if parent % 2 == 1 {
                    permute(tables, &mut state);
                }
            }
            for (lane, label) in lanes.iter_mut().zip(digests(&state)) {
                if offset < lane.rows.len() / PARENTS {
                    store(&mut lane.layer[v], label);
                }
            }
        }
    }

    #[cfg(test)]
    #[target_feature(enable = "avx2")]
    pub(super) fn permute_states(tables: &Tables, states: &mut [[F; WIDTH]; LANES]) {
        let mut packed = [_mm256_setzero_si256(); WIDTH];
        for third in 0..WIDTH / DIGEST_ELEMS {
            let at = third * DIGEST_ELEMS;
            let rows = std::array::from_fn(|lane| {
                load(states[lane][at..at + DIGEST_ELEMS].try_into().unwrap())
            });
            packed[at..at + DIGEST_ELEMS].copy_from_slice(&transpose(rows));
        }
        permute(tables, &mut packed);
        for third in 0..WIDTH / DIGEST_ELEMS {
            let at = third * DIGEST_ELEMS;
            let columns = packed[at..at + DIGEST_ELEMS].try_into().unwrap();
            for (state, row) in states.iter_mut().zip(transpose(columns)) {
                store((&mut state[at..at + DIGEST_ELEMS]).try_into().unwrap(), row);
            }
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[path = "storage_kernel_tests.rs"]
pub(crate) mod tests;
