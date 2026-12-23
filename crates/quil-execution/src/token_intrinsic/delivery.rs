//! Delivery of a globally committed output into the block it was placed in.
//!
//! The owning shard's proposer includes one delivery per committed output, in
//! sequence order. Each carries the full output and a membership proof of its
//! GLOBAL delivery record against a global root the frame's anchor has
//! reached. Materialization checks, deterministically from the certified frame
//! alone, that:
//!
//! * the shard owns the block;
//! * the cited root is the canonical root of a global frame at or before the
//!   frame's anchor;
//! * the record is proven at that root, and names this output: its address is
//!   recomputed from the output and the operation's source frame;
//! * the sequence number is exactly the block's next local index.
//!
//! Then it writes the coin at its committed position and extends the block.
//! A delivery that fails any check is skipped identically by every replica;
//! a later proposer includes it again.
use super::{
    coin_blocks, global_commit, roots, spend_entries,
    state::{coin_identity, place_coin, SnapshotLimits},
};
use crate::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
use quil_lattice_ct::confidential::{
    coin_tree::is_burned_owner,
    relation::membership::IDENTITY_BYTES,
    transfer::{parameter_context, Output, MEMO_BYTES},
    AmountCommitment, COMMITMENT_BYTES,
};
use quil_types::{
    error::{QuilError, Result},
    execution::FrameExecutionContext,
    store::ClockStore,
};

pub use super::constants::{MAX_DELIVERIES_PER_FRAME, TYPE_COIN_DELIVERY};

pub const DELIVERY_VERSION: &[u8; 8] = b"QCT3DL\0\x01";
/// The same envelope delivering a committed escrow record instead of a coin.
pub const ESCROW_DELIVERY_VERSION: &[u8; 8] = b"QCT3DE\0\x01";
/// Envelope, network, application, cited frame, root, block, seq, source
/// frame, tx id.
const HEADER_BYTES: usize = 4 + 8 + 32 + 32 + 8 + 32 + 8 + 8 + 8 + 32 + 9;
const OUTPUT_BYTES: usize = IDENTITY_BYTES + COMMITMENT_BYTES + MEMO_BYTES;

fn invalid(message: &str) -> QuilError {
    QuilError::InvalidArgument(format!("coin delivery: {message}"))
}

/// What a delivery places.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivered {
    /// A committed output, at its committed position.
    Coin(Output),
    /// A committed escrow's canonical record blob (`escrow::StoredEscrow`).
    Escrow(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinDelivery {
    pub network: [u8; 32],
    pub application: [u8; 32],
    pub cited_global_frame: u64,
    pub global_root: [u8; 32],
    pub block: u64,
    pub seq: u64,
    pub source_frame: u64,
    pub tx_id: [u8; 32],
    /// The shard that executed the operation — proven with the record, so a
    /// delivery cannot claim its bytes came from somewhere else.
    pub source_shard: quil_types::execution::ShardPath,
    pub delivered: Delivered,
    pub forest_proof: Vec<u8>,
}

impl CoinDelivery {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.forest_proof.len() > super::reward_witness::MAX_REWARD_PROOF_BYTES {
            return Err(invalid("oversized proof"));
        }
        let mut bytes =
            Vec::with_capacity(HEADER_BYTES + OUTPUT_BYTES + 4 + self.forest_proof.len());
        bytes.extend_from_slice(&TYPE_COIN_DELIVERY.to_be_bytes());
        bytes.extend_from_slice(match self.delivered {
            Delivered::Coin(_) => DELIVERY_VERSION,
            Delivered::Escrow(_) => ESCROW_DELIVERY_VERSION,
        });
        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.application);
        bytes.extend_from_slice(&self.cited_global_frame.to_be_bytes());
        bytes.extend_from_slice(&self.global_root);
        bytes.extend_from_slice(&self.block.to_be_bytes());
        bytes.extend_from_slice(&self.seq.to_be_bytes());
        bytes.extend_from_slice(&self.source_frame.to_be_bytes());
        bytes.extend_from_slice(&self.tx_id);
        bytes.extend_from_slice(&self.source_shard.to_bytes());
        match &self.delivered {
            Delivered::Coin(output) => {
                bytes.extend_from_slice(&output.owner);
                bytes.extend_from_slice(&output.commitment.to_bytes());
                bytes.extend_from_slice(&output.memo);
            }
            Delivered::Escrow(blob) => {
                if blob.is_empty() || blob.len() > super::escrow::MAX_ESCROW_BLOB_BYTES {
                    return Err(invalid("escrow record size"));
                }
                bytes.extend_from_slice(&(blob.len() as u32).to_be_bytes());
                bytes.extend_from_slice(blob);
            }
        }
        bytes.extend_from_slice(&(self.forest_proof.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&self.forest_proof);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], network: &[u8; 32], application: &[u8; 32]) -> Result<Self> {
        if bytes.len() < HEADER_BYTES || bytes[..4] != TYPE_COIN_DELIVERY.to_be_bytes() {
            return Err(invalid("invalid envelope"));
        }
        let escrow = match &bytes[4..12] {
            v if v == DELIVERY_VERSION => false,
            v if v == ESCROW_DELIVERY_VERSION => true,
            _ => return Err(invalid("invalid envelope")),
        };
        let mut rest = &bytes[12..];
        let mut take = |n: usize| -> Result<&[u8]> {
            if rest.len() < n {
                return Err(invalid("truncated"));
            }
            let (head, tail) = rest.split_at(n);
            rest = tail;
            Ok(head)
        };
        let decoded_network: [u8; 32] = take(32)?.try_into().unwrap();
        let decoded_application: [u8; 32] = take(32)?.try_into().unwrap();
        if &decoded_network != network || &decoded_application != application {
            return Err(invalid("delivery for another network or application"));
        }
        let cited_global_frame = u64::from_be_bytes(take(8)?.try_into().unwrap());
        let global_root: [u8; 32] = take(32)?.try_into().unwrap();
        let block = u64::from_be_bytes(take(8)?.try_into().unwrap());
        let seq = u64::from_be_bytes(take(8)?.try_into().unwrap());
        let source_frame = u64::from_be_bytes(take(8)?.try_into().unwrap());
        let tx_id: [u8; 32] = take(32)?.try_into().unwrap();
        let source_shard = quil_types::execution::ShardPath::from_bytes(take(9)?)
            .ok_or_else(|| invalid("malformed executing shard"))?;
        let delivered = if escrow {
            let len = u32::from_be_bytes(take(4)?.try_into().unwrap()) as usize;
            if len == 0 || len > super::escrow::MAX_ESCROW_BLOB_BYTES {
                return Err(invalid("escrow record size"));
            }
            Delivered::Escrow(take(len)?.to_vec())
        } else {
            let owner: [u8; IDENTITY_BYTES] = take(IDENTITY_BYTES)?.try_into().unwrap();
            let commitment = AmountCommitment::from_bytes(take(COMMITMENT_BYTES)?)
                .map_err(|_| invalid("malformed commitment"))?;
            let memo: [u8; MEMO_BYTES] = take(MEMO_BYTES)?.try_into().unwrap();
            Delivered::Coin(Output {
                owner,
                commitment,
                memo,
            })
        };
        let proof_len = u32::from_be_bytes(take(4)?.try_into().unwrap()) as usize;
        if proof_len > super::reward_witness::MAX_REWARD_PROOF_BYTES {
            return Err(invalid("invalid proof length"));
        }
        let forest_proof = take(proof_len)?.to_vec();
        if !rest.is_empty() {
            return Err(invalid("trailing bytes"));
        }
        Ok(Self {
            network: decoded_network,
            application: decoded_application,
            cited_global_frame,
            global_root,
            block,
            seq,
            source_frame,
            tx_id,
            source_shard,
            delivered,
            forest_proof,
        })
    }
}

/// The fields of a GLOBAL delivery record, exactly as the commit writes them.
pub(crate) fn record_fields(
    kind: &str,
    address: &[u8; 32],
    source_frame: u64,
    tx_id: &[u8; 32],
    source_shard: quil_types::execution::ShardPath,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    Ok(vec![
        (
            vec![0xff; 32],
            super::global_accumulator::kind(kind)?.to_vec(),
        ),
        (vec![0], address.to_vec()),
        (vec![4], source_frame.to_be_bytes().to_vec()),
        (vec![8], tx_id.to_vec()),
        (vec![12], source_shard.to_bytes().to_vec()),
    ])
}

/// Escrows of `block` this shard has taken delivery of.
pub fn escrow_count(state: &HypergraphState, application: &[u8; 32], block: u64) -> Result<u64> {
    let disc = vertex_adds_discriminator()?;
    match state.get(
        application,
        &super::state::block_record_address(super::state::BLOCK_ESCROW_COUNT_TAG, block),
        &disc,
    )? {
        None => Ok(0),
        Some(bytes) => Ok(u64::from_be_bytes(bytes.as_slice().try_into().map_err(
            |_| QuilError::Store("coin delivery: malformed escrow count".into()),
        )?)),
    }
}

/// Verify one delivery against the certified frame and apply it: a coin at
/// its committed position and the block extended, or an escrow record written.
/// Returns the delivered address. `shard_store`: this node's store holds only
/// the executing shard (a worker's own store), so a missing coin summary is
/// rebuilt from that shard's blocks alone (`roots::add_placed`).
// Each argument is a distinct input of the delivery; a struct would only
// rename them at the single caller.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_apply(
    state: &HypergraphState,
    context: FrameExecutionContext,
    clock: &dyn ClockStore,
    network: &[u8; 32],
    application: &[u8; 32],
    bytes: &[u8],
    shard_store: bool,
    limits: SnapshotLimits,
) -> Result<[u8; 32]> {
    let delivery = CoinDelivery::decode(bytes, network, application)?;
    let shard = context
        .shard
        .bits()
        .ok_or_else(|| invalid("the executing shard is undecodable"))?;
    if !coin_blocks::shard_owns_block(&shard, delivery.block) {
        return Err(invalid("block is not this shard's"));
    }
    let anchor = context
        .finalized_global_frame
        .ok_or_else(|| super::no_global_anchor("coin delivery"))?;
    let root = super::mint_authorization::cited_reward_root(
        clock,
        network,
        "coin delivery",
        delivery.cited_global_frame,
        anchor,
    )?;
    if root != delivery.global_root {
        return Err(invalid("cited global root mismatch"));
    }
    let parameters = parameter_context(network, application);
    let bind_values = quil_types::consensus::vertex_value_binding_active(anchor);
    let membership = quil_forest::MembershipProof::from_bytes(&delivery.forest_proof)
        .map_err(|_| invalid("malformed proof"))?;
    let proven = |record: [u8; 32], kind: &str, address: &[u8; 32]| -> Result<()> {
        let mut vertex = crate::domains::GLOBAL.to_vec();
        vertex.extend_from_slice(&record);
        if membership.inputs.len() != 1 || membership.inputs[0].vertex_address != vertex {
            return Err(invalid("proof does not address this delivery"));
        }
        quil_forest::verify_vertex_membership_with(
            &root,
            &membership.inputs[0],
            &record_fields(
                kind,
                address,
                delivery.source_frame,
                &delivery.tx_id,
                delivery.source_shard,
            )?,
            bind_values,
        )
        .map_err(|_| invalid("delivery record not proven at the cited root"))
    };
    match &delivery.delivered {
        Delivered::Coin(output) => {
            let (address, tree) = coin_identity(&parameters, delivery.source_frame, output)?;
            proven(
                global_commit::delivery_address(application, delivery.block, delivery.seq)?,
                global_commit::KIND_DELIVERY,
                &address,
            )?;
            place_committed(
                state,
                context.frame_number,
                network,
                application,
                &address,
                tree,
                delivery.block,
                delivery.seq,
                if shard_store { shard.as_slice() } else { &[] },
                limits,
            )?;
            if is_burned_owner(&output.owner) {
                note_burned(context.frame_number, application, &shard, &delivery);
            }
            Ok(address)
        }
        Delivered::Escrow(blob) => {
            let tree = quil_tries::VectorCommitmentTree {
                root: quil_tries::deserialize_go_tree(blob)
                    .map_err(|_| invalid("malformed escrow record"))?,
            };
            let address = super::materialize::coin_content_address(&tree)?;
            let escrow = super::escrow::decode_escrow_blob(blob, &parameters, &address)?;
            // A block id carries the width it was created at; the record must
            // sit in the block its own address selects AT THAT WIDTH.
            let width = coin_blocks::creation_width(delivery.block);
            if escrow.frame_number != delivery.source_frame
                || !(coin_blocks::INITIAL_BLOCK_BITS..=coin_blocks::MAX_BLOCK_BITS).contains(&width)
                || coin_blocks::block_for_address(width, &address)? != delivery.block
            {
                return Err(invalid("escrow record does not match its delivery"));
            }
            proven(
                global_commit::escrow_delivery_address(application, delivery.block, delivery.seq)?,
                global_commit::KIND_ESCROW_DELIVERY,
                &address,
            )?;
            place_committed_escrow(
                state,
                context.frame_number,
                application,
                &address,
                blob,
                delivery.block,
                delivery.seq,
            )?;
            Ok(address)
        }
    }
}

/// A delivered coin GLOBAL committed with an owner that is not a canonical
/// identity: placed and burned (`coin_tree::committed_leaf`), so the block's
/// later coins still land. One line per such delivery, bounded by the
/// frame's deliveries ([`MAX_DELIVERIES_PER_FRAME`]); each is an output its
/// sender paid a fee for.
fn note_burned(frame: u64, application: &[u8; 32], shard: &[bool], delivery: &CoinDelivery) {
    let path: String = shard
        .iter()
        .map(|&bit| if bit { '1' } else { '0' })
        .collect();
    tracing::warn!(
        frame,
        application = %hex::encode(application),
        shard = %path,
        block = delivery.block,
        seq = delivery.seq,
        source_frame = delivery.source_frame,
        tx = %hex::encode(&delivery.tx_id[..8]),
        reason = "owner is not a canonical identity",
        scope = "the network",
        action = "nothing on this node: GLOBAL committed an output no fold can take; every \
                  replica burns it (its position holds the empty leaf) and the block's later \
                  coins land; report this line, with its tx prefix, to the maintainers",
        "coin delivery burned"
    );
}

/// Write a committed output at its committed position `(block, seq)` and
/// count it in the block: the shared last step of a delivery and of a globally
/// executed application's inline commit. The block's records and the root
/// take it when the placed coins are folded (`roots::fold_placed`): once per
/// application frame, and once per operation a globally executed application
/// commits. `scope`: the bit path of the blocks this store's summary covers
/// (`roots::add_placed`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn place_committed(
    state: &HypergraphState,
    frame: u64,
    network: &[u8; 32],
    application: &[u8; 32],
    address: &[u8; 32],
    mut tree: quil_tries::VectorCommitmentTree,
    block: u64,
    seq: u64,
    scope: &[bool],
    limits: SnapshotLimits,
) -> Result<()> {
    // Exactly the block's next index: deliveries land in commit order.
    let count = roots::block_count(state, network, application, block, limits)?;
    if count != seq {
        return Err(invalid(&format!(
            "out of sequence: block {block} seq {seq}, local count {count}"
        )));
    }
    let disc = vertex_adds_discriminator()?;
    if state.get(application, address, &disc)?.is_some() {
        return Err(invalid("coin already present"));
    }
    // A block id carries the width it was created at. GLOBAL chose it at the
    // committed placement width, which splits raise past the six bits of the
    // application's own width record; no production path writes that record,
    // so bounding by it refused every coin delivered into a wider block (a live
    // width run's reward claims were skipped by every replica). The coin must
    // sit in the block its own address selects at that width.
    if coin_blocks::block_for_address(coin_blocks::creation_width(block), address)? != block {
        return Err(invalid("coin does not sit in its delivered block"));
    }
    let position = coin_blocks::position(coin_blocks::MAX_BLOCK_BITS, block, seq)?;
    place_coin(&mut tree, position)?;
    let savepoint = state.changeset_len();
    let apply = || -> Result<()> {
        let blob = quil_tries::serialize_go_tree(tree.root.as_ref())
            .map_err(|e| QuilError::Internal(format!("coin encoding: {e}")))?;
        state.set(application, address, &disc, frame, blob)?;
        roots::add_placed(state, network, application, block, address, scope, limits)?;
        Ok(())
    };
    if let Err(error) = apply() {
        state.rollback_to(savepoint);
        return Err(error);
    }
    Ok(())
}

/// Write a committed escrow's record at its committed `(block, seq)` and
/// count it: the shared last step of an escrow delivery and of a globally
/// executed application's inline commit.
pub(crate) fn place_committed_escrow(
    state: &HypergraphState,
    frame: u64,
    application: &[u8; 32],
    address: &[u8; 32],
    blob: &[u8],
    block: u64,
    seq: u64,
) -> Result<()> {
    let count = escrow_count(state, application, block)?;
    if count != seq {
        return Err(invalid(&format!(
            "escrow out of sequence: block {block} seq {seq}, local count {count}"
        )));
    }
    let disc = vertex_adds_discriminator()?;
    if state.get(application, address, &disc)?.is_some() {
        return Err(invalid("escrow already present"));
    }
    let savepoint = state.changeset_len();
    let apply = || -> Result<()> {
        state.set(application, address, &disc, frame, blob.to_vec())?;
        state.set(
            application,
            &super::state::block_record_address(super::state::BLOCK_ESCROW_COUNT_TAG, block),
            &disc,
            frame,
            (seq + 1).to_be_bytes().to_vec(),
        )?;
        Ok(())
    };
    if let Err(error) = apply() {
        state.rollback_to(savepoint);
        return Err(error);
    }
    Ok(())
}

/// The canonical record of the escrow a pending create (`0x0514`) makes, and
/// its address.
pub(crate) fn escrow_record(
    network: &[u8; 32],
    application: &[u8; 32],
    operation: &[u8],
    source_frame: u64,
) -> Result<([u8; 32], Vec<u8>)> {
    let tx = quil_lattice_ct::confidential::pending_create::PendingCreate::decode(
        operation,
        network,
        application,
    )
    .map_err(|_| invalid("invalid escrow operation"))?;
    let (escrowed, _) = tx
        .statement
        .split_outputs()
        .map_err(|_| invalid("missing escrow output"))?;
    super::escrow::StoredEscrow {
        frame_number: source_frame,
        output: escrowed.clone(),
        policy: tx.statement.policy.clone(),
        refund_recovery: tx.statement.refund_recovery.clone(),
    }
    .encode(&parameter_context(network, application))
}

/// A committed output or escrow this shard has yet to take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDelivery {
    pub escrow: bool,
    pub block: u64,
    pub seq: u64,
    pub address: [u8; 32],
    pub source_frame: u64,
    pub tx_id: [u8; 32],
    /// Where the operation ran, and so where its bytes are.
    pub source_shard: quil_types::execution::ShardPath,
}

/// Committed outputs and escrows of the blocks `shard` owns that local state
/// has not yet taken: the items of [`pending_census`]. `global` is a view of
/// GLOBAL state.
pub fn pending_deliveries(
    global: &HypergraphState,
    local: &HypergraphState,
    network: &[u8; 32],
    application: &[u8; 32],
    shard: &[bool],
    limits: SnapshotLimits,
    cap: usize,
) -> Result<Vec<PendingDelivery>> {
    pending_census(global, local, network, application, shard, limits, cap)
        .map(|census| census.items)
}

/// What [`pending_census`] read of the outputs and escrows committed to a
/// shard that it has not taken yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingCensus {
    /// The listed items: each block's in delivery order, the blocks in turn.
    pub items: Vec<PendingDelivery>,
    /// Owned blocks read.
    pub blocks: usize,
    /// Committed outputs and escrows not taken yet, over every owned block.
    pub pending: u64,
    /// Blocks with something pending, coins and escrows counted apart.
    pub blocks_pending: usize,
    /// Whether the cap left pending items unlisted.
    pub capped: bool,
    /// `(escrow, block, seq)` committed to this shard whose delivery record
    /// this GLOBAL view lacks: its block lists nothing from there on.
    pub missing_records: Vec<(bool, u64, u64)>,
    /// `(escrow, block, seq)` of the next item of each block with something
    /// pending: what its queue has below `seq` was taken, the rest is
    /// pending whether listed or not.
    pub next: Vec<(bool, u64, u64)>,
}

/// The outputs and escrows committed to the blocks `shard` owns that local
/// state has not taken yet. A block takes only its next item, so while that
/// item cannot land (its source frame is not here yet) nothing later in the
/// block can either. The blocks are therefore listed in turns, one item each,
/// and the next item of every pending block is always listed: one block's
/// backlog never keeps another block's outputs from being listed and their
/// source frames fetched. Beyond those first items the list stops at `cap`.
/// `global` is a view of GLOBAL state.
pub fn pending_census(
    global: &HypergraphState,
    local: &HypergraphState,
    network: &[u8; 32],
    application: &[u8; 32],
    shard: &[bool],
    limits: SnapshotLimits,
    cap: usize,
) -> Result<PendingCensus> {
    // Every width the application has placed at, narrowest first. Within one
    // width the shard owns exactly the blocks whose path extends its own, so
    // only those are enumerated (a whole-application holder at the widest
    // setting would otherwise walk 32,768 ids per pull); a width narrower than
    // the shard is skipped, since it owns no whole block there.
    let placed_at = global_commit::placement_width(global, application)?;
    let mut census = PendingCensus::default();
    // `(escrow, block, next seq, committed)` of each block with something
    // pending.
    let mut queues = Vec::new();
    for block in coin_blocks::owned_blocks(shard, placed_at) {
        debug_assert!(coin_blocks::shard_owns_block(shard, block));
        census.blocks += 1;
        // A re-placed orphan's records name deliveries of other blocks now.
        if global_commit::orphan(global, application, block)?.is_some_and(|orphan| orphan.moved) {
            continue;
        }
        for escrow in [false, true] {
            let (committed, taken) = if escrow {
                (
                    global_commit::escrow_sequence(global, application, block)?,
                    escrow_count(local, application, block)?,
                )
            } else {
                (
                    global_commit::block_sequence(global, application, block)?,
                    roots::block_count(local, network, application, block, limits)?,
                )
            };
            if taken < committed {
                census.pending += committed - taken;
                queues.push((escrow, block, taken, committed));
            }
        }
    }
    census.blocks_pending = queues.len();
    census.next = queues
        .iter()
        .map(|(escrow, block, taken, _)| (*escrow, *block, *taken))
        .collect();
    let mut first_round = true;
    loop {
        let mut listed = false;
        for queue in queues.iter_mut() {
            let (escrow, block, seq, committed) = *queue;
            if seq >= committed {
                continue;
            }
            if !first_round && census.items.len() >= cap {
                break;
            }
            let record = if escrow {
                global_commit::escrow_delivery(global, application, block, seq)?
            } else {
                global_commit::delivery(global, application, block, seq)?
            };
            let Some(record) = record else {
                census.missing_records.push((escrow, block, seq));
                queue.2 = committed;
                continue;
            };
            census.items.push(PendingDelivery {
                escrow,
                block,
                seq,
                address: record.address,
                source_frame: record.source_frame,
                tx_id: record.tx_id,
                source_shard: record.source_shard,
            });
            queue.2 = seq + 1;
            listed = true;
        }
        first_round = false;
        if !listed || census.items.len() >= cap {
            break;
        }
    }
    census.capped = queues.iter().any(|(_, _, seq, committed)| seq < committed);
    Ok(census)
}

/// What a committed operation delivered at `address`, rebuilt from the
/// operation bytes, or `None` if it created nothing there.
pub fn find_delivered(
    network: &[u8; 32],
    application: &[u8; 32],
    tp: u32,
    operation: &[u8],
    pending: &PendingDelivery,
) -> Result<Option<Delivered>> {
    let parameters = parameter_context(network, application);
    if pending.escrow {
        if tp != super::constants::TYPE_LATTICE_PENDING {
            return Ok(None);
        }
        let (address, blob) = escrow_record(network, application, operation, pending.source_frame)?;
        return Ok((address == pending.address).then_some(Delivered::Escrow(blob)));
    }
    for output in spend_entries::operation_outputs(network, application, tp, operation)? {
        if coin_identity(&parameters, pending.source_frame, &output)?.0 == pending.address {
            return Ok(Some(Delivered::Coin(output)));
        }
    }
    Ok(None)
}

/// `(escrow, address)` of everything [`find_delivered`] can find in a
/// committed operation executed in frame `source_frame`; empty when it
/// creates nothing.
pub fn delivered_addresses(
    network: &[u8; 32],
    application: &[u8; 32],
    tp: u32,
    operation: &[u8],
    source_frame: u64,
) -> Vec<(bool, [u8; 32])> {
    let parameters = parameter_context(network, application);
    let escrow = (tp == super::constants::TYPE_LATTICE_PENDING)
        .then(|| escrow_record(network, application, operation, source_frame).ok())
        .flatten()
        .map(|(address, _)| (true, address));
    let coins = spend_entries::operation_outputs(network, application, tp, operation)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|output| coin_identity(&parameters, source_frame, &output).ok())
        .map(|(address, _)| (false, address));
    escrow.into_iter().chain(coins).collect()
}

/// Build one delivery: its record proven at the newest global root retained at
/// or before `anchor`. `Ok(None)` when no retained root holds the record yet.
#[allow(clippy::too_many_arguments)]
pub fn build_delivery(
    global: &HypergraphState,
    clock: &dyn ClockStore,
    network: &[u8; 32],
    application: &[u8; 32],
    anchor: u64,
    pending: &PendingDelivery,
    delivered: Delivered,
) -> Result<Option<Vec<u8>>> {
    let (root, header) =
        super::reward_witness::newest_retained_global_root(global, clock, Some(anchor))?;
    let record = if pending.escrow {
        global_commit::escrow_delivery_address(application, pending.block, pending.seq)?
    } else {
        global_commit::delivery_address(application, pending.block, pending.seq)?
    };
    let Some(proof) = global
        .crdt()
        .global_vertex_membership_at_root(&root, &record)?
    else {
        return Ok(None);
    };
    let forest_proof = quil_forest::MembershipProof {
        inputs: vec![proof],
    }
    .to_bytes();
    CoinDelivery {
        network: *network,
        application: *application,
        cited_global_frame: header.frame_number,
        global_root: root,
        block: pending.block,
        seq: pending.seq,
        source_frame: pending.source_frame,
        tx_id: pending.tx_id,
        source_shard: pending.source_shard,
        delivered,
        forest_proof,
    }
    .encode()
    .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quil_lattice_ct::confidential::{AmountOpening, CommitmentKey};

    #[test]
    fn a_delivery_round_trips_and_binds_its_domain() {
        let (network, application) = ([1u8; 32], [2u8; 32]);
        let context = parameter_context(&network, &application);
        let delivery = CoinDelivery {
            network,
            application,
            cited_global_frame: 90,
            global_root: [3; 32],
            block: coin_blocks::block_id(coin_blocks::INITIAL_BLOCK_BITS, 5).unwrap(),
            seq: 7,
            source_frame: 40,
            tx_id: [4; 32],
            source_shard: quil_types::execution::ShardPath::from_bits(&[true, false]),
            delivered: Delivered::Coin(Output {
                owner: [5; IDENTITY_BYTES],
                commitment: CommitmentKey::derive(&context)
                    .commit(9, &AmountOpening::from_seed(&context, &[6; 32])),
                memo: [7; MEMO_BYTES],
            }),
            forest_proof: vec![8; 123],
        };
        let bytes = delivery.encode().unwrap();
        assert_eq!(
            CoinDelivery::decode(&bytes, &network, &application).unwrap(),
            delivery
        );
        assert!(CoinDelivery::decode(&bytes, &[9; 32], &application).is_err());
        assert!(CoinDelivery::decode(&bytes, &network, &[9; 32]).is_err());
        assert!(CoinDelivery::decode(&bytes[..bytes.len() - 1], &network, &application).is_err());
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(CoinDelivery::decode(&extended, &network, &application).is_err());
        // An escrow delivery round-trips under its own version.
        let escrow = CoinDelivery {
            delivered: Delivered::Escrow(vec![9; 500]),
            ..delivery
        };
        let bytes = escrow.encode().unwrap();
        assert_eq!(&bytes[4..12], ESCROW_DELIVERY_VERSION);
        assert_eq!(
            CoinDelivery::decode(&bytes, &network, &application).unwrap(),
            escrow
        );
        assert!(CoinDelivery::decode(&bytes[..bytes.len() - 1], &network, &application).is_err());
    }

    /// A live width run: once the application split past six bits, GLOBAL
    /// placed new coins in wider blocks, and every replica of the receiving
    /// shard refused them ("block beyond the accumulator's current width")
    /// because its own width record was never written.
    #[test]
    fn a_coin_delivered_into_a_block_wider_than_six_bits_is_placed() {
        let (network, application) = ([1u8; 32], [2u8; 32]);
        let context = parameter_context(&network, &application);
        let state =
            HypergraphState::new(std::sync::Arc::new(quil_hypergraph::HypergraphCrdt::new(
                std::sync::Arc::new(quil_hypergraph::testing::MemStore::new()),
                std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
            )));
        let limits = SnapshotLimits {
            max_coins: 64,
            max_depth: 32,
            max_nodes: 1 << 14,
        };
        let coin = |seed: u8| {
            let output = Output {
                owner: [seed; IDENTITY_BYTES],
                commitment: CommitmentKey::derive(&context).commit(
                    u128::from(seed),
                    &AmountOpening::from_seed(&context, &[seed; 32]),
                ),
                memo: [seed; MEMO_BYTES],
            };
            coin_identity(&context, 5, &output).unwrap()
        };
        let place = |address: &[u8; 32], tree, block, seq| {
            place_committed(
                &state,
                5,
                &network,
                &application,
                address,
                tree,
                block,
                seq,
                &[],
                limits,
            )
        };
        assert_eq!(
            roots::block_width(&state, &application).unwrap(),
            coin_blocks::INITIAL_BLOCK_BITS
        );

        let (first, tree) = coin(3);
        let wide = coin_blocks::block_for_address(9, &first).unwrap();
        place(&first, tree, wide, 0).expect("a nine-bit block is accepted");
        assert_eq!(
            roots::block_count(&state, &network, &application, wide, limits).unwrap(),
            1
        );

        // A six-bit coin lives beside it.
        let (second, tree) = coin(4);
        let narrow =
            coin_blocks::block_for_address(coin_blocks::INITIAL_BLOCK_BITS, &second).unwrap();
        place(&second, tree, narrow, 0).expect("a six-bit block is accepted");

        // Out of sequence, or in a block its address does not select, is refused.
        let (third, tree) = coin(5);
        let own = coin_blocks::block_for_address(9, &third).unwrap();
        assert!(place(&third, tree, own, 3).is_err(), "out of sequence");
        assert_ne!(own, wide);
        let (_, tree) = coin(5);
        let wrong = place(&third, tree, wide, 1).unwrap_err();
        assert!(
            wrong
                .to_string()
                .contains("does not sit in its delivered block"),
            "{wrong}"
        );
    }

    /// After a split past a block's width, the shard holding the block's
    /// records attests what it received; an output GLOBAL then re-places lands
    /// once, and one that had already landed cannot land again.
    #[test]
    fn a_holder_attests_its_block_and_a_re_placed_output_lands_once() {
        use super::super::shard_accumulator::{self, BlockAttestation, ShardReport};
        let (network, application) = ([1u8; 32], [2u8; 32]);
        let context = parameter_context(&network, &application);
        let state =
            HypergraphState::new(std::sync::Arc::new(quil_hypergraph::HypergraphCrdt::new(
                std::sync::Arc::new(quil_hypergraph::testing::MemStore::new()),
                std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
            )));
        let limits = SnapshotLimits {
            max_coins: 64,
            max_depth: 32,
            max_nodes: 1 << 14,
        };
        let coin = |seed: u8| {
            let output = Output {
                owner: [seed; IDENTITY_BYTES],
                commitment: CommitmentKey::derive(&context).commit(
                    u128::from(seed),
                    &AmountOpening::from_seed(&context, &[seed; 32]),
                ),
                memo: [seed; MEMO_BYTES],
            };
            coin_identity(&context, 5, &output).unwrap()
        };
        let (delivered, tree) = coin(3);
        let narrow = coin_blocks::block_for_address(7, &delivered).unwrap();
        place_committed(
            &state,
            5,
            &network,
            &application,
            &delivered,
            tree,
            narrow,
            0,
            &[],
            limits,
        )
        .unwrap();
        // The frame's end folds the coin into its block.
        roots::fold_placed(&state, 5, &network, &application, limits).unwrap();

        let path = coin_blocks::block_path(narrow);
        let holder: Vec<bool> = path.iter().copied().chain([false]).collect();
        let sibling: Vec<bool> = path.iter().copied().chain([true]).collect();
        let report = shard_accumulator::shard_report(&state, &network, &application, &holder, true)
            .unwrap()
            .unwrap();
        assert!(report.attestations.contains(&BlockAttestation {
            block: narrow,
            coins: 1,
            escrows: 0
        }));
        assert!(
            report
                .attestations
                .iter()
                .all(|a| a.block == narrow || a.coins == 0),
            "{:?}",
            report.attestations
        );
        let bytes = report.encode().unwrap();
        assert_eq!(&bytes[..8], shard_accumulator::ATTESTING_REPORT_VERSION);
        assert_eq!(ShardReport::decode(&bytes).unwrap(), report);
        let other = shard_accumulator::shard_report(&state, &network, &application, &sibling, true)
            .unwrap();
        assert!(other.is_none_or(|report| report.attestations.iter().all(|a| a.block != narrow)));
        assert!(
            shard_accumulator::shard_report(&state, &network, &application, &holder, false)
                .unwrap()
                .is_none(),
            "before the re-placement frame nothing is attested"
        );

        // GLOBAL moved everything past the attested count to width eight.
        let (again, tree) = coin(3);
        let refused = place_committed(
            &state,
            9,
            &network,
            &application,
            &again,
            tree,
            coin_blocks::block_for_address(8, &again).unwrap(),
            0,
            &[],
            limits,
        )
        .unwrap_err();
        assert!(
            refused.to_string().contains("coin already present"),
            "{refused}"
        );
        let (moved, tree) = coin(4);
        let target = coin_blocks::block_for_address(8, &moved).unwrap();
        let seq = roots::block_count(&state, &network, &application, target, limits).unwrap();
        place_committed(
            &state,
            9,
            &network,
            &application,
            &moved,
            tree,
            target,
            seq,
            &[],
            limits,
        )
        .unwrap();
    }

    /// A voter reads a delivery's application and block from its fixed
    /// header (`global_commit::delivery_target`): both envelopes encode
    /// them where it reads them, and other bytes name none.
    #[test]
    fn a_delivery_names_its_block_where_a_voter_reads_it() {
        let (network, application) = ([1u8; 32], [2u8; 32]);
        let parameters = parameter_context(&network, &application);
        let coin = Output {
            owner: [3; IDENTITY_BYTES],
            commitment: CommitmentKey::derive(&parameters)
                .commit(3, &AmountOpening::from_seed(&parameters, &[3; 32])),
            memo: [3; MEMO_BYTES],
        };
        for delivered in [Delivered::Coin(coin), Delivered::Escrow(vec![4; 8])] {
            let bytes = CoinDelivery {
                network,
                application,
                cited_global_frame: u64::MAX,
                global_root: [5; 32],
                block: 0x0102_0304_0506_0708,
                seq: u64::MAX,
                source_frame: u64::MAX,
                tx_id: [6; 32],
                source_shard: quil_types::execution::ShardPath::from_bits(&[true; 6]),
                delivered,
                forest_proof: vec![7; 16],
            }
            .encode()
            .unwrap();
            assert_eq!(
                global_commit::delivery_target(&bytes),
                Some((application, 0x0102_0304_0506_0708))
            );
            assert_eq!(global_commit::delivery_target(&bytes[..123]), None);
            let mut other = bytes.clone();
            other[3] ^= 1;
            assert_eq!(global_commit::delivery_target(&other), None);
        }
    }

    /// GLOBAL state where `outputs` (first address byte, count) were each
    /// committed by their own operation, executed on an eight-bit shard of
    /// zeros: GLOBAL places them at width eight, in the block their first byte
    /// names. Returns the state and each group's block.
    fn committed(outputs: &[(u8, u32)]) -> (HypergraphState, Vec<u64>) {
        let global = mem_state(&mem_crdt());
        let source = quil_types::execution::ShardPath::from_bits(&[false; 8]);
        let mut blocks = Vec::new();
        let mut n = 0u32;
        for (first_byte, count) in outputs {
            for _ in 0..*count {
                n += 1;
                let mut output = [0u8; 32];
                output[0] = *first_byte;
                output[28..].copy_from_slice(&n.to_be_bytes());
                let mut tx_id = [0u8; 32];
                tx_id[..4].copy_from_slice(&n.to_be_bytes());
                let mut marker = tx_id;
                marker[31] = 1;
                let outcome = global_commit::commit_entry(
                    &global,
                    100,
                    &[2u8; 32],
                    &global_commit::SpendEntry {
                        kind: 0x0512,
                        tx_id,
                        source_frame: 40 + u64::from(n),
                        context: [8; 32],
                        root_digest: None,
                        consumptions: vec![marker],
                        outputs: vec![output],
                        escrow_create: None,
                        escrow_claim: None,
                        fee: 0,
                        settlement: None,
                    },
                    source,
                )
                .unwrap();
                assert!(
                    matches!(outcome, global_commit::Outcome::Committed { .. }),
                    "{outcome:?}"
                );
            }
            let mut address = [0u8; 32];
            address[0] = *first_byte;
            blocks.push(coin_blocks::block_for_address(8, &address).unwrap());
        }
        global.commit().unwrap();
        (global, blocks)
    }

    const SIX_ZEROS: [bool; 6] = [false; 6];
    const LIMITS: SnapshotLimits = SnapshotLimits {
        max_coins: 64,
        max_depth: 32,
        max_nodes: 1 << 14,
    };

    /// A shard's pending deliveries were listed block
    /// by block up to the per-frame cap, so a block whose backlog its leaders
    /// could not deliver (its source frame missing) filled the list. The
    /// outputs committed to every later block of the shard were never listed,
    /// so their source frames were never fetched: stranded, with nothing
    /// logged. Every pending block's next output is listed now.
    #[test]
    fn a_backlogged_block_does_not_strand_the_outputs_of_later_blocks() {
        let cap = MAX_DELIVERIES_PER_FRAME;
        let (global, blocks) = committed(&[(0, cap as u32 + 6), (2, 1)]);
        let (backlogged, later) = (blocks[0], blocks[1]);
        assert_ne!(backlogged, later);
        let local = mem_state(&mem_crdt());
        let pending = pending_deliveries(
            &global, &local, &[1u8; 32], &[2u8; 32], &SIX_ZEROS, LIMITS, cap,
        )
        .unwrap();
        let listed: std::collections::BTreeSet<u64> =
            pending.iter().map(|item| item.block).collect();
        assert!(
            listed.contains(&later),
            "the output committed to block {later} is stranded: all {} items listed are block \
             {backlogged}'s backlog",
            pending.len()
        );
        assert_eq!(pending.len(), cap, "the cap still bounds the list");
        // Each block's items are listed in sequence from its next index.
        for block in [backlogged, later] {
            let seqs: Vec<u64> = pending
                .iter()
                .filter(|item| item.block == block)
                .map(|item| item.seq)
                .collect();
            assert_eq!(seqs, (0..seqs.len() as u64).collect::<Vec<_>>());
        }
    }

    /// The census counts the whole backlog, not only what it lists.
    #[test]
    fn the_census_counts_the_whole_backlog() {
        let cap = MAX_DELIVERIES_PER_FRAME;
        let (global, blocks) = committed(&[(0, cap as u32 + 6), (2, 1)]);
        let local = mem_state(&mem_crdt());
        let census = pending_census(
            &global, &local, &[1u8; 32], &[2u8; 32], &SIX_ZEROS, LIMITS, cap,
        )
        .unwrap();
        assert_eq!(census.items.len(), cap);
        assert_eq!(census.pending, cap as u64 + 7);
        assert_eq!(census.blocks_pending, 2);
        assert_eq!(census.blocks, 7, "widths six to eight under six bits");
        let next: Vec<_> = blocks.iter().map(|block| (false, *block, 0)).collect();
        assert_eq!(census.next, next, "each pending block's next item");
        assert!(census.capped);
        assert!(census.missing_records.is_empty());
    }

    /// The next output of every pending block is listed even when there are
    /// more such blocks than the cap allows items.
    #[test]
    fn every_pending_block_lists_its_next_output_beyond_the_cap() {
        let (global, blocks) = committed(&[(0, 2), (1, 1), (3, 1)]);
        let local = mem_state(&mem_crdt());
        let census = pending_census(
            &global, &local, &[1u8; 32], &[2u8; 32], &SIX_ZEROS, LIMITS, 1,
        )
        .unwrap();
        let heads: Vec<(u64, u64)> = census
            .items
            .iter()
            .map(|item| (item.block, item.seq))
            .collect();
        assert_eq!(
            heads,
            blocks.iter().map(|block| (*block, 0)).collect::<Vec<_>>(),
            "a pending block's next output is unlisted"
        );
        assert!(census.capped, "the second output of block {}", blocks[0]);
        assert_eq!(census.pending, 4);
    }

    /// A committed output whose delivery record this GLOBAL view lacks is
    /// counted and named, and leaves the other blocks listed.
    #[test]
    fn a_missing_delivery_record_is_counted_and_spares_other_blocks() {
        let (global, blocks) = committed(&[(0, 2), (2, 1)]);
        super::super::global_accumulator::clear_record(
            &global,
            101,
            &global_commit::delivery_address(&[2u8; 32], blocks[0], 0).unwrap(),
        )
        .unwrap();
        global.commit().unwrap();
        let local = mem_state(&mem_crdt());
        let census = pending_census(
            &global,
            &local,
            &[1u8; 32],
            &[2u8; 32],
            &SIX_ZEROS,
            LIMITS,
            MAX_DELIVERIES_PER_FRAME,
        )
        .unwrap();
        assert_eq!(census.missing_records, vec![(false, blocks[0], 0)]);
        assert_eq!(
            census
                .items
                .iter()
                .map(|item| (item.block, item.seq))
                .collect::<Vec<_>>(),
            vec![(blocks[1], 0)]
        );
        assert_eq!(census.pending, 3);
        assert!(!census.capped);
    }

    fn mem_state(crdt: &std::sync::Arc<quil_hypergraph::HypergraphCrdt>) -> HypergraphState {
        HypergraphState::new(crdt.clone())
    }

    fn mem_crdt() -> std::sync::Arc<quil_hypergraph::HypergraphCrdt> {
        std::sync::Arc::new(quil_hypergraph::HypergraphCrdt::new(
            std::sync::Arc::new(quil_hypergraph::testing::MemStore::new()),
            std::sync::Arc::new(quil_types::crypto::NoopInclusionProver),
        ))
    }

    /// Seeds of coins in two six-bit blocks, three in the first and one in the
    /// second, placed interleaved: `(seed, block, seq)`.
    fn frame_of_coins(
        coin: impl Fn(u8) -> ([u8; 32], quil_tries::VectorCommitmentTree),
    ) -> Vec<(u8, u64, u64)> {
        let mut by_block = std::collections::BTreeMap::<u64, Vec<u8>>::new();
        for seed in 1..=u8::MAX {
            let (address, _) = coin(seed);
            let block =
                coin_blocks::block_for_address(coin_blocks::INITIAL_BLOCK_BITS, &address).unwrap();
            by_block.entry(block).or_default().push(seed);
            let Some((&shared, seeds)) = by_block.iter().find(|(_, seeds)| seeds.len() == 3) else {
                continue;
            };
            let Some((&single, other)) = by_block.iter().find(|(block, _)| **block != shared)
            else {
                continue;
            };
            return vec![
                (seeds[0], shared, 0),
                (other[0], single, 0),
                (seeds[1], shared, 1),
                (seeds[2], shared, 2),
            ];
        }
        unreachable!("three coins share a block among 255");
    }

    /// The coins a frame's deliveries place are counted as each lands and
    /// folded once, at the frame's end: the blocks' records, the root and the
    /// report are what refreshing the root after every delivery gave.
    #[test]
    fn a_frames_coins_fold_once_into_what_refreshing_each_gave() {
        use super::super::state::{block_record_address, BLOCK_FRONTIER_TAG, BLOCK_ROOT_TAG};
        let (network, application) = ([1u8; 32], [2u8; 32]);
        let context = parameter_context(&network, &application);
        let key = CommitmentKey::derive(&context);
        let limits = SnapshotLimits {
            max_coins: 64,
            max_depth: 32,
            max_nodes: 1 << 14,
        };
        let coin = |seed: u8| {
            let output = Output {
                owner: [seed; IDENTITY_BYTES],
                commitment: key.commit(
                    u128::from(seed),
                    &AmountOpening::from_seed(&context, &[seed; 32]),
                ),
                memo: [seed; MEMO_BYTES],
            };
            coin_identity(&context, 5, &output).unwrap()
        };
        let frame = frame_of_coins(coin);
        let place = |state: &HypergraphState, seed: u8, block: u64, seq: u64| {
            let (address, tree) = coin(seed);
            place_committed(
                state,
                5,
                &network,
                &application,
                &address,
                tree,
                block,
                seq,
                &[],
                limits,
            )
        };

        // Each delivery its own message, refreshing the root as it placed.
        let refreshed = mem_state(&mem_crdt());
        for &(seed, block, seq) in &frame {
            place(&refreshed, seed, block, seq).unwrap();
            roots::refresh_root(&refreshed, &network, &application, limits).unwrap();
            refreshed.commit().unwrap();
            refreshed.abort();
        }

        let crdt = mem_crdt();
        let messages = mem_state(&crdt);
        for &(seed, block, seq) in &frame {
            place(&messages, seed, block, seq).unwrap();
            messages.commit().unwrap();
            messages.abort();
        }
        let (shared, single) = (frame[0].1, frame[1].1);
        assert_eq!(
            roots::block_count(&messages, &network, &application, shared, limits).unwrap(),
            3,
            "a placed coin is counted at once"
        );
        assert!(
            roots::block_root(&messages, &application, shared)
                .unwrap()
                .is_none(),
            "the blocks take the coins when they are folded"
        );
        assert!(
            place(&messages, frame[0].0, shared, 3).is_err(),
            "a coin placed this frame is present"
        );

        let end = mem_state(&crdt);
        let published = roots::fold_placed(&end, 5, &network, &application, limits)
            .unwrap()
            .expect("the frame placed coins");
        end.commit().unwrap();
        end.abort();
        assert!(
            roots::fold_placed(&end, 5, &network, &application, limits)
                .unwrap()
                .is_none(),
            "a frame's coins are folded once"
        );

        let disc = vertex_adds_discriminator().unwrap();
        for block in [shared, single] {
            for tag in [BLOCK_FRONTIER_TAG, BLOCK_ROOT_TAG] {
                let address = block_record_address(tag, block);
                let record = end.get(&application, &address, &disc).unwrap();
                assert!(record.is_some());
                assert_eq!(
                    record,
                    refreshed.get(&application, &address, &disc).unwrap()
                );
            }
            assert_eq!(
                roots::block_count(&end, &network, &application, block, limits).unwrap(),
                roots::block_count(&refreshed, &network, &application, block, limits).unwrap()
            );
        }
        assert_eq!(
            Some(published.clone()),
            roots::read_current(&refreshed, &network, &application).unwrap()
        );
        assert_eq!(
            published,
            roots::full_rebuild_root(&end, &network, &application, limits).unwrap()
        );
        assert_eq!(published.coins, 4);
        let report = |state: &HypergraphState| {
            super::super::shard_accumulator::shard_report(state, &network, &application, &[], true)
                .unwrap()
        };
        assert_eq!(report(&end), report(&refreshed));
    }

    /// The coin cap refuses the placement that would pass it, as the fold of
    /// that placement did, counting the coins folded and those placed since.
    #[test]
    fn the_coin_cap_refuses_a_placement_before_its_fold() {
        let (network, application) = ([1u8; 32], [2u8; 32]);
        let context = parameter_context(&network, &application);
        let key = CommitmentKey::derive(&context);
        let limits = SnapshotLimits {
            max_coins: 3,
            max_depth: 32,
            max_nodes: 1 << 14,
        };
        let coin = |seed: u8| {
            let output = Output {
                owner: [seed; IDENTITY_BYTES],
                commitment: key.commit(
                    u128::from(seed),
                    &AmountOpening::from_seed(&context, &[seed; 32]),
                ),
                memo: [seed; MEMO_BYTES],
            };
            coin_identity(&context, 5, &output).unwrap()
        };
        let frame = frame_of_coins(coin);
        let crdt = mem_crdt();
        let state = mem_state(&crdt);
        let place = |&(seed, block, seq): &(u8, u64, u64)| {
            let (address, tree) = coin(seed);
            let placed = place_committed(
                &state,
                5,
                &network,
                &application,
                &address,
                tree,
                block,
                seq,
                &[],
                limits,
            );
            state.commit().unwrap();
            state.abort();
            (address, placed)
        };
        place(&frame[0]).1.unwrap();
        let end = mem_state(&crdt);
        roots::fold_placed(&end, 5, &network, &application, limits)
            .unwrap()
            .unwrap();
        end.commit().unwrap();
        end.abort();
        place(&frame[1]).1.unwrap();
        place(&frame[2]).1.unwrap();

        let (refused, placed) = place(&frame[3]);
        assert!(placed.is_err(), "a fourth coin passes the cap of three");
        let disc = vertex_adds_discriminator().unwrap();
        assert!(state.get(&application, &refused, &disc).unwrap().is_none());
        assert_eq!(
            roots::block_count(&state, &network, &application, frame[3].1, limits).unwrap(),
            2
        );
        assert_eq!(
            roots::fold_placed(&end, 5, &network, &application, limits)
                .unwrap()
                .unwrap()
                .coins,
            3
        );
    }
}
