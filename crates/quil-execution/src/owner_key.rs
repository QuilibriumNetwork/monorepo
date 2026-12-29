//! A hypergraph or compute deploy names three keys, but older builds store
//! only its read and write keys, so no owner's update of one could be
//! verified. From [`owner_key_frame`] on, a deploy naming an owner stores the
//! owner key as the third entry of its configuration. The entry is part of
//! the configuration digest, so such a deploy derives its application's
//! domain from the owner too, and one deploy cannot take another owner's
//! domain. A deploy naming no owner is stored, and addressed, as before.
//!
//! An update rests on stored state alone, not on the frame: it applies when
//! the application holds an owner key ([`stored_application`]) and that owner
//! signed it. An application deployed before the frame, or without an owner,
//! holds none and cannot be updated; its owner deploys it again with a fresh
//! read key.
//!
//! A code finalize, which every build without the frame refuses, applies in a
//! frame from the owner key frame on, to a compute application that holds an
//! owner key, when the application's write key signed it
//! ([`code_finalize_key`]). A leader citing an anchor before the frame only
//! gets it refused, so voters need no check of their own for it.
//!
//! An application shard's frame is judged by its GLOBAL anchor, which its
//! leader picks among the GLOBAL frames its voters hold. A voter whose own
//! latest GLOBAL frame has reached the owner key frame therefore refuses a
//! proposal judged before it that carries a deploy [`carries_owned_deploy`]
//! finds, and a leader near the frame holds such bundles until its anchor
//! reaches the frame.

use quil_types::error::{QuilError, Result};
use quil_types::execution::FrameExecutionContext;

/// The GLOBAL frame from which a hypergraph or compute deploy stores its
/// owner key. Consensus-affecting for GLOBAL, where deploys execute, and for
/// application shards: from the frame, a build without the rule stores the
/// deploy without its owner under another domain. Not scheduled on mainnet
/// until a devnet crossing and a census of archives and workers running a
/// release that carries it; `QUIL_OWNER_KEY_FRAME` elsewhere, zero (always)
/// by default.
pub const MAINNET_OWNER_KEY_FRAME: Option<u64> = None;

// A shard frame naming no GLOBAL anchor is judged by its own number, which
// voters refuse from the required-anchor epoch; and an update is safe to
// accept only where it cannot be replayed. The frame must follow both.
const _: () = assert!(match MAINNET_OWNER_KEY_FRAME {
    Some(frame) => match quil_types::consensus::MAINNET_REQUIRED_ANCHOR_EPOCH {
        Some(epoch) =>
            frame / quil_types::consensus::EPOCH_LENGTH_FRAMES >= epoch
                && frame >= crate::config_replay::MAINNET_CONFIG_REPLAY_FRAME,
        None => false,
    },
    None => true,
});

/// The setting naming the frame on a test network.
pub const OWNER_KEY_FRAME_SETTING: &str = "QUIL_OWNER_KEY_FRAME";

/// Configuration entry holding the owner key, after the read key at
/// `[0 << 2]` and the write key at `[1 << 2]`.
pub const OWNER_KEY_ENTRY: [u8; 1] = [2u8 << 2];

static OWNER_KEY_FRAME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

thread_local! {
    static OWNER_KEY_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn owner_key_frame_for(network: u8, setting: Option<&str>) -> u64 {
    if network == 0 {
        return MAINNET_OWNER_KEY_FRAME.unwrap_or(u64::MAX);
    }
    setting.and_then(|value| value.parse().ok()).unwrap_or(0)
}

/// Fix this process's owner key frame from its network, and return it
/// (`u64::MAX`: never). Called at startup before any frame is processed, and
/// by the client before it builds a deploy; the first call decides.
pub fn init_owner_key_frame(network: u8) -> u64 {
    *OWNER_KEY_FRAME.get_or_init(|| {
        owner_key_frame_for(
            network,
            std::env::var(OWNER_KEY_FRAME_SETTING).ok().as_deref(),
        )
    })
}

pub fn owner_key_frame() -> u64 {
    if let Some(frame) = OWNER_KEY_OVERRIDE.with(|cell| cell.get()) {
        return frame;
    }
    *OWNER_KEY_FRAME.get_or_init(|| {
        std::env::var(OWNER_KEY_FRAME_SETTING)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    })
}

/// Set the owner key frame for the calling thread only (tests).
pub fn set_owner_key_frame_for_thread(frame: Option<u64>) {
    OWNER_KEY_OVERRIDE.with(|cell| cell.set(frame));
}

/// Whether a deploy judged at GLOBAL frame `frame` stores its owner key.
pub fn owner_key_stored_at(frame: u64) -> bool {
    frame >= owner_key_frame()
}

/// Whether a deploy executing in `context` stores its owner key, judged by
/// the GLOBAL frame it names: an application shard's frame by its certified
/// GLOBAL anchor, a GLOBAL frame by the frame before it (the GLOBAL
/// materializer passes `frame - 1`), so GLOBAL stores it from the frame after
/// the owner key frame. A context naming none is judged by its own number.
pub fn owner_key_stored(context: FrameExecutionContext) -> bool {
    owner_key_stored_at(
        context
            .finalized_global_frame
            .unwrap_or(context.frame_number),
    )
}

/// Whether `message`, a canonical message bundle or request, carries a
/// hypergraph or compute deploy naming an owner: one a frame before the owner
/// key frame stores otherwise than a later one does. A deploy or message that
/// does not decode is refused on both sides of the frame, so it is not
/// counted.
pub fn carries_owned_deploy(message: &[u8]) -> bool {
    use crate::compute_intrinsic::config::{
        ComputeConfiguration, ComputeDeploy, TYPE_COMPUTE_DEPLOY,
    };
    use crate::hypergraph_intrinsic::{HypergraphDeploy, TYPE_HYPERGRAPH_DEPLOYMENT};
    use crate::message_envelope::{
        CanonicalMessageBundle, CanonicalMessageRequest, TYPE_MESSAGE_BUNDLE, TYPE_MESSAGE_REQUEST,
    };
    let requests = match message
        .get(..4)
        .map(|prefix| u32::from_be_bytes(prefix.try_into().unwrap()))
    {
        Some(TYPE_MESSAGE_BUNDLE) => match CanonicalMessageBundle::from_canonical_bytes(message) {
            Ok(bundle) => bundle.requests.into_iter().flatten().collect(),
            Err(_) => return false,
        },
        Some(TYPE_MESSAGE_REQUEST) => {
            match CanonicalMessageRequest::from_canonical_bytes(message) {
                Ok(request) => vec![request],
                Err(_) => return false,
            }
        }
        _ => return false,
    };
    requests
        .iter()
        .any(|request| match request.inner_type_prefix {
            TYPE_HYPERGRAPH_DEPLOYMENT => {
                HypergraphDeploy::from_canonical_bytes(&request.inner_bytes).is_ok_and(|deploy| {
                    deploy
                        .config
                        .is_some_and(|config| !config.owner_public_key.is_empty())
                })
            }
            TYPE_COMPUTE_DEPLOY => ComputeDeploy::from_canonical_bytes(&request.inner_bytes)
                .and_then(|deploy| ComputeConfiguration::from_canonical_bytes(&deploy.config))
                .is_ok_and(|config| !config.owner_public_key.is_empty()),
            _ => false,
        })
}

/// A hypergraph or compute application as state holds it: its metadata vertex
/// and the configuration sealed in it.
pub struct StoredApplication {
    metadata: quil_tries::VectorCommitmentTree,
    config: quil_tries::VectorCommitmentTree,
}

impl StoredApplication {
    fn decode(vertex: &[u8], type_domain: &[u8; 32]) -> Option<Self> {
        let metadata = quil_tries::VectorCommitmentTree {
            root: quil_tries::deserialize_go_tree(vertex).ok()?,
        };
        if metadata.get(&[0xff; 32])? != type_domain.as_slice() {
            return None;
        }
        let config = quil_tries::VectorCommitmentTree {
            root: quil_tries::deserialize_go_tree(metadata.get(&[16u8 << 2])?).ok()?,
        };
        Some(Self { metadata, config })
    }

    /// The key that signs its updates; `None` when it holds none, and so
    /// cannot be updated.
    pub fn owner_public_key(&self) -> Option<&[u8]> {
        self.config
            .get(&OWNER_KEY_ENTRY)
            .filter(|key| key.len() == quil_crypto::FALCON_PUBLIC_KEY_LEN)
    }

    /// The key that signs writes to it.
    pub fn write_public_key(&self) -> Option<&[u8]> {
        self.config.get(&[1u8 << 2]).filter(|key| !key.is_empty())
    }

    /// The schema in force ([`effective_rdf_schema`]).
    pub fn rdf_schema(&self) -> Option<&[u8]> {
        effective_rdf_schema(&self.metadata)
    }
}

/// The schema in force in an application's metadata vertex: the last one an
/// update wrote (`[3 << 2]`), else the deployed one (`[2 << 2]`).
pub fn effective_rdf_schema(metadata: &quil_tries::VectorCommitmentTree) -> Option<&[u8]> {
    [3u8 << 2, 2u8 << 2]
        .into_iter()
        .find_map(|key| metadata.get(&[key]).filter(|schema| !schema.is_empty()))
}

/// The application of kind `type_domain` that `state` holds at `domain`,
/// changes of the message being executed included; `None` when there is none
/// of that kind.
pub fn stored_application(
    state: &crate::hypergraph_state::HypergraphState,
    domain: &[u8],
    type_domain: &[u8; 32],
) -> Result<Option<StoredApplication>> {
    Ok(crate::config_replay::metadata_vertex(state, domain)?
        .and_then(|vertex| StoredApplication::decode(&vertex, type_domain)))
}

/// The write key of the compute application at `address`, which signs its code
/// finalizes; for a frame from the owner key frame on ([`owner_key_stored`]).
/// An application holding no owner key is refused, as its updates are: it was
/// deployed before the frame, or naming no owner.
pub fn code_finalize_key(
    state: &crate::hypergraph_state::HypergraphState,
    address: &[u8],
) -> Result<Vec<u8>> {
    let refused = |reason: &str| {
        QuilError::InvalidArgument(format!(
            "code finalize of {}: {reason}",
            hex::encode(address)
        ))
    };
    let application = stored_application(state, address, &crate::domains::COMPUTE)?
        .ok_or_else(|| refused("no compute application is deployed there"))?;
    if application.owner_public_key().is_none() {
        return Err(refused(
            "it holds no owner key: it was deployed before the owner key frame or without an \
             owner; deploy it again with an owner and a fresh read key",
        ));
    }
    application
        .write_public_key()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| refused("it holds no write key"))
}

/// The kind of application an update changes.
pub struct UpdateKind {
    name: &'static str,
    type_domain: fn() -> [u8; 32],
    tag: &'static [u8],
}

impl UpdateKind {
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The application whose metadata vertex is `vertex`, as
    /// [`verify_update`] reads it; `None` when it is not one of this kind.
    pub fn stored(&self, vertex: &[u8]) -> Option<StoredApplication> {
        StoredApplication::decode(vertex, &(self.type_domain)())
    }
}

pub const HYPERGRAPH_UPDATE: UpdateKind = UpdateKind {
    name: "hypergraph",
    type_domain: crate::hypergraph_intrinsic::hypergraph_base_domain,
    tag: crate::config_replay::HYPERGRAPH_UPDATE_TAG,
};

pub const COMPUTE_UPDATE: UpdateKind = UpdateKind {
    name: "compute",
    type_domain: || crate::domains::COMPUTE,
    tag: crate::config_replay::COMPUTE_UPDATE_TAG,
};

/// What [`verify_update`] reads of an update.
pub struct SignedUpdate<'a> {
    /// The owner key of the new configuration, if the update carries one.
    pub config_owner: Option<&'a [u8]>,
    /// The new schema; empty when the update carries none.
    pub rdf_schema: &'a [u8],
    /// The update's canonical bytes with its signature cleared.
    pub message: &'a [u8],
    pub signature: &'a [u8],
}

/// Verify an update of the application at `address`: it holds an owner key,
/// that owner signed the update, a new configuration names an owner (else the
/// application could never be updated again), and a new schema only adds to
/// the one in force. In a frame (`context`) the signature must bind as the
/// frame requires ([`crate::config_replay::update_separator`]); admission
/// knows no frame and accepts either form. Without a stored owner no
/// signature is checked.
pub fn verify_update(
    state: &crate::hypergraph_state::HypergraphState,
    address: &[u8],
    kind: &UpdateKind,
    update: &SignedUpdate<'_>,
    key_manager: &dyn quil_types::crypto::KeyManager,
    context: Option<FrameExecutionContext>,
) -> Result<()> {
    use crate::config_replay::{stored_binding, update_separator, update_signing_domain};
    let name = kind.name;
    let refused = |reason: String| {
        QuilError::InvalidArgument(format!(
            "{name} update of {}: {reason}",
            hex::encode(address)
        ))
    };
    let application = stored_application(state, address, &(kind.type_domain)())?
        .ok_or_else(|| refused(format!("no {name} application is deployed there")))?;
    let owner = application.owner_public_key().ok_or_else(|| {
        refused(
            "it holds no owner key, so it cannot be updated; deploy it again with an owner \
             and a fresh read key"
                .into(),
        )
    })?;
    if update.config_owner.is_some_and(|key| key.is_empty()) {
        return Err(refused("the new configuration names no owner key".into()));
    }
    let separators = match context {
        Some(context) => vec![update_separator(state, address, kind.tag, context)?],
        None => vec![
            update_signing_domain(
                address,
                kind.tag,
                stored_binding(state, address)?.as_deref(),
            ),
            update_signing_domain(address, kind.tag, None),
        ],
    };
    let mut signed = false;
    for separator in &separators {
        signed = key_manager.validate_signature(
            quil_types::crypto::KeyType::Falcon512,
            owner,
            update.message,
            update.signature,
            separator,
        )?;
        if signed {
            break;
        }
    }
    if !signed {
        return Err(refused(
            "the signature does not verify against its owner key".into(),
        ));
    }
    match application.rdf_schema() {
        Some(prior) if !update.rdf_schema.is_empty() => {
            crate::hypergraph_intrinsic::validate_rdf_schema_evolution(prior, update.rdf_schema)
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_test_network_reads_the_owner_key_setting() {
        assert_eq!(MAINNET_OWNER_KEY_FRAME, None);
        for setting in [None, Some("5"), Some("bad")] {
            assert_eq!(
                owner_key_frame_for(0, setting),
                u64::MAX,
                "mainnet read the setting {setting:?}"
            );
        }
        assert_eq!(owner_key_frame_for(1, Some("4")), 4);
        assert_eq!(owner_key_frame_for(1, None), 0);
        assert_eq!(owner_key_frame_for(1, Some("bad")), 0);
        assert_eq!(OWNER_KEY_FRAME_SETTING, "QUIL_OWNER_KEY_FRAME");
    }
}
