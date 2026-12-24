//! Protobuf-JSON ("protojson") serialization, byte-compatible with Go's
//! `protojson.MarshalOptions{EmitUnpopulated: true}`.
//!
//! The Go explorer marshals a handful of protobuf messages with protojson:
//! lowerCamelCase field (json) names, `bytes` as standard base64, 64-bit
//! integers as JSON strings, enums as their string names, and — because of
//! `EmitUnpopulated` — every field present even when it holds its zero value.
//!
//! prost-generated Rust types carry none of that. Rather than hand-roll
//! serde for each message, we transcode through a [`DescriptorPool`] built
//! from the `FileDescriptorSet` emitted by `build.rs`: encode the prost
//! message to wire bytes, decode into a [`DynamicMessage`], and serialize it
//! with [`SerializeOptions`]. `skip_default_fields(false)` is the exact knob
//! that matches `EmitUnpopulated: true`; camelCase names, string 64-bit
//! ints, base64 bytes, and string enums are prost-reflect defaults that
//! already match protojson.

use once_cell::sync::Lazy;
use prost::Message;
use prost_reflect::{DescriptorPool, DeserializeOptions, DynamicMessage, SerializeOptions};

use crate::error::{QuilError, Result};

/// Fully-qualified protobuf message names for the types the explorer emits
/// via protojson. (Package = the proto `package` declaration.)
pub const GLOBAL_FRAME: &str = "quilibrium.node.global.pb.GlobalFrame";
pub const GLOBAL_PROPOSAL: &str = "quilibrium.node.global.pb.GlobalProposal";
pub const KEY_REGISTRY: &str = "quilibrium.node.keys.pb.KeyRegistry";

/// The descriptor set produced by `build.rs` (`file_descriptor_set_path`).
static DESCRIPTOR_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/descriptor.bin"));

static POOL: Lazy<DescriptorPool> = Lazy::new(|| {
    DescriptorPool::decode(DESCRIPTOR_BYTES).expect("embedded protobuf descriptor set is valid")
});

/// `/service/Method` of every RPC the workspace's protobufs define.
pub fn rpc_method_paths() -> Vec<String> {
    POOL.services()
        .flat_map(|service| {
            service
                .methods()
                .map(|method| format!("/{}/{}", service.full_name(), method.name()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Serialize a prost message to protojson bytes, matching Go's
/// `protojson.MarshalOptions{EmitUnpopulated: true}`.
///
/// `full_name` is the fully-qualified protobuf message name (e.g.
/// [`GLOBAL_FRAME`]); it must name the same message type as `M`.
pub fn to_protojson<M: Message>(full_name: &str, msg: &M) -> Result<Vec<u8>> {
    let dynamic = to_dynamic(full_name, msg)?;
    let mut buf = Vec::with_capacity(msg.encoded_len() * 2);
    let mut ser = serde_json::Serializer::new(&mut buf);
    dynamic
        .serialize_with_options(&mut ser, &serialize_options())
        .map_err(|e| QuilError::Serialization(format!("protojson: serialize {full_name}: {e}")))?;
    Ok(buf)
}

/// [`to_protojson`] as a JSON value, for a caller that adds fields before
/// writing it: no write and re-parse of the bytes. Like any
/// `serde_json::Value` object (without serde_json's `preserve_order`), its
/// objects sort their keys, where [`to_protojson`] keeps field order.
pub fn to_protojson_value<M: Message>(full_name: &str, msg: &M) -> Result<serde_json::Value> {
    to_dynamic(full_name, msg)?
        .serialize_with_options(serde_json::value::Serializer, &serialize_options())
        .map_err(|e| QuilError::Serialization(format!("protojson: serialize {full_name}: {e}")))
}

/// The prost message as a dynamic message under its descriptor (through
/// its wire bytes).
fn to_dynamic<M: Message>(full_name: &str, msg: &M) -> Result<DynamicMessage> {
    let descriptor = POOL.get_message_by_name(full_name).ok_or_else(|| {
        QuilError::Serialization(format!("protojson: unknown message type {full_name}"))
    })?;
    let wire = msg.encode_to_vec();
    DynamicMessage::decode(descriptor, wire.as_slice()).map_err(|e| {
        QuilError::Serialization(format!("protojson: decode {full_name} into dynamic: {e}"))
    })
}

/// skip_default_fields(false) == Go EmitUnpopulated: emit zero-valued
/// fields too. The remaining protojson rules (camelCase json names,
/// base64 bytes, string 64-bit ints, string enum names) are defaults.
fn serialize_options() -> SerializeOptions {
    SerializeOptions::new().skip_default_fields(false)
}

/// Deserialize protojson bytes into a prost message `M` — the inverse of
/// [`to_protojson`]. Transcodes through the same [`DescriptorPool`]: parse the
/// JSON into a [`DynamicMessage`] under the descriptor, re-encode to wire bytes,
/// then decode into `M`.
///
/// Unknown fields are ignored (`deny_unknown_fields(false)`) so JSON carrying
/// explorer-only extras (e.g. a `GlobalFrame` response's `requestOutcomes`)
/// deserializes cleanly into the underlying proto.
pub fn from_protojson<M: Message + Default>(full_name: &str, json: &[u8]) -> Result<M> {
    let descriptor = POOL.get_message_by_name(full_name).ok_or_else(|| {
        QuilError::Serialization(format!("protojson: unknown message type {full_name}"))
    })?;
    let options = DeserializeOptions::new().deny_unknown_fields(false);
    let mut de = serde_json::Deserializer::from_slice(json);
    let dynamic =
        DynamicMessage::deserialize_with_options(descriptor, &mut de, &options).map_err(|e| {
            QuilError::Serialization(format!("protojson: deserialize {full_name}: {e}"))
        })?;
    de.end().map_err(|e| {
        QuilError::Serialization(format!("protojson: trailing data {full_name}: {e}"))
    })?;
    let wire = dynamic.encode_to_vec();
    M::decode(wire.as_slice()).map_err(|e| {
        QuilError::Serialization(format!("protojson: decode {full_name} into prost: {e}"))
    })
}

/// Borrow the shared descriptor pool (useful for tests / introspection).
pub fn descriptor_pool() -> &'static DescriptorPool {
    &POOL
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::global::{GlobalFrame, GlobalFrameHeader};

    #[test]
    fn from_protojson_roundtrips_and_ignores_unknown_fields() {
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 699663,
                rank: 3,
                difficulty: 50000,
                output: vec![9, 8, 7, 6, 5],
                requests_root: vec![0xAB; 32],
                ..Default::default()
            }),
            ..Default::default()
        };
        let json = to_protojson(GLOBAL_FRAME, &frame).unwrap();
        // Inject an explorer-only unknown field to prove it is ignored.
        let mut v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        v["requestOutcomes"] = serde_json::json!([{"outcome": "ok"}]);
        let json2 = serde_json::to_vec(&v).unwrap();
        let back: GlobalFrame = from_protojson(GLOBAL_FRAME, &json2).unwrap();
        assert_eq!(back, frame, "protojson round-trip must reproduce the frame");
    }

    #[test]
    fn the_value_is_the_parsed_bytes() {
        use crate::proto::global::{message_request, MessageBundle, MessageRequest, ProverJoin};
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 699663,
                rank: 3,
                output: vec![9, 8, 7],
                ..Default::default()
            }),
            requests: vec![MessageBundle {
                requests: vec![MessageRequest {
                    request: Some(message_request::Request::Join(ProverJoin::default())),
                    timestamp: 12345,
                }],
                ..Default::default()
            }],
        };
        let bytes = to_protojson(GLOBAL_FRAME, &frame).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let value = to_protojson_value(GLOBAL_FRAME, &frame).unwrap();
        assert_eq!(value, parsed);
        assert_eq!(
            serde_json::to_vec(&value).unwrap(),
            serde_json::to_vec(&parsed).unwrap()
        );
    }

    #[test]
    fn global_frame_matches_protojson_rules() {
        // A header with a zero field (rank) and a bytes field, to exercise
        // EmitUnpopulated + base64 + string-64-bit-int.
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 42,
                rank: 0,
                output: vec![1, 2, 3],
                ..Default::default()
            }),
            ..Default::default()
        };
        let bytes = to_protojson(GLOBAL_FRAME, &frame).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let header = &v["header"];
        // camelCase json name + 64-bit int as STRING.
        assert_eq!(header["frameNumber"], serde_json::json!("42"));
        // EmitUnpopulated: a zero field is present (as a string, since u64).
        assert_eq!(header["rank"], serde_json::json!("0"));
        // bytes -> standard base64.
        assert_eq!(header["output"], serde_json::json!("AQID"));
    }

    /// The explorer UI derives a request's type as `Object.keys(req).find(k =>
    /// k !== "timestamp")`. That is only correct if protojson emits EXACTLY the
    /// set oneof variant plus `timestamp` (no other keys) — even under
    /// EmitUnpopulated (`skip_default_fields(false)`), which emits zero-valued
    /// SCALAR fields but must NOT emit unset oneof cases. Pin that contract.
    #[test]
    fn message_request_oneof_emits_only_set_variant_plus_timestamp() {
        use crate::proto::global::{message_request, MessageRequest, ProverJoin};
        let req = MessageRequest {
            request: Some(message_request::Request::Join(ProverJoin::default())),
            timestamp: 12345,
        };
        let bytes = to_protojson("quilibrium.node.global.pb.MessageRequest", &req).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let obj = v.as_object().expect("request is an object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["join", "timestamp"],
            "protojson must emit only the set oneof variant + timestamp, else the \
             UI's single-key type detection breaks"
        );
        // The UI's detector resolves to the variant name.
        assert_eq!(
            obj.keys()
                .find(|k| k.as_str() != "timestamp")
                .map(String::as_str),
            Some("join"),
        );
    }
}
