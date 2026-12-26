pub mod actions;
pub mod allocation_reasons;
pub mod draining;
pub(crate) mod hosted_sessions;
pub(crate) mod leave_decisions;
pub(crate) mod leave_waits;
pub mod lifecycle;
pub(crate) mod plan;
pub(crate) mod plan_repeats;
pub mod proposer;
pub(crate) mod renewal_storage;
pub(crate) mod seniority_guard;
pub(crate) mod session_hosting;

#[cfg(test)]
mod tests {
    /// Each node-local record's text key starts with the byte the store's
    /// prefix table declares for them, so no other keyspace can take it.
    #[test]
    fn local_record_keys_start_with_their_declared_prefix() {
        for key in [
            crate::remote_worker::MANUAL_WORKERS_KEY,
            super::allocation_reasons::KEY_PREFIX,
            super::hosted_sessions::KEY_PREFIX,
            super::leave_decisions::KEY_PREFIX,
            super::renewal_storage::KEY_PREFIX,
        ] {
            let text = String::from_utf8_lossy(key);
            assert!(text.starts_with("local:"), "{text}");
            assert_eq!(key[0], quil_store::encoding::LOCAL_RECORD, "{text}");
        }
    }
}
