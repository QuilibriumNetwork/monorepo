mod span;

pub mod batcher;
// QUILIBRIUM: the cold-start gate (cold.rs).
pub(crate) mod cold;
// QUILIBRIUM: f+1 certificate broadcasters (fanout.rs).
pub(crate) mod fanout;
pub mod resolver;
pub mod voter;
