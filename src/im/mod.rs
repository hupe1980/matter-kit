//! The interaction model: how anything actually says anything (Core ch. 8, ch. 10).
//!
//! Every exchange above a session goes through here. A client *reads* and *writes*
//! attributes, *invokes* commands, and *subscribes* to be told when things change; a server
//! answers. §8.1.2 is explicit that this layer is "agnostic to underlying layers (encoding,
//! message, network, transport, etc.)" — so this module is the encoding of chapter 10, and
//! the behaviour of chapter 8 sits on top of it.
//!
//! # What is here
//!
//! | | |
//! |---|---|
//! | [`status`] | §8.10's one-byte outcome codes |
//! | [`path`] | §10.6's four path blocks, and what a wildcard is |
//! | [`ib`] | the twelve information blocks that are not paths |
//! | [`message`] | §10.7's ten messages, and §10.2.1's opcodes |
//! | [`server`] | §8.4.3.2's read processing, over a [`dm::Node`](crate::dm::Node) |
//! | [`subscription`] | §8.5's subscriptions and §8.6's reporting engine |
//! | [`timed`] | §8.7.4's Timed transaction window |
//! | [`atomic`] | §7.15's claims for atomic writes |
//! | [`client`] | the other end: chunk reassembly and subscription liveness |
//! | [`persist`] | §8.5's subscriptions across a restart |
//!
//! # Two shapes the module is built on
//!
//! **Cluster data is carried, never interpreted.** An attribute's value has a cluster's
//! type, not the interaction model's, so every payload field here is the encoded TLV element
//! borrowed from the buffer it arrived in. A bridge can forward a report without knowing the
//! cluster, and a server hands its cluster exactly the octets the client sent.
//!
//! **Arrays are iterated, not collected.** The peer chooses how many paths a request names.
//! Decoding into a fixed array would mean picking a number that is either too small for a
//! real client or too large for the smallest node this crate targets, so a decoded message
//! keeps the array's bytes and hands out an iterator. Memory is O(1) in what the peer sent,
//! which is also what lets a server stop and answer `PATHS_EXHAUSTED` rather than having
//! already committed to paths it cannot serve.

pub mod atomic;
pub mod client;
pub mod dispatch;
pub mod ib;
mod load;
pub mod message;
pub mod path;
pub mod persist;
pub mod server;
pub mod status;
pub mod subscription;
pub mod timed;
mod turn;

pub use atomic::{AtomicWrites, Claim, RequestType, Writer};
pub use client::{ReportAssembler, Reports};
pub use dispatch::{Dispatcher, Request, Served};
pub use ib::{
    AttributeData, AttributeReport, AttributeStatus, CommandData, CommandStatus, DataVersion,
    DataVersionFilter, EventData, EventFilter, EventReport, EventStatus, EventTimestamp,
    InvokeResponse, StatusIb,
};
pub use load::DeviceLoad;
pub use message::{
    ArrayIter, INTERACTION_MODEL_REVISION, InvokeRequest, InvokeResponseMessage, REVISION_TAG,
    ReadRequest, ReportData, StatusResponse, SubscribeRequest, SubscribeResponse, TimedRequest,
    WriteRequest, WriteResponse, encode_invoke_request, encode_invoke_response,
    encode_read_request, encode_report_data, encode_subscribe_request, encode_write_request,
    encode_write_response, opcode,
};
pub use path::{
    AttributeId, AttributePath, ClusterId, ClusterPath, CommandId, CommandPath, EndpointId,
    EventId, EventPath, ListIndex, WildcardPathFlags,
};
pub use server::{
    AccessControl, AllowAll, ClusterHandler, InteractionContext, Lifecycle, Outcome, ReadCursor,
    ReadOutcome, Server, WriteAction, WriteOp,
};
pub use status::Status;
pub use subscription::{
    DirtySet, NewSubscription, ReportReason, SubscribeError, Subscription, SubscriptionPolicy,
    SubscriptionTable,
};
pub use timed::TimedWindows;
pub use turn::{Raised, Turn, TurnSink};
