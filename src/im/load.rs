//! How hard the node is working (§11.12.5.7).

/// The numbers General Diagnostics serves as `DeviceLoadStatus`.
///
/// Kept by whoever runs the interactions, since nothing else sees every message;
/// [`Runtime`](crate::node::Runtime) hands them to each action in its
/// [`InteractionContext`](super::InteractionContext).
///
/// "For all the fields, the value SHALL remain at the maximum representable (clamp to max) if
/// the maximum value is reached" — a counter that wrapped would report a node under no load at
/// the moment it is under the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceLoad {
    /// Active subscriptions across every fabric.
    pub current_subscriptions: u16,
    /// Active subscriptions of the accessing fabric. "If no accessing fabric is available, this
    /// field SHALL be set to zero."
    pub current_subscriptions_for_fabric: u16,
    /// Subscriptions established since start-up, across every fabric.
    pub total_subscriptions_established: u32,
    /// Interaction Model messages sent since start-up, "excluding any retries".
    pub total_im_messages_sent: u32,
    /// Interaction Model messages received since start-up, excluding retries.
    pub total_im_messages_received: u32,
}
