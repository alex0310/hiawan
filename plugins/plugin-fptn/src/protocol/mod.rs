//! FPTN wire protocol.

pub mod yaff;

#[allow(unused_imports)]
pub use yaff::{
    parse_message, serialize_batch_message, serialize_ip_assignment_message,
    serialize_ip_packet_message, Incoming, IpPacketData, MSG_BATCH_IP_PACKET, MSG_ERROR,
    MSG_IP_ASSIGNMENT, MSG_IP_PACKET, PROTOCOL_VERSION,
};
