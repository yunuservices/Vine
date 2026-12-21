use super::{Packet, PacketKind};
use crate::protocol::wire::{ReadExt, WriteExt};
use crate::protocol::{ProtocolError, ProtocolVersion};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeIntent {
    Status = 1,
    Login = 2,
    Transfer = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handshake {
    pub protocol_version: i32,
    pub server_address: String,
    pub server_port: u16,
    pub intent: HandshakeIntent,
}

impl Packet for Handshake {
    const KIND: PacketKind = PacketKind::Handshake;

    fn read(buf: &mut &[u8], _version: ProtocolVersion) -> Result<Self, ProtocolError> {
        Ok(Self {
            protocol_version: buf.read_varint()?,
            server_address: buf.read_string()?,
            server_port: buf.read_u16()?,
            intent: match buf.read_varint()? {
                1 => HandshakeIntent::Status,
                2 => HandshakeIntent::Login,
                3 => HandshakeIntent::Transfer,
                other => {
                    return Err(ProtocolError::Malformed(format!(
                        "invalid handshake intent {other}"
                    )));
                }
            },
        })
    }

    fn write(&self, buf: &mut Vec<u8>, _version: ProtocolVersion) -> Result<(), ProtocolError> {
        buf.write_varint(self.protocol_version);
        buf.write_string(&self.server_address);
        buf.write_u16(self.server_port);
        buf.write_varint(self.intent as i32);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{decode_packet, encode_packet};

    #[test]
    fn test_handshake_keeps_a_forwarded_address() {
        let packet = Handshake {
            protocol_version: 774,
            server_address: format!("play.example.com\0{}", "e".repeat(1200)),
            server_port: 25565,
            intent: HandshakeIntent::Login,
        };
        let version = ProtocolVersion(774);
        let bytes = encode_packet(&packet, version).unwrap();
        let decoded: Handshake = decode_packet(&bytes[1..], version).unwrap();
        assert_eq!(decoded, packet);
    }
}
