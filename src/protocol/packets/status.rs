use super::{Packet, PacketKind};
use crate::protocol::wire::{MAX_STRING_LEN, ReadExt, WriteExt};
use crate::protocol::{ProtocolError, ProtocolVersion};

#[derive(Clone, Debug)]
pub struct StatusResponse {
    pub json: String,
}

impl Packet for StatusResponse {
    const KIND: PacketKind = PacketKind::StatusResponse;

    fn read(buf: &mut &[u8], _version: ProtocolVersion) -> Result<Self, ProtocolError> {
        Ok(Self {
            json: buf.read_string()?,
        })
    }

    fn write(&self, buf: &mut Vec<u8>, _version: ProtocolVersion) -> Result<(), ProtocolError> {
        let len = self.json.encode_utf16().count();
        if len > MAX_STRING_LEN {
            return Err(ProtocolError::Encode(format!(
                "status response of {len} characters exceeds the limit of {MAX_STRING_LEN}"
            )));
        }
        buf.write_string(&self.json);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PingRequest {
    pub payload: i64,
}

impl Packet for PingRequest {
    const KIND: PacketKind = PacketKind::PingRequest;

    fn read(buf: &mut &[u8], _version: ProtocolVersion) -> Result<Self, ProtocolError> {
        Ok(Self {
            payload: buf.read_i64()?,
        })
    }

    fn write(&self, buf: &mut Vec<u8>, _version: ProtocolVersion) -> Result<(), ProtocolError> {
        buf.write_i64(self.payload);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PongResponse {
    pub payload: i64,
}

impl Packet for PongResponse {
    const KIND: PacketKind = PacketKind::PongResponse;

    fn read(buf: &mut &[u8], _version: ProtocolVersion) -> Result<Self, ProtocolError> {
        Ok(Self {
            payload: buf.read_i64()?,
        })
    }

    fn write(&self, buf: &mut Vec<u8>, _version: ProtocolVersion) -> Result<(), ProtocolError> {
        buf.write_i64(self.payload);
        Ok(())
    }
}
