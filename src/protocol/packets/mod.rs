pub mod handshake;
pub mod status;

use std::sync::OnceLock;

use bytes::Bytes;

use super::generated::{PACKET_IDS, RELEASES};
use super::wire::WriteExt;
use super::{ProtocolError, ProtocolVersion};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketKind {
    Handshake,

    StatusRequest,
    PingRequest,
    StatusResponse,
    PongResponse,

    LoginStart,
    EncryptionResponse,
    LoginPluginResponse,
    LoginAcknowledged,
    LoginDisconnect,
    EncryptionRequest,
    LoginSuccess,
    SetCompression,
    LoginPluginRequest,

    ConfigDisconnect,
    ConfigFinish,
    ConfigKeepAlive,
    ConfigPing,
    ConfigKnownPacks,
    ConfigCodeOfConduct,
    ConfigFinishAck,
    ConfigKeepAliveResponse,
    ConfigPong,
    ConfigKnownPacksResponse,
    ConfigAcceptCodeOfConduct,
    ConfigServerboundPluginMessage,
    ConfigClientboundPluginMessage,
    ConfigClientInformation,

    ChatCommand,
    SignedChatCommand,
    ChatMessage,
    CommandSuggestionRequest,
    ServerboundPluginMessage,
    ConfigurationAcknowledged,
    PlayKeepAliveResponse,
    PlayDisconnect,
    SystemChat,
    Commands,
    CommandSuggestionsResponse,
    ClientboundPluginMessage,
    StartConfiguration,
    Transfer,
    PlayKeepAlive,
    JoinGame,
    Respawn,
    PlayerInfo,
    PlayerInfoRemove,
    BossBar,
    Title,
    ClearTitles,
    ChatAcknowledgement,
    ClientInformation,
}

impl PacketKind {
    pub fn id(self, version: ProtocolVersion) -> Option<i32> {
        match RELEASES.binary_search_by_key(&version.0, |(protocol, _)| *protocol) {
            Ok(release) => known_ids()[release].get(self as usize).copied().flatten(),
            Err(_) => {
                let (_, runs) = PACKET_IDS.iter().find(|(kind, _)| *kind == self)?;
                match runs {
                    [(_, id)] if *id >= 0 => Some(*id),
                    _ => None,
                }
            }
        }
    }
}

fn known_ids() -> &'static [Vec<Option<i32>>] {
    static IDS: OnceLock<Vec<Vec<Option<i32>>>> = OnceLock::new();
    IDS.get_or_init(|| {
        let kinds = PACKET_IDS
            .iter()
            .map(|(kind, _)| *kind as usize + 1)
            .max()
            .unwrap_or(0);
        RELEASES
            .iter()
            .map(|(protocol, _)| {
                let mut ids = vec![None; kinds];
                for (kind, runs) in PACKET_IDS {
                    let idx = runs.partition_point(|(first, _)| first <= protocol);
                    ids[*kind as usize] = idx
                        .checked_sub(1)
                        .and_then(|i| runs.get(i))
                        .map(|(_, id)| *id)
                        .filter(|id| *id >= 0);
                }
                ids
            })
            .collect()
    })
}

pub trait Packet: Sized {
    const KIND: PacketKind;

    fn read(buf: &mut &[u8], version: ProtocolVersion) -> Result<Self, ProtocolError>;

    fn write(&self, buf: &mut Vec<u8>, version: ProtocolVersion) -> Result<(), ProtocolError>;
}

pub fn encode_packet<P: Packet>(
    packet: &P,
    version: ProtocolVersion,
) -> Result<Bytes, ProtocolError> {
    let id = P::KIND
        .id(version)
        .ok_or(ProtocolError::UnsupportedPacket(P::KIND, version))?;
    let mut buf = Vec::new();
    buf.write_varint(id);
    packet.write(&mut buf, version)?;
    Ok(buf.into())
}

pub fn decode_packet<P: Packet>(
    mut payload: &[u8],
    version: ProtocolVersion,
) -> Result<P, ProtocolError> {
    P::read(&mut payload, version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::generated::LAYOUT_CHANGES;
    use crate::protocol::wire::ReadExt;

    const HANDLED_LAYOUTS: &[(PacketKind, &[u32])] = &[
        (PacketKind::Handshake, &[]),
        (PacketKind::PingRequest, &[]),
        (PacketKind::StatusResponse, &[]),
        (PacketKind::PongResponse, &[]),
    ];

    #[test]
    fn test_layout_changes_are_handled() {
        for (kind, handled) in HANDLED_LAYOUTS {
            let (_, changes) = LAYOUT_CHANGES
                .iter()
                .find(|(changed, _)| changed == kind)
                .unwrap();
            assert_eq!(handled, changes, "layout changes of {kind:?}");
        }
    }

    struct Transfer(String);

    impl Packet for Transfer {
        const KIND: PacketKind = PacketKind::Transfer;

        fn read(buf: &mut &[u8], _version: ProtocolVersion) -> Result<Self, ProtocolError> {
            buf.read_string().map(Self)
        }

        fn write(&self, buf: &mut Vec<u8>, _version: ProtocolVersion) -> Result<(), ProtocolError> {
            buf.write_string(&self.0);
            Ok(())
        }
    }

    #[test]
    fn test_packets_encode_only_for_versions_that_have_them() {
        let packet = Transfer("example.com".into());
        let version = ProtocolVersion::V1_20_5;
        let bytes = encode_packet(&packet, version).unwrap();
        let mut payload = &bytes[..];
        assert_eq!(payload.read_varint().ok(), PacketKind::Transfer.id(version));
        let decoded: Transfer = decode_packet(payload, version).unwrap();
        assert_eq!(decoded.0, "example.com");

        let error = encode_packet(&packet, ProtocolVersion::V1_20_3).unwrap_err();
        assert_eq!(
            error.to_string(),
            "packet Transfer does not exist in 1.20.3-1.20.4 (protocol 765)"
        );
    }

    #[test]
    fn ids_follow_generated_runs() {
        assert_eq!(PacketKind::SystemChat.id(ProtocolVersion(47)), Some(0x02));
        assert_eq!(
            PacketKind::PlayDisconnect.id(ProtocolVersion(47)),
            Some(0x40)
        );
        assert_eq!(PacketKind::SystemChat.id(ProtocolVersion(769)), Some(0x73));
        assert_eq!(
            PacketKind::PlayDisconnect.id(ProtocolVersion(769)),
            Some(0x1D)
        );
        assert_eq!(PacketKind::SetCompression.id(ProtocolVersion(5)), None);
        assert_eq!(PacketKind::Transfer.id(ProtocolVersion(765)), None);
        assert_eq!(PacketKind::Handshake.id(ProtocolVersion(9999)), Some(0));
        assert_eq!(PacketKind::SystemChat.id(ProtocolVersion(9999)), None);
    }
}
