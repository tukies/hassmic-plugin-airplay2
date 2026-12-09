//! AirPlay 2 audio: RTP packets and their decryption (`rtp`), AAC/ALAC decoding (`decoder`), and the buffer that
//! plays each frame at its time on the sender's clock (`player`). See docs/DESIGN.md, module E.
//!
//! Nothing here does I/O: it runs inside hassmic's sandbox.

pub mod decoder;
pub mod player;
pub mod rtp;

pub use decoder::{
    aac_lc_audio_specific_config, alac_magic_cookie, audio_format_bit, format_from_setup, AudioFormat, CodecKind,
    Decoder,
};
pub use player::{Anchor, Player, PlayerStats};
pub use rtp::{
    buffered_frame, decrypt_buffered, decrypt_realtime, encode_buffered_frame, parse_realtime_sync, parse_rtp,
    realtime_resent, resend_request, seal, BufferedFrame, RealtimeSync, RtpHeader,
};
