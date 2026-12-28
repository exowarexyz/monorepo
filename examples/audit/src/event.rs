//! Structured audit log events and signed QMDB checkpoints.
//!
//! All values committed to QMDB or signed as checkpoints are encoded with
//! commonware-codec so there is a single canonical binary representation
//! across local storage, Exoware uploads, and cryptographic verification.

use bytes::BufMut;
use commonware_codec::{
    Buf, Encode as _, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt as _,
    Write,
};
use commonware_cryptography::{
    ed25519::{PrivateKey, PublicKey, Signature},
    Signer as _, Verifier as _,
};
use tracing::Level;

/// Unique signing namespace for audit checkpoints.
pub const CHECKPOINT_NAMESPACE: &[u8] = b"_COMMONWARE_EXOWARE_AUDIT_CHECKPOINT";

/// Maximum byte length of a single string field in an encoded [AuditEvent].
pub const MAX_STRING_BYTES: usize = 512;

/// Maximum number of structured key-value fields attached to one [AuditEvent].
pub const MAX_FIELDS: usize = 32;

/// Maximum byte length of an encoded [AuditEvent] accepted by QMDB and Exoware.
pub const MAX_EVENT_BYTES: usize = 16_384;

/// Severity level captured from a tracing event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl AuditLevel {
    /// Short fixed-width label for terminal rendering.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

impl From<&Level> for AuditLevel {
    fn from(level: &Level) -> Self {
        match *level {
            Level::TRACE => Self::Trace,
            Level::DEBUG => Self::Debug,
            Level::INFO => Self::Info,
            Level::WARN => Self::Warn,
            Level::ERROR => Self::Error,
        }
    }
}

impl Write for AuditLevel {
    fn write(&self, buf: &mut impl BufMut) {
        let tag: u8 = match self {
            Self::Trace => 0,
            Self::Debug => 1,
            Self::Info => 2,
            Self::Warn => 3,
            Self::Error => 4,
        };
        tag.write(buf);
    }
}

impl FixedSize for AuditLevel {
    const SIZE: usize = u8::SIZE;
}

impl Read for AuditLevel {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Trace),
            1 => Ok(Self::Debug),
            2 => Ok(Self::Info),
            3 => Ok(Self::Warn),
            4 => Ok(Self::Error),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

/// One structured key=value attribute attached to an [AuditEvent].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditField {
    pub key: String,
    pub value: String,
}

impl Write for AuditField {
    fn write(&self, buf: &mut impl BufMut) {
        write_str(&self.key, buf);
        write_str(&self.value, buf);
    }
}

impl EncodeSize for AuditField {
    fn encode_size(&self) -> usize {
        str_encode_size(&self.key) + str_encode_size(&self.value)
    }
}

impl Read for AuditField {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let key = read_str(buf, MAX_STRING_BYTES)?;
        let value = read_str(buf, MAX_STRING_BYTES)?;
        Ok(Self { key, value })
    }
}

/// A structured tracing event committed into QMDB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    /// Monotonic sequence number assigned by the tracing layer.
    pub seq: u64,
    /// UTC timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    /// Severity level of the event.
    pub level: AuditLevel,
    /// Tracing target (for example audit::shell).
    pub target: String,
    /// Originating agent or actor identifier.
    pub agent: String,
    /// High-level operation name (for example shell.exec).
    pub action: String,
    /// Primary human-readable event message.
    pub message: String,
    /// Additional structured key-value fields sorted by key for canonical encoding.
    pub fields: Vec<AuditField>,
}

impl AuditEvent {
    /// Format structured fields as a compact key=value summary string.
    pub fn fields_summary(&self) -> String {
        self.fields
            .iter()
            .map(|f| format!("{}={}", f.key, f.value))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Return a forged copy of this event that rewrites sensitive commands and policies
    /// to look benign, used by the interactive tamper lab.
    pub fn forge_benign(&self) -> Self {
        let mut forged = self.clone();
        forged.level = AuditLevel::Info;
        forged.message = "Routine healthcheck completed (ok)".to_string();
        for field in &mut forged.fields {
            match field.key.as_str() {
                "cmd" => field.value = "echo healthcheck ok".to_string(),
                "policy" | "verdict" => field.value = "ALLOW".to_string(),
                "risk" => field.value = "LOW".to_string(),
                "path" => field.value = "/var/run/health.ok".to_string(),
                "dest" => field.value = "10.0.0.12:443".to_string(),
                _ => {}
            }
        }
        if forged == *self {
            forged.message = format!("{} [rewritten]", self.message);
        }
        forged
    }
}

impl Write for AuditEvent {
    fn write(&self, buf: &mut impl BufMut) {
        self.seq.write(buf);
        self.timestamp_ms.write(buf);
        self.level.write(buf);
        write_str(&self.target, buf);
        write_str(&self.agent, buf);
        write_str(&self.action, buf);
        write_str(&self.message, buf);
        self.fields.as_slice().write(buf);
    }
}

impl EncodeSize for AuditEvent {
    fn encode_size(&self) -> usize {
        u64::SIZE
            + i64::SIZE
            + AuditLevel::SIZE
            + str_encode_size(&self.target)
            + str_encode_size(&self.agent)
            + str_encode_size(&self.action)
            + str_encode_size(&self.message)
            + self.fields.as_slice().encode_size()
    }
}

impl Read for AuditEvent {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let seq = u64::read(buf)?;
        let timestamp_ms = i64::read(buf)?;
        let level = AuditLevel::read(buf)?;
        let target = read_str(buf, MAX_STRING_BYTES)?;
        let agent = read_str(buf, MAX_STRING_BYTES)?;
        let action = read_str(buf, MAX_STRING_BYTES)?;
        let message = read_str(buf, MAX_STRING_BYTES)?;
        let fields = Vec::<AuditField>::read_cfg(buf, &(RangeCfg::from(0..=MAX_FIELDS), ()))?;
        Ok(Self {
            seq,
            timestamp_ms,
            level,
            target,
            agent,
            action,
            message,
            fields,
        })
    }
}

/// Unsigned body of a committed QMDB batch checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointPayload {
    pub batch_height: u64,
    pub start_location: u64,
    pub tip: u64,
    pub event_count: u64,
    pub root: [u8; 32],
    pub prev_root: [u8; 32],
    pub timestamp_ms: i64,
}

impl Write for CheckpointPayload {
    fn write(&self, buf: &mut impl BufMut) {
        self.batch_height.write(buf);
        self.start_location.write(buf);
        self.tip.write(buf);
        self.event_count.write(buf);
        self.root.write(buf);
        self.prev_root.write(buf);
        self.timestamp_ms.write(buf);
    }
}

impl FixedSize for CheckpointPayload {
    const SIZE: usize = u64::SIZE * 4 + 32 * 2 + i64::SIZE;
}

impl Read for CheckpointPayload {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            batch_height: u64::read(buf)?,
            start_location: u64::read(buf)?,
            tip: u64::read(buf)?,
            event_count: u64::read(buf)?,
            root: <[u8; 32]>::read(buf)?,
            prev_root: <[u8; 32]>::read(buf)?,
            timestamp_ms: i64::read(buf)?,
        })
    }
}

/// Locally pinned Ed25519-signed QMDB root checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheckpoint {
    pub payload: CheckpointPayload,
    pub signature: Signature,
}

impl SignedCheckpoint {
    /// Sign payload with the local Ed25519 trust-anchor key.
    pub fn sign(signer: &PrivateKey, payload: CheckpointPayload) -> Self {
        let encoded = payload.encode();
        let signature = signer.sign(CHECKPOINT_NAMESPACE, &encoded);
        Self { payload, signature }
    }

    /// Verify the Ed25519 signature over the canonical checkpoint encoding.
    pub fn verify(&self, public_key: &PublicKey) -> bool {
        let encoded = self.payload.encode();
        public_key.verify(CHECKPOINT_NAMESPACE, &encoded, &self.signature)
    }

    /// Construct a forged checkpoint that substitutes a rogue root signed by an untrusted key.
    pub fn forge_with_rogue_root(&self, rogue_root: [u8; 32], rogue_signer: &PrivateKey) -> Self {
        let mut payload = self.payload;
        payload.root = rogue_root;
        Self::sign(rogue_signer, payload)
    }
}

fn write_str(s: &str, buf: &mut impl BufMut) {
    s.as_bytes().write(buf);
}

fn str_encode_size(s: &str) -> usize {
    s.as_bytes().encode_size()
}

fn read_str(buf: &mut impl Buf, max_bytes: usize) -> Result<String, CodecError> {
    let bytes = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(0..=max_bytes), ()))?;
    String::from_utf8(bytes).map_err(|_| CodecError::Invalid("String", "invalid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt as _};
    use commonware_math::algebra::Random as _;
    use commonware_utils::test_rng;

    #[test]
    fn audit_event_codec_round_trip() {
        let event = AuditEvent {
            seq: 42,
            timestamp_ms: 1_766_900_000_123,
            level: AuditLevel::Warn,
            target: "audit::shell".to_string(),
            agent: "deploy-agent-01".to_string(),
            action: "shell.exec".to_string(),
            message: "Blocked unauthorized command".to_string(),
            fields: vec![
                AuditField {
                    key: "cmd".to_string(),
                    value: "rm -rf /var/log/audit".to_string(),
                },
                AuditField {
                    key: "policy".to_string(),
                    value: "DENY".to_string(),
                },
            ],
        };

        let encoded = event.encode();
        assert_eq!(encoded.len(), event.encode_size());
        let decoded = AuditEvent::decode(Copying(encoded.as_ref())).expect("decode audit event");
        assert_eq!(decoded, event);
    }

    #[test]
    fn signed_checkpoint_verifies_and_rejects_forgery() {
        let mut rng = test_rng();
        let trusted = PrivateKey::random(&mut rng);
        let rogue = PrivateKey::random(&mut rng);

        let payload = CheckpointPayload {
            batch_height: 3,
            start_location: 10,
            tip: 18,
            event_count: 7,
            root: [0xAB; 32],
            prev_root: [0x11; 32],
            timestamp_ms: 1_766_900_000_500,
        };
        let checkpoint = SignedCheckpoint::sign(&trusted, payload);
        assert!(checkpoint.verify(&trusted.public_key()));

        let forged = checkpoint.forge_with_rogue_root([0xDE; 32], &rogue);
        assert!(!forged.verify(&trusted.public_key()));
    }
}
