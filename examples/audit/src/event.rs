//! Structured audit log events, bounded text values, and ML-DSA-65 signed checkpoints.
//!
//! All records committed to QMDB or signed as checkpoints use `commonware-codec` so
//! local storage, Exoware uploads, and cryptographic verification share one canonical
//! binary encoding.

use bytes::BufMut;
use chrono::{DateTime, Local};
use commonware_codec::{
    Buf, Copying, Decode as _, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError,
    FixedSize, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_cryptography::{blake3, Signer as _, Verifier as _};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_storage::{merkle::mmr, qmdb::keyless::variable::Operation as KeylessOperation};
use std::{fmt, ops::Deref, sync::Arc};
use tracing::Level;

/// Unique signing namespace for audit checkpoints.
pub const CHECKPOINT_NAMESPACE: &[u8] = b"_COMMONWARE_EXOWARE_AUDIT_CHECKPOINT";

/// Maximum byte length of a single string field in an encoded [AuditEvent].
pub const MAX_STRING_BYTES: usize = 512;

/// Maximum number of structured key-value fields attached to one [AuditEvent].
pub const MAX_FIELDS: usize = 32;

/// Maximum byte width of a `commonware-codec` varint length prefix.
const MAX_LENGTH_PREFIX_BYTES: usize = 9;

/// Maximum encoded byte length of one [BoundedText] field.
const MAX_BOUNDED_TEXT_ENCODED_BYTES: usize = MAX_LENGTH_PREFIX_BYTES + MAX_STRING_BYTES;

/// Maximum byte length of an encoded [AuditEvent] accepted by QMDB and Exoware,
/// sized to hold a worst-case event with [MAX_FIELDS] full-length fields.
pub const MAX_EVENT_BYTES: usize = u64::SIZE
    + i64::SIZE
    + AuditLevel::SIZE
    + 4 * MAX_BOUNDED_TEXT_ENCODED_BYTES
    + MAX_LENGTH_PREFIX_BYTES
    + MAX_FIELDS * 2 * MAX_BOUNDED_TEXT_ENCODED_BYTES;

/// BLAKE3 digest used for QMDB roots and leaf hashes.
pub type AuditDigest = blake3::Digest;

/// Post-quantum ML-DSA-65 private key used to sign audit checkpoints.
pub type AuditPrivateKey = ml_dsa::PrivateKey<MlDsa65>;

/// Post-quantum ML-DSA-65 public key used to verify audit checkpoints.
pub type AuditPublicKey = ml_dsa::PublicKey<MlDsa65>;

/// Post-quantum ML-DSA-65 signature over a [CheckpointPayload].
pub type AuditSignature = ml_dsa::Signature<MlDsa65>;

/// Zero digest used as the predecessor root for the first checkpoint.
pub const ZERO_DIGEST: AuditDigest = blake3::Digest([0u8; 32]);

/// Compact hex formatter for digests, keys, and signatures.
#[derive(Clone, Copy, Debug)]
pub struct HexBytes<'a>(&'a [u8]);

impl<'a> HexBytes<'a> {
    /// Wrap a byte slice for compact hex formatting.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Encode at most `bytes` leading bytes as lowercase hex.
    pub fn prefix(&self, bytes: usize) -> String {
        let take = self.0.len().min(bytes);
        hex::encode(&self.0[..take])
    }

    /// Encode leading and trailing byte slices as `0x<head>..<tail>`.
    pub fn head_tail(&self, head: usize, tail: usize) -> String {
        if self.0.len() <= head + tail {
            return format!("0x{}", hex::encode(self.0));
        }
        let start = hex::encode(&self.0[..head]);
        let end = hex::encode(&self.0[self.0.len() - tail..]);
        format!("0x{start}..{end}")
    }
}

/// UTF-8 text bounded to [MAX_STRING_BYTES] bytes with canonical codec support.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoundedText(String);

impl BoundedText {
    /// Construct bounded text, truncating cleanly at a UTF-8 character boundary if needed.
    pub fn new(text: impl Into<String>) -> Self {
        let mut s = text.into();
        if s.len() > MAX_STRING_BYTES {
            let mut end = MAX_STRING_BYTES;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
        }
        Self(s)
    }

    /// Format a `Debug` value into bounded text, stripping surrounding string quotes.
    pub fn from_debug(value: &dyn fmt::Debug) -> Self {
        let rendered = format!("{value:?}");
        let trimmed = rendered
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(&rendered);
        Self::new(trimmed)
    }
}

impl Deref for BoundedText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for BoundedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for BoundedText {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for BoundedText {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl Write for BoundedText {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.as_bytes().write(buf);
    }
}

impl EncodeSize for BoundedText {
    fn encode_size(&self) -> usize {
        self.0.as_bytes().encode_size()
    }
}

impl Read for BoundedText {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let bytes = Vec::<u8>::read_cfg(buf, &(RangeCfg::from(0..=MAX_STRING_BYTES), ()))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| CodecError::Invalid("BoundedText", "invalid UTF-8"))?;
        Ok(Self(text))
    }
}

/// Severity level captured from a tracing event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditLevel {
    /// Trace severity.
    Trace,
    /// Debug severity.
    Debug,
    /// Informational severity.
    Info,
    /// Warning severity.
    Warn,
    /// Error severity.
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

/// One structured `key=value` attribute attached to an [AuditEvent].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditField {
    /// Attribute name.
    pub key: BoundedText,
    /// Attribute value.
    pub value: BoundedText,
}

impl AuditField {
    /// Construct a new bounded key-value attribute.
    pub fn new(key: impl Into<BoundedText>, value: impl Into<BoundedText>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

impl fmt::Display for AuditField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.key, self.value)
    }
}

impl Write for AuditField {
    fn write(&self, buf: &mut impl BufMut) {
        self.key.write(buf);
        self.value.write(buf);
    }
}

impl EncodeSize for AuditField {
    fn encode_size(&self) -> usize {
        self.key.encode_size() + self.value.encode_size()
    }
}

impl Read for AuditField {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            key: BoundedText::read(buf)?,
            value: BoundedText::read(buf)?,
        })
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
    /// Tracing target (for example `audit::shell`).
    pub target: BoundedText,
    /// Originating agent or actor identifier.
    pub agent: BoundedText,
    /// High-level operation name (for example `shell.exec`).
    pub action: BoundedText,
    /// Primary human-readable event message.
    pub message: BoundedText,
    /// Additional structured key-value fields sorted by key for canonical encoding.
    pub fields: Vec<AuditField>,
}

impl AuditEvent {
    /// Format structured fields as a compact space-separated `key=value` string.
    pub fn fields_summary(&self) -> String {
        self.fields
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Format the event timestamp as local `HH:MM:SS.mmm`.
    pub fn formatted_time(&self) -> String {
        DateTime::from_timestamp_millis(self.timestamp_ms)
            .map(|dt| dt.with_timezone(&Local).format("%H:%M:%S%.3f").to_string())
            .unwrap_or_else(|| "00:00:00.000".to_string())
    }

    /// Format a single-line forensic summary including level, message, and fields.
    pub fn summary_line(&self) -> String {
        format!(
            "[{}] {} ({})",
            self.level.as_str(),
            self.message,
            self.fields_summary()
        )
    }

    /// Decode an [AuditEvent] from a raw encoded QMDB keyless operation row.
    pub fn decode_operation(raw_op: &[u8]) -> Option<Self> {
        let op = KeylessOperation::<mmr::Family, Vec<u8>>::decode_cfg(
            Copying(raw_op),
            &((0..=MAX_EVENT_BYTES).into(), ()),
        )
        .ok()?;
        let value = op.into_value()?;
        Self::decode(Copying(value.as_slice())).ok()
    }

    /// Return a forged copy of this event that rewrites sensitive commands and policies
    /// to look benign.
    pub fn forge_benign(&self) -> Self {
        let mut forged = self.clone();
        forged.level = AuditLevel::Info;
        forged.message = BoundedText::from("Routine healthcheck completed (ok)");
        for field in &mut forged.fields {
            match &*field.key {
                "cmd" => field.value = BoundedText::from("echo healthcheck ok"),
                "policy" | "verdict" => field.value = BoundedText::from("ALLOW"),
                "risk" => field.value = BoundedText::from("LOW"),
                "path" => field.value = BoundedText::from("/var/run/health.ok"),
                "dest" => field.value = BoundedText::from("10.0.0.12:443"),
                _ => {}
            }
        }
        if forged == *self {
            forged.message = BoundedText::new(format!("{} [rewritten]", self.message));
        }
        forged
    }
}

impl Write for AuditEvent {
    fn write(&self, buf: &mut impl BufMut) {
        self.seq.write(buf);
        self.timestamp_ms.write(buf);
        self.level.write(buf);
        self.target.write(buf);
        self.agent.write(buf);
        self.action.write(buf);
        self.message.write(buf);
        self.fields.as_slice().write(buf);
    }
}

impl EncodeSize for AuditEvent {
    fn encode_size(&self) -> usize {
        u64::SIZE
            + i64::SIZE
            + AuditLevel::SIZE
            + self.target.encode_size()
            + self.agent.encode_size()
            + self.action.encode_size()
            + self.message.encode_size()
            + self.fields.as_slice().encode_size()
    }
}

impl Read for AuditEvent {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            seq: u64::read(buf)?,
            timestamp_ms: i64::read(buf)?,
            level: AuditLevel::read(buf)?,
            target: BoundedText::read(buf)?,
            agent: BoundedText::read(buf)?,
            action: BoundedText::read(buf)?,
            message: BoundedText::read(buf)?,
            fields: Vec::<AuditField>::read_cfg(buf, &(RangeCfg::from(0..=MAX_FIELDS), ()))?,
        })
    }
}

/// Unsigned body of a committed QMDB batch checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointPayload {
    /// Monotonic checkpoint height starting at 1.
    pub batch_height: u64,
    /// First QMDB operation location committed in this batch.
    pub start_location: u64,
    /// Last QMDB operation location committed in this batch.
    pub tip: u64,
    /// Cumulative count of audit events committed through this checkpoint.
    pub event_count: u64,
    /// Committed QMDB MMR root digest.
    pub root: AuditDigest,
    /// Previous checkpoint root digest (or [ZERO_DIGEST] for batch 1).
    pub prev_root: AuditDigest,
    /// UTC timestamp in milliseconds when the checkpoint was signed.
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
    const SIZE: usize = u64::SIZE * 4 + AuditDigest::SIZE * 2 + i64::SIZE;
}

impl Read for CheckpointPayload {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            batch_height: u64::read(buf)?,
            start_location: u64::read(buf)?,
            tip: u64::read(buf)?,
            event_count: u64::read(buf)?,
            root: AuditDigest::read(buf)?,
            prev_root: AuditDigest::read(buf)?,
            timestamp_ms: i64::read(buf)?,
        })
    }
}

/// Locally pinned ML-DSA-65 signed QMDB root checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheckpoint {
    /// Committed checkpoint payload.
    pub payload: CheckpointPayload,
    /// Post-quantum ML-DSA-65 signature over the canonical payload encoding.
    pub signature: Arc<AuditSignature>,
}

impl SignedCheckpoint {
    /// Sign `payload` with the local ML-DSA-65 trust-anchor key.
    pub fn sign(signer: &AuditPrivateKey, payload: CheckpointPayload) -> Self {
        let encoded = payload.encode();
        let signature = Arc::new(signer.sign(CHECKPOINT_NAMESPACE, &encoded));
        Self { payload, signature }
    }

    /// Verify the ML-DSA-65 signature over the canonical checkpoint encoding.
    pub fn verify(&self, public_key: &AuditPublicKey) -> bool {
        let encoded = self.payload.encode();
        public_key.verify(CHECKPOINT_NAMESPACE, &encoded, &self.signature)
    }

    /// Construct a forged checkpoint that substitutes a rogue root signed by an untrusted key.
    pub fn forge_with_rogue_root(
        &self,
        rogue_root: AuditDigest,
        rogue_signer: &AuditPrivateKey,
    ) -> Self {
        let mut payload = self.payload;
        payload.root = rogue_root;
        Self::sign(rogue_signer, payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_math::algebra::Random as _;
    use commonware_utils::test_rng;

    #[test]
    fn bounded_text_truncates_on_utf8_boundary_and_trims_debug_quotes() {
        let long = "a".repeat(MAX_STRING_BYTES + 20);
        let bounded = BoundedText::new(long);
        assert_eq!(bounded.len(), MAX_STRING_BYTES);

        let multi = format!("{}é", "x".repeat(MAX_STRING_BYTES - 1));
        let bounded_utf8 = BoundedText::new(multi);
        assert_eq!(bounded_utf8.len(), MAX_STRING_BYTES - 1);

        let quoted = BoundedText::from_debug(&"agent-01");
        assert_eq!(&*quoted, "agent-01");
    }

    #[test]
    fn audit_event_codec_round_trip() {
        let event = AuditEvent {
            seq: 42,
            timestamp_ms: 1_766_900_000_123,
            level: AuditLevel::Warn,
            target: BoundedText::from("audit::shell"),
            agent: BoundedText::from("deploy-agent-01"),
            action: BoundedText::from("shell.exec"),
            message: BoundedText::from("Blocked unauthorized command"),
            fields: vec![
                AuditField::new("cmd", "rm -rf /var/log/audit"),
                AuditField::new("policy", "DENY"),
            ],
        };

        let encoded = event.encode();
        assert_eq!(encoded.len(), event.encode_size());
        let decoded = AuditEvent::decode(Copying(encoded.as_ref())).expect("decode audit event");
        assert_eq!(decoded, event);
    }

    #[test]
    fn max_shaped_audit_event_fits_within_max_event_bytes() {
        let full = "x".repeat(MAX_STRING_BYTES);
        let event = AuditEvent {
            seq: u64::MAX,
            timestamp_ms: i64::MAX,
            level: AuditLevel::Error,
            target: BoundedText::new(full.clone()),
            agent: BoundedText::new(full.clone()),
            action: BoundedText::new(full.clone()),
            message: BoundedText::new(full.clone()),
            fields: (0..MAX_FIELDS)
                .map(|_| AuditField::new(full.clone(), full.clone()))
                .collect(),
        };

        let encoded = event.encode();
        assert!(
            encoded.len() <= MAX_EVENT_BYTES,
            "encoded max-shaped event ({}) exceeded MAX_EVENT_BYTES ({MAX_EVENT_BYTES})",
            encoded.len()
        );
        let op = KeylessOperation::<mmr::Family, Vec<u8>>::Append(encoded.to_vec()).encode();
        let decoded = AuditEvent::decode_operation(op.as_ref()).expect("decode max-shaped op");
        assert_eq!(decoded, event);
    }

    #[test]
    fn signed_checkpoint_verifies_and_rejects_forgery() {
        let mut rng = test_rng();
        let trusted = AuditPrivateKey::random(&mut rng);
        let rogue = AuditPrivateKey::random(&mut rng);

        let payload = CheckpointPayload {
            batch_height: 3,
            start_location: 10,
            tip: 18,
            event_count: 7,
            root: blake3::Digest([0xAB; 32]),
            prev_root: blake3::Digest([0x11; 32]),
            timestamp_ms: 1_766_900_000_500,
        };
        let checkpoint = SignedCheckpoint::sign(&trusted, payload);
        assert!(checkpoint.verify(&trusted.public_key()));

        let forged = checkpoint.forge_with_rogue_root(blake3::Digest([0xDE; 32]), &rogue);
        assert!(!forged.verify(&trusted.public_key()));
    }
}
