use commonware_codec::{Copying, Decode, DecodeExt, Encode, Read};
use commonware_coding::ReedSolomon;
use commonware_consensus::{
    simplex::{
        scheme::{
            bls12381_multisig,
            bls12381_threshold::{standard as threshold_standard, vrf as threshold_vrf},
            ed25519 as simplex_ed25519, ml_dsa as simplex_ml_dsa, secp256r1 as simplex_secp256r1,
            CertificateVerifier,
        },
        types::{Finalization, Notarization},
    },
    types::{coding::Commitment, Epoch},
    Viewable,
};
use commonware_cryptography::{
    blake3,
    bls12381::primitives::variant::{MinPk, MinSig, Variant},
    certificate::ScopeCfg,
    ed25519, secp256r1, sha256, transcript, Digest, Digestible, PublicKey,
};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa44, MlDsa65, MlDsa87};
use commonware_parallel::Sequential;
use commonware_utils::{
    ordered::{BiMap, Set},
    sys_rng,
};
use core::hash::Hash;
use serde::Serialize;
use wasm_bindgen::prelude::*;

const MAX_PARTICIPANTS: usize = 10_000;
const MAX_HEADER_BYTES: usize = 16 * 1024 * 1024;
type Secp256r1PublicKey = secp256r1::standard::PublicKey;

// Certificate verification treats each commitment digest as 32 opaque bytes
// These types preserve that wire layout and validate the embedded coding config
type CodingCommitment = Commitment<CommitmentBlock, ReedSolomon<sha256::Sha256>, sha256::Sha256>;

#[derive(Clone)]
struct CommitmentBlock(sha256::Digest);

impl Digestible for CommitmentBlock {
    type Digest = sha256::Digest;

    fn digest(&self) -> Self::Digest {
        self.0
    }
}

#[derive(Serialize)]
struct VerifiedCertificate {
    epoch: u64,
    view: u64,
    parent: u64,
    payload: Vec<u8>,
    certificate: Vec<u8>,
    header: Vec<u8>,
}

fn to_value(value: VerifiedCertificate) -> Result<JsValue, JsValue> {
    let serializer =
        serde_wasm_bindgen::Serializer::new().serialize_large_number_types_as_bigints(true);
    value.serialize(&serializer).map_err(|err| {
        JsValue::from_str(&format!("failed to serialize verified certificate: {err}"))
    })
}

fn read_header(bytes: &[u8], artifact: &str) -> Result<Vec<u8>, String> {
    if bytes.len() > MAX_HEADER_BYTES {
        return Err(format!("{artifact} header exceeds maximum size"));
    }
    Ok(bytes.to_vec())
}

fn participant_set<T>(bytes: &[u8]) -> Result<Set<T>, commonware_codec::Error>
where
    T: Read<Cfg = ()> + Ord,
{
    Set::<T>::decode_cfg(Copying(bytes), &((0..=MAX_PARTICIPANTS).into(), ()))
}

fn participant_map<K, V>(bytes: &[u8]) -> Result<BiMap<K, V>, commonware_codec::Error>
where
    K: Read<Cfg = ()> + Ord,
    V: Read<Cfg = ()> + Eq + Hash,
{
    BiMap::<K, V>::decode_cfg(Copying(bytes), &((0..=MAX_PARTICIPANTS).into(), (), ()))
}

fn read_identity<V: Variant>(bytes: &[u8]) -> Result<V::Public, commonware_codec::Error> {
    V::Public::decode(Copying(bytes))
}

fn verify_notarized_artifact<S, D>(scheme: S, bytes: &[u8]) -> Result<VerifiedCertificate, String>
where
    S: CertificateVerifier<D>,
    S::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
    D: Digest,
{
    let mut reader = Copying(bytes);
    let notarization =
        Notarization::<S, D>::read_cfg(&mut reader, &scheme.certificate_codec_config())
            .map_err(|err| format!("failed to decode notarized artifact: {err}"))?;
    if !notarization.verify(&mut sys_rng(), &scheme, &Sequential) {
        return Err("notarization certificate verification failed".to_string());
    }
    let header = read_header(reader.0, "notarized artifact")?;
    Ok(VerifiedCertificate {
        epoch: notarization.round().epoch().get(),
        view: notarization.view().get(),
        parent: notarization.proposal.parent.get(),
        payload: notarization.proposal.payload.as_ref().to_vec(),
        certificate: Vec::from(notarization.certificate.encode()),
        header,
    })
}

fn verify_finalized_artifact<S, D>(scheme: S, bytes: &[u8]) -> Result<VerifiedCertificate, String>
where
    S: CertificateVerifier<D>,
    S::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
    D: Digest,
{
    let mut reader = Copying(bytes);
    let finalization =
        Finalization::<S, D>::read_cfg(&mut reader, &scheme.certificate_codec_config())
            .map_err(|err| format!("failed to decode finalized artifact: {err}"))?;
    if !finalization.verify(&mut sys_rng(), &scheme, &Sequential) {
        return Err("finalization certificate verification failed".to_string());
    }
    let header = read_header(reader.0, "finalized artifact")?;
    Ok(VerifiedCertificate {
        epoch: finalization.round().epoch().get(),
        view: finalization.view().get(),
        parent: finalization.proposal.parent.get(),
        payload: finalization.proposal.payload.as_ref().to_vec(),
        certificate: Vec::from(finalization.certificate.encode()),
        header,
    })
}

#[derive(Clone, Copy)]
enum ArtifactKind {
    Notarized,
    Finalized,
}

fn verify_artifact<S, D>(
    artifact: ArtifactKind,
    scheme: S,
    bytes: &[u8],
) -> Result<VerifiedCertificate, String>
where
    S: CertificateVerifier<D>,
    S::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
    D: Digest,
{
    match artifact {
        ArtifactKind::Notarized => verify_notarized_artifact(scheme, bytes),
        ArtifactKind::Finalized => verify_finalized_artifact(scheme, bytes),
    }
}

fn verify_ml_dsa<P, V, D>(
    namespace: &[u8],
    verification_material: &[u8],
    bytes: &[u8],
    artifact: ArtifactKind,
) -> Result<VerifiedCertificate, String>
where
    P: PublicKey,
    V: ml_dsa::Variant,
    D: Digest,
{
    let participants = participant_map::<P, ml_dsa::PublicKey<V>>(verification_material)
        .map_err(|err| format!("failed to decode ml-dsa participants: {err}"))?;
    verify_artifact::<_, D>(
        artifact,
        simplex_ml_dsa::Scheme::<P, V>::verifier(namespace, participants),
        bytes,
    )
}

fn verify_for_identity<P, D>(
    scheme_name: &str,
    namespace: &[u8],
    verification_material: &[u8],
    bytes: &[u8],
    artifact: ArtifactKind,
) -> Result<VerifiedCertificate, String>
where
    P: PublicKey,
    D: Digest,
{
    match scheme_name {
        "secp256r1" => {
            let participants = participant_map::<P, Secp256r1PublicKey>(verification_material)
                .map_err(|err| format!("failed to decode secp256r1 participants: {err}"))?;
            verify_artifact::<_, D>(
                artifact,
                simplex_secp256r1::Scheme::<P>::verifier(namespace, participants),
                bytes,
            )
        }
        "ml-dsa-44" => {
            verify_ml_dsa::<P, MlDsa44, D>(namespace, verification_material, bytes, artifact)
        }
        "ml-dsa-65" => {
            verify_ml_dsa::<P, MlDsa65, D>(namespace, verification_material, bytes, artifact)
        }
        "ml-dsa-87" => {
            verify_ml_dsa::<P, MlDsa87, D>(namespace, verification_material, bytes, artifact)
        }
        "bls12381-multisig-min-pk" => {
            let participants =
                participant_map::<P, <MinPk as Variant>::Public>(verification_material)
                    .map_err(|err| format!("failed to decode multisig participants: {err}"))?;
            verify_artifact::<_, D>(
                artifact,
                bls12381_multisig::Scheme::<P, MinPk>::verifier(namespace, participants),
                bytes,
            )
        }
        "bls12381-multisig-min-sig" => {
            let participants =
                participant_map::<P, <MinSig as Variant>::Public>(verification_material)
                    .map_err(|err| format!("failed to decode multisig participants: {err}"))?;
            verify_artifact::<_, D>(
                artifact,
                bls12381_multisig::Scheme::<P, MinSig>::verifier(namespace, participants),
                bytes,
            )
        }
        "bls12381-threshold-standard-min-pk" => {
            let identity = read_identity::<MinPk>(verification_material)
                .map_err(|err| format!("failed to decode threshold identity: {err}"))?;
            verify_artifact::<_, D>(
                artifact,
                threshold_standard::CertificateVerifier::<MinPk>::new(namespace, identity),
                bytes,
            )
        }
        "bls12381-threshold-standard-min-sig" => {
            let identity = read_identity::<MinSig>(verification_material)
                .map_err(|err| format!("failed to decode threshold identity: {err}"))?;
            verify_artifact::<_, D>(
                artifact,
                threshold_standard::CertificateVerifier::<MinSig>::new(namespace, identity),
                bytes,
            )
        }
        "bls12381-threshold-vrf-min-pk" => {
            let identity = read_identity::<MinPk>(verification_material)
                .map_err(|err| format!("failed to decode threshold VRF identity: {err}"))?;
            verify_artifact::<_, D>(
                artifact,
                threshold_vrf::CertificateVerifier::<MinPk>::new(namespace, identity),
                bytes,
            )
        }
        "bls12381-threshold-vrf-min-sig" => {
            let identity = read_identity::<MinSig>(verification_material)
                .map_err(|err| format!("failed to decode threshold VRF identity: {err}"))?;
            verify_artifact::<_, D>(
                artifact,
                threshold_vrf::CertificateVerifier::<MinSig>::new(namespace, identity),
                bytes,
            )
        }
        other => Err(format!("unsupported Simplex scheme: {other}")),
    }
}

fn verify_for_scheme<D: Digest>(
    identity_name: &str,
    scheme_name: &str,
    namespace: &[u8],
    verification_material: &[u8],
    bytes: &[u8],
    artifact: ArtifactKind,
) -> Result<VerifiedCertificate, String> {
    if scheme_name == "ed25519" {
        // This wire format stores one key per validator for both identity and votes.
        if identity_name != "ed25519" {
            return Err("Simplex ed25519 scheme requires ed25519 identity".to_string());
        }
        let participants = participant_set::<ed25519::PublicKey>(verification_material)
            .map_err(|err| format!("failed to decode ed25519 participants: {err}"))?;
        return verify_artifact::<_, D>(
            artifact,
            simplex_ed25519::Scheme::<ed25519::PublicKey>::verifier(namespace, participants.into()),
            bytes,
        );
    }

    match identity_name {
        "ed25519" => verify_for_identity::<ed25519::PublicKey, D>(
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        "secp256r1" => verify_for_identity::<Secp256r1PublicKey, D>(
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        "ml-dsa-44" => verify_for_identity::<ml_dsa::PublicKey<MlDsa44>, D>(
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        "ml-dsa-65" => verify_for_identity::<ml_dsa::PublicKey<MlDsa65>, D>(
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        "ml-dsa-87" => verify_for_identity::<ml_dsa::PublicKey<MlDsa87>, D>(
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        other => Err(format!("unsupported Simplex identity: {other}")),
    }
}

fn verify_for_payload_kind(
    payload_kind: &str,
    identity_name: &str,
    scheme_name: &str,
    namespace: &[u8],
    verification_material: &[u8],
    bytes: &[u8],
    artifact: ArtifactKind,
) -> Result<VerifiedCertificate, String> {
    match payload_kind {
        "sha256" => verify_for_scheme::<sha256::Digest>(
            identity_name,
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        "blake3" => verify_for_scheme::<blake3::Digest>(
            identity_name,
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        "transcript-summary" => verify_for_scheme::<transcript::Summary>(
            identity_name,
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        "coding-commitment" => verify_for_scheme::<CodingCommitment>(
            identity_name,
            scheme_name,
            namespace,
            verification_material,
            bytes,
            artifact,
        ),
        other => Err(format!("unsupported Simplex payload kind: {other}")),
    }
}

/// Verify an opaque `{ notarization, header }` artifact.
///
/// `payload_kind` selects the digest or commitment carried by the certificate
/// proposal. Supported values are `sha256`, `blake3`, `transcript-summary`,
/// and `coding-commitment`.
///
/// `identity` selects the participant identity key type. Supported values are
/// `ed25519`, `secp256r1`, `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87`.
///
/// `scheme` selects one of the Simplex certificate schemes. The verification
/// material is an encoded participant set for Ed25519, an encoded
/// identity-to-signing-key map for Secp256r1, ML-DSA, and BLS multisig, and an
/// encoded threshold identity for threshold schemes.
#[wasm_bindgen]
pub fn verify_notarized(
    payload_kind: String,
    identity: String,
    scheme: String,
    namespace: Vec<u8>,
    verification_material: Vec<u8>,
    bytes: Vec<u8>,
) -> Result<JsValue, JsValue> {
    verify_for_payload_kind(
        &payload_kind,
        &identity,
        &scheme,
        &namespace,
        &verification_material,
        &bytes,
        ArtifactKind::Notarized,
    )
    .map_err(|err| JsValue::from_str(&err))
    .and_then(to_value)
}

/// Verify an opaque `{ finalization, header }` artifact.
#[wasm_bindgen]
pub fn verify_finalized(
    payload_kind: String,
    identity: String,
    scheme: String,
    namespace: Vec<u8>,
    verification_material: Vec<u8>,
    bytes: Vec<u8>,
) -> Result<JsValue, JsValue> {
    verify_for_payload_kind(
        &payload_kind,
        &identity,
        &scheme,
        &namespace,
        &verification_material,
        &bytes,
        ArtifactKind::Finalized,
    )
    .map_err(|err| JsValue::from_str(&err))
    .and_then(to_value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::{
            scheme::Scheme,
            types::{Finalization, Finalize, Notarization, Notarize, Proposal},
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{
        bls12381::primitives::{group::Private, ops::compute_public},
        certificate::mocks::Fixture,
        Blake3, Digest, Hasher, Sha256, Signer as _,
    };
    use commonware_math::algebra::Random;
    use commonware_utils::{non_empty, TestRng, TryCollect};

    const DEMO_NAMESPACE: &[u8] = b"_EXOWARE_SIMPLEX_DEMO";

    fn transcript_summary_payload(header: &[u8]) -> transcript::Summary {
        transcript::Transcript::<Blake3>::new(DEMO_NAMESPACE, transcript::Version::V0)
            .commit(header)
            .summarize()
    }

    fn proposal<D: Digest>(payload: D) -> Proposal<D> {
        Proposal::new(
            Round::new(Epoch::zero(), View::new(2)),
            View::new(1),
            payload,
        )
    }

    fn commitment_payload(header: &[u8]) -> CodingCommitment {
        let seed = header.iter().fold(0u64, |acc, byte| {
            acc.wrapping_mul(257).wrapping_add(u64::from(*byte))
        });
        let mut rng = TestRng::new(seed);
        CodingCommitment::random(&mut rng)
    }

    #[test]
    fn coding_commitment_preserves_wire_layout() {
        let mut bytes: [u8; 100] = core::array::from_fn(|i| i as u8);
        bytes[96..].copy_from_slice(&[0, 4, 0, 2]);
        let commitment =
            CodingCommitment::decode(Copying(bytes.as_slice())).expect("coding commitment");
        assert_eq!(commitment.block().as_ref(), &bytes[..32]);
        assert_eq!(commitment.root().as_ref(), &bytes[32..64]);
        assert_eq!(commitment.context().as_ref(), &bytes[64..96]);
        assert_eq!(commitment.config().minimum_shards.get(), 4);
        assert_eq!(commitment.config().extra_shards.get(), 2);
        assert_eq!(commitment.encode().as_ref(), bytes.as_slice());

        bytes[96..98].fill(0);
        assert!(CodingCommitment::decode(Copying(bytes.as_slice())).is_err());
        bytes[96..].copy_from_slice(&[0, 4, 0, 0]);
        assert!(CodingCommitment::decode(Copying(bytes.as_slice())).is_err());
    }

    fn verify_round_trip<S, D>(
        identity_name: &str,
        scheme_name: &str,
        schemes: &[S],
        verification_material: Vec<u8>,
        payload_kind: &str,
        payload: impl Fn(&[u8]) -> D,
    ) where
        S: Scheme<D>,
        D: Digest,
        <S::Certificate as Read>::Cfg: Clone,
    {
        let notarized_header = b"notarized-header";
        let notarized_payload = payload(notarized_header);
        let proposal_value = proposal(notarized_payload);
        let notarizes: Vec<_> = schemes
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal_value.clone()).expect("notarize"))
            .collect();
        let notarization =
            Notarization::from_notarizes(&schemes[0], non_empty![@&notarizes], &Sequential)
                .unwrap();
        let mut artifact = notarization.encode().to_vec();
        artifact.extend_from_slice(notarized_header);

        let verified = verify_for_payload_kind(
            payload_kind,
            identity_name,
            scheme_name,
            DEMO_NAMESPACE,
            &verification_material,
            &artifact,
            ArtifactKind::Notarized,
        )
        .expect("verify notarization");

        assert_eq!(verified.view, 2);
        assert_eq!(verified.parent, 1);
        assert_eq!(verified.payload, notarized_payload.as_ref());
        assert_eq!(verified.header, notarized_header);

        let finalized_header = b"finalized-header";
        let finalized_payload = payload(finalized_header);
        let proposal_value = proposal(finalized_payload);
        let finalizes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal_value.clone()).expect("finalize"))
            .collect();
        let finalization =
            Finalization::from_finalizes(&schemes[0], non_empty![@&finalizes], &Sequential)
                .unwrap();
        let mut artifact = finalization.encode().to_vec();
        artifact.extend_from_slice(finalized_header);

        let verified = verify_for_payload_kind(
            payload_kind,
            identity_name,
            scheme_name,
            DEMO_NAMESPACE,
            &verification_material,
            &artifact,
            ArtifactKind::Finalized,
        )
        .expect("verify finalization");

        assert_eq!(verified.view, 2);
        assert_eq!(verified.parent, 1);
        assert_eq!(verified.payload, finalized_payload.as_ref());
        assert_eq!(verified.header, finalized_header);
    }

    fn identities<R>(rng: &mut R) -> (Vec<ed25519::PrivateKey>, Set<ed25519::PublicKey>)
    where
        R: rand::Rng + rand::CryptoRng,
    {
        let private_keys: Vec<_> = (0..4)
            .map(|_| ed25519::PrivateKey::random(&mut *rng))
            .collect();
        let participants = Set::from_iter_dedup(
            private_keys
                .iter()
                .map(|private_key| private_key.public_key()),
        );
        (private_keys, participants)
    }

    fn ed25519_fixture() -> (Vec<simplex_ed25519::Scheme<ed25519::PublicKey>>, Vec<u8>) {
        let mut rng = TestRng::new(1);
        let (private_keys, participants) = identities(&mut rng);
        let schemes = private_keys
            .into_iter()
            .map(|private_key| {
                simplex_ed25519::Scheme::signer(
                    DEMO_NAMESPACE,
                    participants.clone().into(),
                    private_key,
                )
                .unwrap()
            })
            .collect();
        (schemes, participants.encode().to_vec())
    }

    fn secp256r1_fixture() -> (Vec<simplex_secp256r1::Scheme<ed25519::PublicKey>>, Vec<u8>) {
        let mut rng = TestRng::new(2);
        let (_identity_keys, participants) = identities(&mut rng);
        let secp_private_keys: Vec<_> = (0..participants.len())
            .map(|_| secp256r1::standard::PrivateKey::random(&mut rng))
            .collect();
        let signers: BiMap<_, _> = participants
            .iter()
            .cloned()
            .zip(
                secp_private_keys
                    .iter()
                    .map(|private_key| private_key.public_key()),
            )
            .try_collect()
            .unwrap();
        let schemes = secp_private_keys
            .into_iter()
            .map(|private_key| {
                simplex_secp256r1::Scheme::<ed25519::PublicKey>::signer(
                    DEMO_NAMESPACE,
                    signers.clone(),
                    private_key,
                )
                .unwrap()
            })
            .collect();
        (schemes, signers.encode().to_vec())
    }

    fn secp256r1_identity_fixture() -> (Vec<simplex_secp256r1::Scheme<Secp256r1PublicKey>>, Vec<u8>)
    {
        let mut rng = TestRng::new(6);
        let private_keys: Vec<_> = (0..4)
            .map(|_| secp256r1::standard::PrivateKey::random(&mut rng))
            .collect();
        let signers: BiMap<_, _> = private_keys
            .iter()
            .map(|private_key| private_key.public_key())
            .zip(
                private_keys
                    .iter()
                    .map(|private_key| private_key.public_key()),
            )
            .try_collect()
            .unwrap();
        let schemes = private_keys
            .into_iter()
            .map(|private_key| {
                simplex_secp256r1::Scheme::<Secp256r1PublicKey>::signer(
                    DEMO_NAMESPACE,
                    signers.clone(),
                    private_key,
                )
                .unwrap()
            })
            .collect();
        (schemes, signers.encode().to_vec())
    }

    fn ml_dsa_fixture<V>() -> (Vec<simplex_ml_dsa::Scheme<ed25519::PublicKey, V>>, Vec<u8>)
    where
        V: ml_dsa::Variant,
    {
        let mut rng = TestRng::new(7);
        let (_identity_keys, participants) = identities(&mut rng);
        let ml_dsa_private_keys: Vec<_> = (0..participants.len())
            .map(|_| ml_dsa::PrivateKey::<V>::random(&mut rng))
            .collect();
        let signers: BiMap<_, _> = participants
            .iter()
            .cloned()
            .zip(
                ml_dsa_private_keys
                    .iter()
                    .map(|private_key| private_key.public_key()),
            )
            .try_collect()
            .unwrap();
        let schemes = ml_dsa_private_keys
            .into_iter()
            .map(|private_key| {
                simplex_ml_dsa::Scheme::<ed25519::PublicKey, V>::signer(
                    DEMO_NAMESPACE,
                    signers.clone(),
                    private_key,
                )
                .unwrap()
            })
            .collect();
        (schemes, signers.encode().to_vec())
    }

    fn ml_dsa_identity_fixture<V>() -> (
        Vec<simplex_ml_dsa::Scheme<ml_dsa::PublicKey<V>, V>>,
        Vec<u8>,
    )
    where
        V: ml_dsa::Variant,
    {
        let mut rng = TestRng::new(8);
        let private_keys: Vec<_> = (0..4)
            .map(|_| ml_dsa::PrivateKey::<V>::random(&mut rng))
            .collect();
        let signers: BiMap<_, _> = private_keys
            .iter()
            .map(|private_key| private_key.public_key())
            .zip(
                private_keys
                    .iter()
                    .map(|private_key| private_key.public_key()),
            )
            .try_collect()
            .unwrap();
        let schemes = private_keys
            .into_iter()
            .map(|private_key| {
                simplex_ml_dsa::Scheme::<ml_dsa::PublicKey<V>, V>::signer(
                    DEMO_NAMESPACE,
                    signers.clone(),
                    private_key,
                )
                .unwrap()
            })
            .collect();
        (schemes, signers.encode().to_vec())
    }

    fn multisig_fixture<V>() -> (
        Vec<bls12381_multisig::Scheme<ed25519::PublicKey, V>>,
        Vec<u8>,
    )
    where
        V: Variant,
    {
        let mut rng = TestRng::new(3);
        let (_identity_keys, participants) = identities(&mut rng);
        let bls_private_keys: Vec<_> = (0..participants.len())
            .map(|_| Private::random(&mut rng))
            .collect();
        let signers: BiMap<_, _> = participants
            .iter()
            .cloned()
            .zip(bls_private_keys.iter().map(compute_public::<V>))
            .try_collect()
            .unwrap();
        let schemes = bls_private_keys
            .into_iter()
            .map(|private_key| {
                bls12381_multisig::Scheme::<ed25519::PublicKey, V>::signer(
                    DEMO_NAMESPACE,
                    signers.clone(),
                    private_key,
                )
                .unwrap()
            })
            .collect();
        (schemes, signers.encode().to_vec())
    }

    fn threshold_standard_fixture<V>() -> (
        Vec<threshold_standard::Scheme<ed25519::PublicKey, V>>,
        Vec<u8>,
    )
    where
        V: Variant,
    {
        let mut rng = TestRng::new(4);
        let fixture: Fixture<_> = threshold_standard::fixture::<V, _>(&mut rng, DEMO_NAMESPACE, 4);
        let material = fixture.schemes[0].identity().encode().to_vec();
        (fixture.schemes, material)
    }

    fn threshold_vrf_fixture<V>() -> (Vec<threshold_vrf::Scheme<ed25519::PublicKey, V>>, Vec<u8>)
    where
        V: Variant,
    {
        let mut rng = TestRng::new(5);
        let fixture: Fixture<_> = threshold_vrf::fixture::<V, _>(&mut rng, DEMO_NAMESPACE, 4);
        let material = fixture.schemes[0].identity().encode().to_vec();
        (fixture.schemes, material)
    }

    fn verify_payload_kinds<S>(
        identity_name: &str,
        scheme_name: &str,
        schemes: &[S],
        verification_material: Vec<u8>,
    ) where
        S: Scheme<sha256::Digest>
            + Scheme<blake3::Digest>
            + Scheme<transcript::Summary>
            + Scheme<CodingCommitment>,
        <S::Certificate as Read>::Cfg: Clone,
    {
        verify_round_trip(
            identity_name,
            scheme_name,
            schemes,
            verification_material.clone(),
            "sha256",
            |header| Sha256::hash(&[header]),
        );
        verify_round_trip(
            identity_name,
            scheme_name,
            schemes,
            verification_material.clone(),
            "blake3",
            |header| Blake3::hash(&[header]),
        );
        verify_round_trip(
            identity_name,
            scheme_name,
            schemes,
            verification_material.clone(),
            "transcript-summary",
            transcript_summary_payload,
        );
        verify_round_trip(
            identity_name,
            scheme_name,
            schemes,
            verification_material,
            "coding-commitment",
            commitment_payload,
        );
    }

    #[test]
    fn verifies_all_simplex_schemes() {
        let (schemes, material) = ed25519_fixture();
        verify_payload_kinds("ed25519", "ed25519", &schemes, material);

        let (schemes, material) = secp256r1_fixture();
        verify_payload_kinds("ed25519", "secp256r1", &schemes, material);

        let (schemes, material) = ml_dsa_fixture::<MlDsa44>();
        verify_payload_kinds("ed25519", "ml-dsa-44", &schemes, material);

        let (schemes, material) = ml_dsa_fixture::<MlDsa65>();
        verify_payload_kinds("ed25519", "ml-dsa-65", &schemes, material);

        let (schemes, material) = ml_dsa_fixture::<MlDsa87>();
        verify_payload_kinds("ed25519", "ml-dsa-87", &schemes, material);

        let (schemes, material) = multisig_fixture::<MinPk>();
        verify_payload_kinds("ed25519", "bls12381-multisig-min-pk", &schemes, material);

        let (schemes, material) = multisig_fixture::<MinSig>();
        verify_payload_kinds("ed25519", "bls12381-multisig-min-sig", &schemes, material);

        let (schemes, material) = threshold_standard_fixture::<MinPk>();
        verify_payload_kinds(
            "ed25519",
            "bls12381-threshold-standard-min-pk",
            &schemes,
            material,
        );

        let (schemes, material) = threshold_standard_fixture::<MinSig>();
        verify_payload_kinds(
            "ed25519",
            "bls12381-threshold-standard-min-sig",
            &schemes,
            material,
        );

        let (schemes, material) = threshold_vrf_fixture::<MinPk>();
        verify_payload_kinds(
            "ed25519",
            "bls12381-threshold-vrf-min-pk",
            &schemes,
            material,
        );

        let (schemes, material) = threshold_vrf_fixture::<MinSig>();
        verify_payload_kinds(
            "ed25519",
            "bls12381-threshold-vrf-min-sig",
            &schemes,
            material,
        );
    }

    #[test]
    fn verifies_secp256r1_identity_keys() {
        let (schemes, material) = secp256r1_identity_fixture();
        verify_payload_kinds("secp256r1", "secp256r1", &schemes, material);
    }

    #[test]
    fn verifies_ml_dsa_identity_keys() {
        let (schemes, material) = ml_dsa_identity_fixture::<MlDsa44>();
        verify_payload_kinds("ml-dsa-44", "ml-dsa-44", &schemes, material);

        let (schemes, material) = ml_dsa_identity_fixture::<MlDsa65>();
        verify_payload_kinds("ml-dsa-65", "ml-dsa-65", &schemes, material);

        let (schemes, material) = ml_dsa_identity_fixture::<MlDsa87>();
        verify_payload_kinds("ml-dsa-87", "ml-dsa-87", &schemes, material);
    }

    #[test]
    fn rejects_mismatched_ml_dsa_parameter_set() {
        let (schemes, material) = ml_dsa_fixture::<MlDsa65>();
        let header = b"notarized-header";
        let proposal_value = proposal(Sha256::hash(&[header.as_slice()]));
        let notarizes: Vec<_> = schemes
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal_value.clone()).expect("notarize"))
            .collect();
        let notarization =
            Notarization::from_notarizes(&schemes[0], non_empty![@&notarizes], &Sequential)
                .unwrap();
        let mut artifact = notarization.encode().to_vec();
        artifact.extend_from_slice(header);

        let err = verify_for_payload_kind(
            "sha256",
            "ed25519",
            "ml-dsa-44",
            DEMO_NAMESPACE,
            &material,
            &artifact,
            ArtifactKind::Notarized,
        )
        .err()
        .expect("mismatched ml-dsa parameter set must fail");
        assert!(
            err.contains("failed to decode ml-dsa participants"),
            "{err}"
        );
    }

    #[test]
    fn rejects_unknown_payload_kind() {
        let result = verify_for_payload_kind(
            "unknown",
            "ed25519",
            "ed25519",
            DEMO_NAMESPACE,
            &[],
            &[],
            ArtifactKind::Notarized,
        );
        let err = match result {
            Ok(_) => panic!("unknown payload kind should fail"),
            Err(err) => err,
        };
        assert_eq!(err, "unsupported Simplex payload kind: unknown");
    }

    #[test]
    fn rejects_unknown_identity() {
        let result = verify_for_payload_kind(
            "sha256",
            "unknown",
            "secp256r1",
            DEMO_NAMESPACE,
            &[],
            &[],
            ArtifactKind::Notarized,
        );
        let err = match result {
            Ok(_) => panic!("unknown identity should fail"),
            Err(err) => err,
        };
        assert_eq!(err, "unsupported Simplex identity: unknown");
    }
}
