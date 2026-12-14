//! Golden deterministic PQC test vectors (`seed = [42u8; 64]`) and end-to-end
//! `HoronPuller` hybrid PQC replication, dual-header transition, single-bit
//! tamper, anti-downgrade, and anti-rollback verification tests.

use std::fs;
use std::sync::{Arc, Mutex};

use horon::{
    hybrid_pqc_public_key_from_seed, parse_hybrid_pqc_pubkey, sign_full_ed25519,
    sign_full_hybrid_pqc, sign_tail_ed25519, sign_tail_hybrid_pqc, GetResponse, HeadResponse,
    Horon, HoronPuller, HttpRangeTransport, HybridPqSignature, HybridPqVerifier, PqSigningKeypair,
    PqVerifyingKey, PullOutcome, ReplicaVerifier, HORON_PQC_REPL_CTX, HYBRID_PQ_PK_LEN,
    HYBRID_PQ_SIG_LEN,
};
use tempfile::tempdir;

const GOLDEN_SEED: [u8; 64] = [42u8; 64];
const GOLDEN_FULL_PAYLOAD: &[u8] = b"horon-golden-full-snapshot-v1";
const GOLDEN_TAIL_OFFSET: u64 = 4096;
const GOLDEN_TAIL_PAYLOAD: &[u8] = b"horon-golden-wal-tail-v1";

#[derive(Clone)]
struct MockState {
    bytes: Vec<u8>,
    etag: String,
    full_sig: Option<String>,
    tail_sig: Option<String>,
}

#[derive(Clone)]
struct MockTransport {
    state: Arc<Mutex<MockState>>,
}

impl HttpRangeTransport for MockTransport {
    fn head(&self, _url: &str) -> horon::HoronResult<HeadResponse> {
        let s = self.state.lock().unwrap();
        Ok(HeadResponse {
            content_length: Some(s.bytes.len() as u64),
            etag: Some(s.etag.clone()),
            accepts_ranges: true,
        })
    }

    fn get_range(
        &self,
        _url: &str,
        start: Option<u64>,
        _if_match: Option<&str>,
    ) -> horon::HoronResult<GetResponse> {
        let s = self.state.lock().unwrap();
        match start {
            None => Ok(GetResponse {
                status: 200,
                etag: Some(s.etag.clone()),
                content_range_start: None,
                total_length: Some(s.bytes.len() as u64),
                body: s.bytes.clone(),
                signature: s.full_sig.clone(),
            }),
            Some(off) => {
                let off_usize = off as usize;
                let tail = s.bytes[off_usize..].to_vec();
                Ok(GetResponse {
                    status: 206,
                    etag: Some(s.etag.clone()),
                    content_range_start: Some(off),
                    total_length: Some(s.bytes.len() as u64),
                    body: tail,
                    signature: s.tail_sig.clone(),
                })
            }
        }
    }
}

#[test]
fn golden_vectors_deterministic_and_match_json() {
    let kp = PqSigningKeypair::from_hybrid_seed(GOLDEN_SEED);
    let vk = kp.verifying_key();
    let pk_raw = hybrid_pqc_public_key_from_seed(&GOLDEN_SEED);
    assert_eq!(pk_raw.len(), HYBRID_PQ_PK_LEN);
    assert_eq!(parse_hybrid_pqc_pubkey(&vk.to_gsp1()).unwrap(), pk_raw);

    let full_hdr = sign_full_hybrid_pqc(&GOLDEN_SEED, GOLDEN_FULL_PAYLOAD).unwrap();
    let tail_hdr =
        sign_tail_hybrid_pqc(&GOLDEN_SEED, GOLDEN_TAIL_OFFSET, GOLDEN_TAIL_PAYLOAD).unwrap();
    assert!(full_hdr.starts_with("hybrid-pqc=gsg1:"));
    assert!(tail_hdr.starts_with("hybrid-pqc=gsg1:"));

    // Verify exact raw signature length (64B Ed25519 + 3309B ML-DSA-65 = 3373B)
    let full_sig = HybridPqSignature::parse_wire(full_hdr.strip_prefix("hybrid-pqc=").unwrap()).unwrap();
    assert_eq!(full_sig.to_raw_bytes().len(), HYBRID_PQ_SIG_LEN);

    let verifier = HybridPqVerifier::from_public_key_bytes(&pk_raw).unwrap();
    verifier
        .verify_full(GOLDEN_FULL_PAYLOAD, None, Some(&full_hdr))
        .unwrap();
    verifier
        .verify_tail(GOLDEN_TAIL_OFFSET, GOLDEN_TAIL_PAYLOAD, None, Some(&tail_hdr))
        .unwrap();

    // If tests/golden_pqc_vectors.json exists, assert bit-exact parity!
    let json_path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden_pqc_vectors.json");
    if let Ok(json_text) = fs::read_to_string(json_path) {
        assert!(
            json_text.contains(&vk.to_gsp1()),
            "golden JSON pubkey gsp1 mismatch"
        );
        assert!(
            json_text.contains(&kp.to_gss1()),
            "golden JSON signing key gss1 mismatch"
        );
        assert!(
            json_text.contains(&full_hdr),
            "golden JSON full_signature_header mismatch"
        );
        assert!(
            json_text.contains(&tail_hdr),
            "golden JSON tail_signature_header mismatch"
        );
        assert!(json_text.contains(std::str::from_utf8(HORON_PQC_REPL_CTX).unwrap()));
    } else {
        panic!("missing {}", json_path);
    }
}

#[test]
fn end_to_end_puller_hybrid_pqc_dual_header_tamper_downgrade_and_rollback() {
    let dir = tempdir().unwrap();
    let src_path = dir.path().join("primary.htt");
    let dst_path = dir.path().join("replica.htt");

    let ed_seed: [u8; 32] = GOLDEN_SEED[..32].try_into().unwrap();
    let pk_raw = hybrid_pqc_public_key_from_seed(&GOLDEN_SEED);

    // 1. Create initial primary at epoch 1
    let htt = Horon::open(&src_path).unwrap();
    htt.put("/a", b"v1").unwrap();
    htt.seal_epoch().unwrap();
    let bytes_v1 = fs::read(&src_path).unwrap();

    // Dual transition header: carries BOTH ed25519=... AND hybrid-pqc=gsg1:...
    let dual_v1 = format!(
        "{}, {}",
        sign_full_ed25519(&ed_seed, &bytes_v1),
        sign_full_hybrid_pqc(&GOLDEN_SEED, &bytes_v1).unwrap()
    );

    let state = Arc::new(Mutex::new(MockState {
        bytes: bytes_v1.clone(),
        etag: "\"e1\"".into(),
        full_sig: Some(dual_v1),
        tail_sig: None,
    }));
    let transport = MockTransport {
        state: state.clone(),
    };

    let mut puller = HoronPuller::with_transport("https://example.invalid/mesh.htt", &dst_path, transport)
        .with_hybrid_pq_public_key_bytes(&pk_raw)
        .unwrap()
        .with_require_https(true);

    let out1 = puller.pull_once().unwrap();
    assert!(matches!(out1, PullOutcome::FullSync { .. }));

    // 2. Append live WAL entry -> incremental 206 tail with dual transition header
    let old_len = bytes_v1.len() as u64;
    htt.put("/b", b"v2").unwrap();
    htt.seal_epoch().unwrap();
    let bytes_v2 = fs::read(&src_path).unwrap();
    let tail_bytes = &bytes_v2[old_len as usize..];
    let dual_tail = format!(
        "{}, {}",
        sign_tail_ed25519(&ed_seed, old_len, tail_bytes),
        sign_tail_hybrid_pqc(&GOLDEN_SEED, old_len, tail_bytes).unwrap()
    );
    {
        let mut s = state.lock().unwrap();
        s.bytes = bytes_v2.clone();
        s.tail_sig = Some(dual_tail);
    }
    let out2 = puller.pull_once().unwrap();
    assert!(matches!(out2, PullOutcome::Appended { .. }));

    // 3. Downgrade attack: server sends ONLY valid ed25519=... on new compaction -> MUST FAIL CLOSED!
    htt.put("/c", b"v3").unwrap();
    htt.compact().unwrap();
    let bytes_v3 = fs::read(&src_path).unwrap();
    {
        let mut s = state.lock().unwrap();
        s.bytes = bytes_v3.clone();
        s.etag = "\"e3\"".into();
        s.full_sig = Some(sign_full_ed25519(&ed_seed, &bytes_v3));
    }
    assert!(
        puller.pull_once().is_err(),
        "HybridPq puller MUST reject Ed25519-only downgrade header"
    );

    // 4. Single-bit tamper in ML-DSA-65 component (Ed25519 still valid) -> MUST FAIL CLOSED!
    let valid_v3_hdr = sign_full_hybrid_pqc(&GOLDEN_SEED, &bytes_v3).unwrap();
    let mut sig_v3 =
        HybridPqSignature::parse_wire(valid_v3_hdr.strip_prefix("hybrid-pqc=").unwrap()).unwrap();
    sig_v3.mldsa65[0] ^= 0x01;
    {
        let mut s = state.lock().unwrap();
        s.full_sig = Some(format!("hybrid-pqc={}", sig_v3.to_gsg1()));
    }
    assert!(
        puller.pull_once().is_err(),
        "HybridPq puller MUST reject single-bit ML-DSA-65 tamper"
    );

    // 5. Single-bit tamper in Ed25519 component (ML-DSA-65 still valid) -> MUST FAIL CLOSED!
    let mut sig_v3_bad_ed =
        HybridPqSignature::parse_wire(valid_v3_hdr.strip_prefix("hybrid-pqc=").unwrap()).unwrap();
    sig_v3_bad_ed.ed25519[0] ^= 0x01;
    {
        let mut s = state.lock().unwrap();
        s.full_sig = Some(format!("hybrid-pqc={}", sig_v3_bad_ed.to_gsg1()));
    }
    assert!(
        puller.pull_once().is_err(),
        "HybridPq puller MUST reject single-bit Ed25519 tamper"
    );

    // 6. Rollback attack: valid hybrid PQ signature over older epoch-1 snapshot -> MUST FAIL CLOSED!
    {
        let mut s = state.lock().unwrap();
        s.bytes = bytes_v1.clone();
        s.etag = "\"e1-replay\"".into();
        s.full_sig = Some(sign_full_hybrid_pqc(&GOLDEN_SEED, &bytes_v1).unwrap());
    }
    assert!(
        puller.pull_once().is_err(),
        "HybridPq puller MUST reject rollback to older (epoch, next_seq)"
    );

    // 7. Valid hybrid PQ signature for v3 succeeds cleanly!
    {
        let mut s = state.lock().unwrap();
        s.bytes = bytes_v3.clone();
        s.etag = "\"e3\"".into();
        s.full_sig = Some(valid_v3_hdr);
    }
    let out3 = puller.pull_once().unwrap();
    assert!(matches!(out3, PullOutcome::FullSync { .. }));

    // Confirm replica holds exact v3 state & epoch 2.
    let _ = PqVerifyingKey::from_hybrid_bytes(&pk_raw).unwrap();
    let rep = Horon::open(&dst_path).unwrap();
    assert_eq!(rep.current_epoch(), 2);
    assert_eq!(rep.get("/c").unwrap(), b"v3");
}

#[test]
#[ignore]
fn regenerate_golden_pqc_vectors_json() {
    let kp = PqSigningKeypair::from_hybrid_seed(GOLDEN_SEED);
    let vk = kp.verifying_key();
    let full_hdr = sign_full_hybrid_pqc(&GOLDEN_SEED, GOLDEN_FULL_PAYLOAD).unwrap();
    let tail_hdr =
        sign_tail_hybrid_pqc(&GOLDEN_SEED, GOLDEN_TAIL_OFFSET, GOLDEN_TAIL_PAYLOAD).unwrap();
    let json = format!(
        "{{\n  \"schema\": \"horon-pqc-golden-vectors-v1\",\n  \"horon_version\": \"0.21.0\",\n  \"scheme\": \"hybrid-pqc (Ed25519 + NIST FIPS 204 ML-DSA-65)\",\n  \"ml_dsa_ctx\": \"{}\",\n  \"seed_hex\": \"{}\",\n  \"signing_key_gss1\": \"{}\",\n  \"verifying_key_gsp1\": \"{}\",\n  \"key_id\": \"{}\",\n  \"pubkey_raw_bytes\": {},\n  \"signature_raw_bytes\": {},\n  \"full\": {{\n    \"payload_utf8\": \"{}\",\n    \"domain_prefix\": \"horon-full-hybrid-pqc-v1:\",\n    \"x_horon_signature\": \"{}\"\n  }},\n  \"tail\": {{\n    \"offset\": {},\n    \"payload_utf8\": \"{}\",\n    \"domain_prefix\": \"horon-tail-hybrid-pqc-v1:\",\n    \"x_horon_signature\": \"{}\"\n  }}\n}}\n",
        std::str::from_utf8(HORON_PQC_REPL_CTX).unwrap(),
        kp.to_seed_hex(),
        kp.to_gss1(),
        vk.to_gsp1(),
        vk.key_id(),
        HYBRID_PQ_PK_LEN,
        HYBRID_PQ_SIG_LEN,
        std::str::from_utf8(GOLDEN_FULL_PAYLOAD).unwrap(),
        full_hdr,
        GOLDEN_TAIL_OFFSET,
        std::str::from_utf8(GOLDEN_TAIL_PAYLOAD).unwrap(),
        tail_hdr
    );
    let json_path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden_pqc_vectors.json");
    fs::write(json_path, json).unwrap();
}
