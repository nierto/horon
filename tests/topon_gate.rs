//! F27 mandatory go/no-go gate & end-to-end verification for `topon`-backed
//! deterministic label-to-coordinate encoding (`set_semantic_labeled`).
//!
//! Gate criteria (from ROADMAP F27):
//! 1. Family recall@10 >= 0.80 on a multi-level taxonomy corpus via `nearest_semantic`.
//! 2. Nesting monotonicity >= 0.95: `d(parent, child) < d(parent, unrelated_branch)`.
//! 3. Zero collisions across 10,000 distinct taxonomy paths.
//! 4. Full compatibility with TQ1.9 quantization (v4), Hilbert meaning-addressed
//!    storage (v3), GACL reserved dims preservation, and reopen determinism.

#![cfg(feature = "topon")]

use std::collections::HashSet;

use g_math::fixed_point::Q64_64 as FixedPoint;
use horon::{
    DurabilityMode, Horon, HoronConfig, LabelEncoder, Store,
};

const USER_START: usize = 16;

#[test]
fn f27_go_no_go_gate_recall_monotonicity_and_zero_collisions() {
    let user_dims = 8usize;
    let enc = LabelEncoder::new(user_dims).unwrap();

    // -----------------------------------------------------------------------
    // 1. Build a multi-family 3-level taxonomy corpus (12 families × 25 leaves = 300 nodes)
    //    and measure family recall@10 via Horon's real Euclidean `nearest_semantic`.
    // -----------------------------------------------------------------------
    let families = [
        "science", "engineering", "medicine", "finance", "music", "literature",
        "history", "geography", "law", "architecture", "culinary", "sports",
    ];
    let subtopics = ["theory", "applied", "methods", "systems", "ethics"];
    let leaves = ["alpha", "beta", "gamma", "delta", "epsilon"];

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f27_gate.htt");
    let gf = Horon::open_with_config(
        &path,
        HoronConfig {
            compression: false,
            semantic_dims: (USER_START + user_dims) as u8,
            meaning_addressed: true,
            semantic_bounds: (FixedPoint::from_int(-1), FixedPoint::from_int(1)),
            quantized_semantic: true,
            durability: DurabilityMode::Relaxed,
            ..Default::default()
        },
    )
    .unwrap();

    let mut leaf_records: Vec<(String, String, String)> = Vec::new(); // (key, family, label)
    for fam in families {
        for sub in subtopics {
            for leaf in leaves {
                let label = format!("{}/{}/{}", fam, sub, leaf);
                let key = format!("/items/{}_{}_{}", fam, sub, leaf);
                gf.put_data_only(&key, label.as_bytes()).unwrap();
                gf.set_semantic_labeled(&key, &[&label]).unwrap();
                leaf_records.push((key, fam.to_string(), label));
            }
        }
    }
    gf.compact().unwrap();

    // Measure family recall@10 across every leaf (querying k = 11 to exclude self).
    let dim_range = USER_START..(USER_START + user_dims);
    let mut hits_total = 0usize;
    let mut slots_total = 0usize;
    for (key, fam, label) in &leaf_records {
        let q = gf.encode_semantic_labels(&[label.as_str()]).unwrap();
        let nn = gf.nearest_semantic(&q, 11, dim_range.clone()).unwrap();
        let neighbors: Vec<&str> = nn
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| *k != key.as_str())
            .take(10)
            .collect();
        assert_eq!(neighbors.len(), 10);
        let expected_prefix = format!("/items/{}_", fam);
        let same_family = neighbors
            .iter()
            .filter(|k| k.starts_with(&expected_prefix))
            .count();
        hits_total += same_family;
        slots_total += 10;
    }
    let recall_at_10 = hits_total as f64 / slots_total as f64;
    eprintln!(
        "[F27 GATE] Family recall@10 (TQ1.9 + Hilbert v3, d={}): {:.4} ({}/{})",
        user_dims, recall_at_10, hits_total, slots_total
    );
    assert!(
        recall_at_10 >= 0.80,
        "F27 gate FAILED: family recall@10 = {:.4} < 0.80",
        recall_at_10
    );

    // -----------------------------------------------------------------------
    // 2. Measure nesting monotonicity: d(parent, child) < d(parent, stranger)
    // -----------------------------------------------------------------------
    let mut mono_pass = 0usize;
    let mut mono_total = 0usize;
    for (fi, fam) in families.iter().enumerate() {
        let p_bytes = enc
            .pack_semantic_bytes(&enc.encode_taxonomy(fam).unwrap(), None)
            .unwrap();
        for sub in subtopics {
            let child_label = format!("{}/{}", fam, sub);
            let c_bytes = enc
                .pack_semantic_bytes(&enc.encode_taxonomy(&child_label).unwrap(), None)
                .unwrap();
            let d_child = Store::semantic_distance(&p_bytes, &c_bytes, dim_range.clone());

            for (oi, other_fam) in families.iter().enumerate() {
                if oi == fi {
                    continue;
                }
                let stranger_label = format!("{}/{}", other_fam, sub);
                let s_bytes = enc
                    .pack_semantic_bytes(&enc.encode_taxonomy(&stranger_label).unwrap(), None)
                    .unwrap();
                let d_stranger = Store::semantic_distance(&p_bytes, &s_bytes, dim_range.clone());
                if d_child < d_stranger {
                    mono_pass += 1;
                }
                mono_total += 1;
            }
        }
    }
    let monotonicity = mono_pass as f64 / mono_total as f64;
    eprintln!(
        "[F27 GATE] Nesting monotonicity (d={}): {:.4} ({}/{})",
        user_dims, monotonicity, mono_pass, mono_total
    );
    assert!(
        monotonicity >= 0.95,
        "F27 gate FAILED: nesting monotonicity = {:.4} < 0.95",
        monotonicity
    );

    // -----------------------------------------------------------------------
    // 3. Zero collisions across 10,000 distinct taxonomy paths & all in (-1, 1)
    // -----------------------------------------------------------------------
    let one = FixedPoint::from_int(1);
    let neg_one = FixedPoint::from_int(-1);
    let mut seen: HashSet<Vec<i128>> = HashSet::with_capacity(10_000);
    for i in 0..10_000usize {
        let label = format!("f{}/s{}/item_{}", i % 20, (i / 20) % 25, i);
        let vec = enc.encode_taxonomy(&label).unwrap();
        for &c in &vec {
            assert!(
                c > neg_one && c < one,
                "coordinate {} out of (-1, 1) for {}",
                c,
                label
            );
            assert!(
                horon::quant::quantize_raw(c.raw()).is_some(),
                "coordinate {} outside TQ1.9 range for {}",
                c,
                label
            );
        }
        let raw_key: Vec<i128> = vec.iter().map(|c| c.raw()).collect();
        assert!(
            seen.insert(raw_key),
            "F27 gate FAILED: collision detected at path #{} ({})",
            i,
            label
        );
    }
    assert_eq!(seen.len(), 10_000);
    eprintln!("[F27 GATE] 10,000-path collision scan: 0 collisions (10,000/10,000 unique)");
}

#[test]
fn set_semantic_labeled_preserves_gacl_bands_and_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("labeled_gacl.htt");
    let user_dims = 8usize;

    let gf = Horon::open_with_config(
        &path,
        HoronConfig {
            gacl: true,
            compression: true,
            semantic_dims: (USER_START + user_dims) as u8,
            durability: DurabilityMode::Relaxed,
            ..Default::default()
        },
    )
    .unwrap();

    gf.put("/doc/secret", b"payload").unwrap();
    // Write a non-zero GACL band in reserved dims 0..16 first.
    let mut initial = vec![0u8; (USER_START + user_dims) * 16];
    let band_marker = FixedPoint::from_int(7).raw().to_le_bytes();
    initial[0..16].copy_from_slice(&band_marker);
    gf.set_semantic("/doc/secret", initial).unwrap();

    // Now label the node (multi-label centroid) — reserved dims 0..16 MUST survive!
    gf.set_semantic_labeled("/doc/secret", &["science/physics", "engineering/optics"])
        .unwrap();
    let after = gf.get_semantic("/doc/secret").unwrap();
    assert_eq!(
        &after[0..16],
        &band_marker,
        "set_semantic_labeled must preserve reserved GACL dims 0..16"
    );

    gf.compact().unwrap();
    gf.close().unwrap();

    // Reopen and confirm bit-identical coordinates.
    let gf2 = Horon::open(&path).unwrap();
    assert_eq!(gf2.get_semantic("/doc/secret").unwrap(), after);
}

#[test]
fn set_semantic_domain_tag_and_multilabel_quantized_v4_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("topon_v4.htt");
    let user_dims = 8usize;

    let gf = Horon::open_with_config(
        &path,
        HoronConfig {
            semantic_dims: (USER_START + user_dims) as u8,
            quantized_semantic: true,
            compression: false,
            meaning_addressed: true,
            semantic_bounds: (FixedPoint::from_int(-1), FixedPoint::from_int(1)),
            ..HoronConfig::default()
        },
    )
    .unwrap();

    gf.put("/hosts/api", b"a").unwrap();
    gf.put("/hosts/db", b"b").unwrap();
    gf.put("/hosts/other", b"c").unwrap();
    gf.set_semantic_domain("/hosts/api", "api.eu.example.com").unwrap();
    gf.set_semantic_domain("/hosts/db", "db.eu.example.com").unwrap();
    gf.set_semantic_domain("/hosts/other", "mail.unrelated.org").unwrap();

    gf.put("/tags/t1", b"1").unwrap();
    gf.put("/tags/t2", b"2").unwrap();
    gf.set_semantic_tag("/tags/t1", "rust-lang").unwrap();
    gf.set_semantic_tag("/tags/t2", "rust-lang").unwrap();

    gf.put("/multi/m1", b"m").unwrap();
    gf.set_semantic_labeled("/multi/m1", &["animal/mammal/cat", "pet/indoor"])
        .unwrap();

    let api_sem = gf.get_semantic("/hosts/api").unwrap();
    let t1_sem = gf.get_semantic("/tags/t1").unwrap();
    let t2_sem = gf.get_semantic("/tags/t2").unwrap();
    let m1_sem = gf.get_semantic("/multi/m1").unwrap();
    assert_eq!(t1_sem, t2_sem, "identical tags must encode bit-identically on TQ1.9 v4");

    gf.compact().unwrap();
    gf.close().unwrap();

    // Reopen v4 quantized + meaning-addressed file and verify exact preservation + ranking.
    let gf2 = Horon::open(&path).unwrap();
    assert_eq!(gf2.get_semantic("/hosts/api").unwrap(), api_sem);
    assert_eq!(gf2.get_semantic("/tags/t1").unwrap(), t1_sem);
    assert_eq!(gf2.get_semantic("/multi/m1").unwrap(), m1_sem);

    let near_api = gf2
        .neighbors_semantic("/hosts/api", 1, USER_START..USER_START + user_dims)
        .unwrap();
    assert_eq!(near_api[0].0, "/hosts/db");
}
