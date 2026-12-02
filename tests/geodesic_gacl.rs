//! G22 passthrough & GACL enforcement tests on `Horon`.

use g_math::fixed_point::Q64_64 as FixedPoint;
use horon::{AccessBand, Credentials, Horon, HoronConfig, NodeAccessBands};

fn pack_user_dims(vals: &[f64]) -> Vec<u8> {
    let mut out = vec![0u8; (16 + vals.len()) * 16];
    for (i, &v) in vals.iter().enumerate() {
        let raw = FixedPoint::from_f64(v).raw().to_le_bytes();
        let off = (16 + i) * 16;
        out[off..off + 16].copy_from_slice(&raw);
    }
    out
}

#[test]
fn gacl_enforced_on_g22_subtree_and_geodesic_passthroughs() {
    let dir = tempfile::tempdir().unwrap();
    let gacl_path = dir.path().join("gacl_g22.htt");
    let g = Horon::open_with_config(
        &gacl_path,
        HoronConfig {
            semantic_dims: 18,
            gacl: true,
            gacl_fail_closed: true,
            ..HoronConfig::default()
        },
    )
    .unwrap();
    g.set_credentials(Credentials::root());

    g.put("/public/a", b"pub-a").unwrap();
    g.put("/public/b", b"pub-b").unwrap();
    g.put("/secret/x", b"sec-x").unwrap();

    let v09 = FixedPoint::from_f64(0.9).raw().to_le_bytes();
    let v01 = FixedPoint::from_f64(0.1).raw().to_le_bytes();

    let mut pub_sem = NodeAccessBands::public().to_semantic_bytes(18);
    pub_sem[16 * 16..17 * 16].copy_from_slice(&v09);
    pub_sem[17 * 16..18 * 16].copy_from_slice(&v01);
    g.set_semantic("/public/a", pub_sem).unwrap();

    let mut secret_bands = NodeAccessBands::public();
    secret_bands.classification =
        AccessBand::new(FixedPoint::from_f64(0.8), FixedPoint::from_f64(1.0));
    let mut sec_sem = secret_bands.to_semantic_bytes(18);
    sec_sem[16 * 16..17 * 16].copy_from_slice(&v09);
    sec_sem[17 * 16..18 * 16].copy_from_slice(&v01);
    g.set_semantic("/secret/x", sec_sem).unwrap();

    // Admin sees /secret/x across geodesic_path and hyperbolic_midpoint.
    assert_eq!(g.geodesic_path("/public/a", "/secret/x", 2).unwrap().len(), 3);
    assert_eq!(g.hyperbolic_midpoint("/public/a", "/secret/x").unwrap().len(), 4);

    // Low-privilege guest MUST NOT see /secret/x in G22 passthroughs.
    let low = FixedPoint::from_f64(0.1);
    g.set_credentials(Credentials {
        read: FixedPoint::from_int(1),
        write: low,
        exec: low,
        domain: FixedPoint::from_int(1),
        classification: low,
        identity: FixedPoint::from_int(1),
    });

    assert!(g.geodesic_path("/public/a", "/secret/x", 2).is_err());
    assert!(g.hyperbolic_midpoint("/public/a", "/secret/x").is_err());
    let q_sem = pack_user_dims(&[0.9, 0.1]);
    let guest_sem_hits = g.nearest_semantic_in_subtree("/", &q_sem, 10, 16..18).unwrap();
    assert!(!guest_sem_hits.iter().any(|(k, _)| k == "/secret/x"));
    let origin = [FixedPoint::ZERO; 4];
    let guest_sub_hits = g.nearest_in_subtree("/", &origin, 10).unwrap();
    assert!(!guest_sub_hits.iter().any(|(k, _)| k == "/secret/x"));
}
