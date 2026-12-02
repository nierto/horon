//! F38 CLI integration tests: deterministic `topon` auto-coordinates across
//! `htt import-csv`, `htt import-json`, and `htt import-sqlite`.

#![cfg(feature = "import")]

use std::process::Command;

use horon::header::GeoHeader;
use horon::Horon;

const USER_DIM_START: usize = 16;

fn htt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_htt")
}

fn run_htt(args: &[&str]) -> String {
    let output = Command::new(htt_bin())
        .args(args)
        .output()
        .expect("spawn htt binary");
    assert!(
        output.status.success(),
        "htt {:?} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        args,
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn read_header(path: &std::path::Path) -> GeoHeader {
    let bytes = std::fs::read(path).expect("read htt file");
    let hdr: &[u8; horon::format::HEADER_SIZE] =
        bytes[..horon::format::HEADER_SIZE].try_into().unwrap();
    GeoHeader::from_bytes(hdr).expect("parse header")
}

#[test]
fn import_csv_label_col_meaning_addressed_quantized_and_reproducible() {
    let dir = tempfile::tempdir().unwrap();
    let csv_path = dir.path().join("catalog.csv");
    let out1 = dir.path().join("out1.htt");
    let out2 = dir.path().join("out2.htt");

    std::fs::write(
        &csv_path,
        concat!(
            "group,id,category,score\n",
            "g,c1,animal/mammal/cat/siamese,0.2\n",
            "g,c2,animal/mammal/cat/persian,0.25\n",
            "g,c3,animal/mammal/cat/bengal,0.3\n",
            "g,d1,animal/mammal/dog/husky,0.4\n",
            "g,d2,animal/mammal/dog/beagle,0.45\n",
            "g,v1,vehicle/land/car/sedan,0.8\n",
            "g,v2,vehicle/land/car/coupe,0.85\n",
            "g,p1,plant/tree/oak/white,0.5\n",
        ),
    )
    .unwrap();

    let csv_s = csv_path.to_str().unwrap();
    let out1_s = out1.to_str().unwrap();
    let out2_s = out2.to_str().unwrap();

    run_htt(&[
        "import-csv",
        csv_s,
        out1_s,
        "--path-cols",
        "group",
        "--key-col",
        "id",
        "--label-col",
        "category",
        "--meaning-addressed",
        "--quantized",
    ]);
    run_htt(&[
        "import-csv",
        csv_s,
        out2_s,
        "--path-cols",
        "group",
        "--key-col",
        "id",
        "--label-col",
        "category",
        "--meaning-addressed",
        "--quantized",
    ]);

    // Byte-for-byte deterministic across runs.
    let b1 = std::fs::read(&out1).unwrap();
    let b2 = std::fs::read(&out2).unwrap();
    assert_eq!(b1, b2, "two identical htt import-csv --label-col runs must be byte-identical");

    let header = read_header(&out1);
    assert_eq!(header.version, 4);
    assert_eq!(header.semantic_dims as usize, USER_DIM_START + 8);

    let store = Horon::open(&out1).unwrap();
    // Category column stays available as metadata too.
    assert_eq!(
        store.get_meta("/g/c1").unwrap().get("category").map(String::as_str),
        Some("animal/mammal/cat/siamese")
    );
    // Semantic nearest neighbors of siamese cat are the other cats.
    let near = store
        .neighbors_semantic("/g/c1", 2, USER_DIM_START..USER_DIM_START + 8)
        .unwrap();
    assert_eq!(near.len(), 2);
    for (k, _) in &near {
        assert!(
            k == "/g/c2" || k == "/g/c3",
            "expected cat siblings as top-2 neighbors of /g/c1, got {:?}",
            near
        );
    }

    // Combined numeric --dim-cols + --label-col + custom --topon-dims.
    let out3 = dir.path().join("out3.htt");
    run_htt(&[
        "import-csv",
        csv_s,
        out3.to_str().unwrap(),
        "--path-cols",
        "group",
        "--key-col",
        "id",
        "--dim-cols",
        "score",
        "--label-col",
        "category",
        "--topon-dims",
        "6",
        "--quantized",
    ]);
    let h3 = read_header(&out3);
    assert_eq!(h3.version, 4);
    assert_eq!(h3.semantic_dims as usize, USER_DIM_START + 1 + 6);
}

#[test]
fn import_csv_domain_col_and_tag_col() {
    let dir = tempfile::tempdir().unwrap();
    let csv_path = dir.path().join("hosts.csv");
    let out_dom = dir.path().join("domains.htt");
    let out_tag = dir.path().join("tags.htt");

    std::fs::write(
        &csv_path,
        concat!(
            "env,id,host,tag\n",
            "prod,a,api.eu.example.com,backend\n",
            "prod,b,db.eu.example.com,backend\n",
            "prod,c,cache.eu.example.com,backend\n",
            "prod,d,mail.other.org,email\n",
        ),
    )
    .unwrap();

    run_htt(&[
        "import-csv",
        csv_path.to_str().unwrap(),
        out_dom.to_str().unwrap(),
        "--path-cols",
        "env",
        "--key-col",
        "id",
        "--domain-col",
        "host",
        "--quantized",
    ]);

    let store = Horon::open(&out_dom).unwrap();
    let near = store
        .neighbors_semantic("/prod/a", 2, USER_DIM_START..USER_DIM_START + 8)
        .unwrap();
    assert!(
        near.iter().all(|(k, _)| k == "/prod/b" || k == "/prod/c"),
        "expected *.eu.example.com siblings closer than mail.other.org, got {:?}",
        near
    );

    run_htt(&[
        "import-csv",
        csv_path.to_str().unwrap(),
        out_tag.to_str().unwrap(),
        "--path-cols",
        "env",
        "--key-col",
        "id",
        "--tag-col",
        "tag",
        "--topon-dims",
        "4",
        "--quantized",
    ]);
    let h_tag = read_header(&out_tag);
    assert_eq!(h_tag.semantic_dims as usize, USER_DIM_START + 4);
    let tag_store = Horon::open(&out_tag).unwrap();
    // Same tag "backend" encodes to identical coordinates (distance 0).
    let tag_near = tag_store
        .neighbors_semantic("/prod/a", 2, USER_DIM_START..USER_DIM_START + 4)
        .unwrap();
    assert_eq!(tag_near[0].1.raw(), 0);
    assert_eq!(tag_near[1].1.raw(), 0);
}

#[test]
fn import_json_label_field_string_and_array() {
    let dir = tempfile::tempdir().unwrap();
    let json_path = dir.path().join("items.json");
    let out = dir.path().join("items.htt");

    std::fs::write(
        &json_path,
        r#"{
            "cat_a": {"taxonomy": "animal/mammal/cat/siamese", "name": "Siamese"},
            "cat_b": {"taxonomy": ["animal/mammal/cat/persian"], "name": "Persian"},
            "car_a": {"taxonomy": "vehicle/land/car/sedan", "name": "Sedan"},
            "car_b": {"taxonomy": "vehicle/land/car/coupe", "name": "Coupe"}
        }"#,
    )
    .unwrap();

    run_htt(&[
        "import-json",
        json_path.to_str().unwrap(),
        out.to_str().unwrap(),
        "--label-field",
        "taxonomy",
        "--meaning-addressed",
        "--quantized",
    ]);

    let header = read_header(&out);
    assert_eq!(header.version, 4);
    assert_eq!(header.semantic_dims as usize, USER_DIM_START + 8);

    let store = Horon::open(&out).unwrap();
    let near = store
        .neighbors_semantic("/cat_a", 1, USER_DIM_START..USER_DIM_START + 8)
        .unwrap();
    assert_eq!(near[0].0, "/cat_b");
    let car_near = store
        .neighbors_semantic("/car_a", 1, USER_DIM_START..USER_DIM_START + 8)
        .unwrap();
    assert_eq!(car_near[0].0, "/car_b");
}

#[test]
fn import_sqlite_label_col_qualified_and_unqualified() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("store.sqlite");
    let out = dir.path().join("store.htt");

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE catalog(id INTEGER PRIMARY KEY, name TEXT);
         CREATE TABLE item(
             id INTEGER PRIMARY KEY,
             catalog_id INTEGER REFERENCES catalog(id),
             category TEXT
         );
         INSERT INTO catalog VALUES (1, 'main');
         INSERT INTO item VALUES
             (10, 1, 'animal/mammal/cat/siamese'),
             (11, 1, 'animal/mammal/cat/persian'),
             (12, 1, 'vehicle/land/car/sedan'),
             (13, 1, 'vehicle/land/car/coupe');",
    )
    .unwrap();
    drop(conn);

    run_htt(&[
        "import-sqlite",
        db_path.to_str().unwrap(),
        out.to_str().unwrap(),
        "--label-col",
        "item.category",
        "--meaning-addressed",
        "--quantized",
    ]);

    let header = read_header(&out);
    assert_eq!(header.version, 4);
    assert_eq!(header.semantic_dims as usize, USER_DIM_START + 8);

    let store = Horon::open(&out).unwrap();
    assert!(store.exists("/catalog/1/item/10"));
    let near = store
        .neighbors_semantic("/catalog/1/item/10", 1, USER_DIM_START..USER_DIM_START + 8)
        .unwrap();
    assert_eq!(near[0].0, "/catalog/1/item/11");

    // Unqualified `--label-col category` (no table prefix) works across tables too.
    let out_unqual = dir.path().join("store_unqual.htt");
    run_htt(&[
        "import-sqlite",
        db_path.to_str().unwrap(),
        out_unqual.to_str().unwrap(),
        "--label-col",
        "category",
        "--quantized",
    ]);
    let store2 = Horon::open(&out_unqual).unwrap();
    assert_eq!(
        store2
            .neighbors_semantic("/catalog/1/item/10", 1, USER_DIM_START..USER_DIM_START + 8)
            .unwrap()[0]
            .0,
        "/catalog/1/item/11"
    );
}

#[test]
fn import_csv_semicolon_multilabel_and_conflicting_topon_flags_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let csv_path = dir.path().join("multi.csv");
    let out = dir.path().join("multi.htt");
    std::fs::write(
        &csv_path,
        concat!(
            "g,id,labels,host\n",
            "x,1,animal/mammal/cat;pet/indoor,a.example.com\n",
            "x,2,animal/mammal/cat;pet/outdoor,b.example.com\n",
            "x,3,vehicle/land/car;transport/road,c.other.org\n",
        ),
    )
    .unwrap();

    run_htt(&[
        "import-csv",
        csv_path.to_str().unwrap(),
        out.to_str().unwrap(),
        "--path-cols",
        "g",
        "--key-col",
        "id",
        "--label-col",
        "labels",
        "--quantized",
    ]);
    let store = Horon::open(&out).unwrap();
    let near = store
        .neighbors_semantic("/x/1", 1, USER_DIM_START..USER_DIM_START + 8)
        .unwrap();
    assert_eq!(near[0].0, "/x/2");

    // Specifying conflicting --label-col and --domain-col simultaneously must fail cleanly.
    let bad_out = dir.path().join("conflict.htt");
    let status = Command::new(htt_bin())
        .args([
            "import-csv",
            csv_path.to_str().unwrap(),
            bad_out.to_str().unwrap(),
            "--path-cols",
            "g",
            "--label-col",
            "labels",
            "--domain-col",
            "host",
        ])
        .output()
        .expect("spawn htt");
    assert!(!status.status.success());
    assert!(
        String::from_utf8_lossy(&status.stderr).contains("at most one"),
        "stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}
