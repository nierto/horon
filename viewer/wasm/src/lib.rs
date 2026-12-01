//! Minimal WebAssembly bridge for the Horon browser `.htt` viewer (W3).
//!
//! Replays a `.htt` file's node topology through the real fixed-point
//! `horon_engine::Store` in WebAssembly so browser renderings use bit-exact
//! Q64.64 Sarkar Poincaré coordinates (converted to `f64` only at the final
//! JSON rendering boundary).
//!
//! ABI (zero wasm-bindgen dependency — compiles with plain `cargo build --target wasm32-unknown-unknown --release`):
//! - `alloc(len: usize) -> *mut u8`
//! - `dealloc(ptr: *mut u8, len: usize)`
//! - `embed_tree_json(ptr: *const u8, len: usize) -> u64`
//!   Returns packed `((out_ptr as u64) << 32) | (out_len as u64)` pointing to
//!   a UTF-8 JSON buffer allocated via `alloc`; caller frees with `dealloc`.

use std::alloc::{alloc as std_alloc, dealloc as std_dealloc, Layout};
use std::collections::BTreeMap;

use g_math::fixed_point::Q64_64 as FixedPoint;
use horon_engine::{Store, StoreConfig};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct EmbedRequest {
    /// Raw Q64.64 `i128` tau encoded as a decimal string (optional; defaults to 1.0).
    #[serde(default)]
    tau_raw: Option<String>,
    /// Logical nodes from the `.htt` file.
    nodes: Vec<NodeInput>,
}

#[derive(Deserialize)]
struct NodeInput {
    key: String,
    #[serde(default)]
    child_index: Option<u32>,
}

#[derive(Serialize)]
struct EmbedResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    max_depth: u32,
    /// Map of node key -> 4D Poincaré disk coordinates (display f64 boundary).
    positions: BTreeMap<String, [f64; 4]>,
    /// Keys skipped because they exceeded `max_depth()` (or failed placement).
    skipped: Vec<String>,
}

/// Allocate `len` bytes in WASM linear memory (1-byte aligned).
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::dangling_mut();
    }
    let layout = match Layout::from_size_align(len, 1) {
        Ok(l) => l,
        Err(_) => return std::ptr::null_mut(),
    };
    unsafe { std_alloc(layout) }
}

/// Free a buffer previously returned by `alloc` or `embed_tree_json`.
#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        unsafe { std_dealloc(ptr, layout) };
    }
}

fn pack_output(bytes: Vec<u8>) -> u64 {
    let len = bytes.len();
    let ptr = alloc(len);
    if ptr.is_null() {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
    }
    ((ptr as u32 as u64) << 32) | (len as u32 as u64)
}

fn embed_inner(input: &[u8]) -> EmbedResponse {
    let req: EmbedRequest = match serde_json::from_slice(input) {
        Ok(r) => r,
        Err(e) => {
            return EmbedResponse {
                ok: false,
                error: Some(format!("invalid request JSON: {}", e)),
                max_depth: 0,
                positions: BTreeMap::new(),
                skipped: Vec::new(),
            };
        }
    };

    let tau = match req.tau_raw.as_deref() {
        Some(s) => match s.parse::<i128>() {
            Ok(raw) if raw > 0 => FixedPoint::from_raw(raw),
            _ => FixedPoint::from_int(1),
        },
        None => FixedPoint::from_int(1),
    };

    let store = Store::with_config(StoreConfig::new().tau(tau));
    let max_depth = store.max_depth();

    // Replay in canonical depth order (parents before children), matching native
    // Horon::open's deterministic replay invariant.
    let mut nodes = req.nodes;
    nodes.sort_by(|a, b| {
        let da = a.key.matches('/').count();
        let db = b.key.matches('/').count();
        da.cmp(&db)
            .then_with(|| a.child_index.cmp(&b.child_index))
            .then_with(|| a.key.cmp(&b.key))
    });

    let mut skipped = Vec::new();
    for node in &nodes {
        if node.key == "/" {
            continue;
        }
        let res = match node.child_index {
            Some(ci) => store.put_positioned(&node.key, b"", ci),
            None => store.put(&node.key, b""),
        };
        if res.is_err() {
            skipped.push(node.key.clone());
        }
    }

    let mut positions = BTreeMap::new();
    // Always include root at origin for edge drawing.
    positions.insert("/".to_string(), [0.0, 0.0, 0.0, 0.0]);
    for node in &nodes {
        if let Ok(coords) = store.position(&node.key) {
            if coords.len() >= 4 {
                positions.insert(
                    node.key.clone(),
                    [
                        coords[0].to_f64(),
                        coords[1].to_f64(),
                        coords[2].to_f64(),
                        coords[3].to_f64(),
                    ],
                );
            }
        }
    }

    EmbedResponse {
        ok: true,
        error: None,
        max_depth,
        positions,
        skipped,
    }
}

/// Replay a `.htt` node tree through `horon-engine` and return exact Poincaré
/// disk coordinates as JSON.
#[no_mangle]
pub extern "C" fn embed_tree_json(ptr: *const u8, len: usize) -> u64 {
    let input = if ptr.is_null() || len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len) }
    };
    let resp = embed_inner(input);
    let json = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    pack_output(json)
}
