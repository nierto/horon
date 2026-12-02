//! Deterministic label-to-coordinate encoding via `topon` (F27 / F38).
//!
//! Available behind the optional `topon` Cargo feature (`--features topon`).
//! Converts hierarchical taxonomy labels (`"science/physics/quantum"`),
//! reverse-domain names (`"api.payments.stripe.com"`), and flat categorical
//! tags into bit-identical `Q64_64` semantic vectors in `(-1, 1)` with zero
//! floating-point arithmetic and no external ML embedding model.
//!
//! # Geometric projection
//!
//! `topon::HierarchicalHasher` produces points on the upper sheet of the
//! Lorentz hyperboloid (`x₀ = cosh r ≥ 1`, `x₀² − Σ xᵢ² = 1`). Raw hyperboloid
//! coordinates exceed TQ1.9's `±1.49987` range and unbounded Hilbert boxes, so
//! every hyperboloid point is projected stereographically into the open
//! Poincaré ball:
//!
//! ```text
//! pᵢ = xᵢ / (1 + x₀)   ∈ (-1, 1)   for i = 1..=d
//! ```
//!
//! Every component lies strictly inside `(-1, 1)` — natively compatible with
//! TQ1.9 quantization (format v4), meaning-addressed Hilbert bounds `(-1, 1)`
//! (format v3), and exact Euclidean `nearest_semantic` search.

use g_math::fixed_point::Q64_64 as FixedPoint;
use topon::{
    CoordinateConfig, DomainHash, GeometricHash, HierarchicalHasher, LabelOrder, ManifoldType,
    SpeedHasher, ToponError, WalkLimits,
};

use crate::error::{HoronError, HoronResult};
use crate::format::DIM_USER_DEFINED_START;

/// Maximum taxonomy/domain hierarchy depth supported by [`LabelEncoder`].
///
/// With `topon`'s harmonic step schedule (`1 / (d + 1)`), depth 16 stays at
/// `H₁₆ ≈ 3.38`, far inside the `radius_budget = 12` Q64.64 safety cap.
pub const MAX_LABEL_DEPTH: usize = 16;

fn map_topon_err(err: ToponError) -> HoronError {
    HoronError::InvalidOperation(format!("topon label encoding failed: {}", err))
}

/// Project a `(d + 1)`-component Lorentz hyperboloid point `[x₀, x₁, …, x_d]`
/// stereographically into the `d`-dimensional Poincaré ball: `pᵢ = xᵢ / (1 + x₀)`.
///
/// Pure Q64.64 fixed-point: 1 division + `d` multiplications, zero floats.
pub fn hyperboloid_to_poincare(coords: &[FixedPoint]) -> HoronResult<Vec<FixedPoint>> {
    if coords.len() < 2 {
        return Err(HoronError::InvalidOperation(
            "hyperboloid vector requires at least 2 components".into(),
        ));
    }
    let one = FixedPoint::from_int(1);
    let denom = one + coords[0];
    if denom <= FixedPoint::ZERO {
        return Err(HoronError::InvalidOperation(
            "degenerate hyperboloid time component".into(),
        ));
    }
    let inv = one / denom;
    let mut out = Vec::with_capacity(coords.len() - 1);
    for &c in &coords[1..] {
        out.push(c * inv);
    }
    Ok(out)
}

/// Normalize a slash-separated taxonomy label: trim whitespace, strip leading
/// and trailing `/`, collapse empty segments.
fn normalize_taxonomy_label(raw: &str) -> HoronResult<String> {
    let parts: Vec<&str> = raw
        .trim()
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(HoronError::InvalidOperation(
            "taxonomy label must contain at least one non-empty segment".into(),
        ));
    }
    Ok(parts.join("/"))
}

/// Reusable, thread-safe deterministic label encoder producing `user_dims`
/// Q64.64 coordinates in `(-1, 1)` (or `[-1, 1]` for sphere tags).
///
/// Construct once per `user_dims` and reuse — `topon` precomputes its prime
/// square-root bank at construction time.
#[derive(Clone, Debug)]
pub struct LabelEncoder {
    user_dims: usize,
    taxonomy: HierarchicalHasher<FixedPoint>,
    domain: HierarchicalHasher<FixedPoint>,
    tag: SpeedHasher<FixedPoint>,
}

impl LabelEncoder {
    /// Create a new encoder targeting `user_dims` output dimensions (`>= 1`).
    pub fn new(user_dims: usize) -> HoronResult<Self> {
        if user_dims == 0 {
            return Err(HoronError::Config(
                "LabelEncoder requires user_dims >= 1 (configure semantic_dims > 16)".into(),
            ));
        }
        let limits = WalkLimits {
            max_depth: MAX_LABEL_DEPTH,
            radius_budget: FixedPoint::from_int(12),
        };
        let hyp_cfg = CoordinateConfig::new(user_dims, ManifoldType::Hyperbolic)
            .map_err(map_topon_err)?;
        let taxonomy = HierarchicalHasher::<FixedPoint>::with_options(
            hyp_cfg.clone(),
            b'/',
            LabelOrder::RootFirst,
            limits,
        )
        .map_err(map_topon_err)?;
        let domain = HierarchicalHasher::<FixedPoint>::with_options(
            hyp_cfg,
            b'.',
            LabelOrder::RootLast,
            limits,
        )
        .map_err(map_topon_err)?;

        // Sphere S^(d-1) outputs `d` components in [-1, 1]. For d == 1 we use
        // S^1 (2 components) and take the first component.
        let sphere_dim = (user_dims - 1).max(1);
        let tag_cfg = CoordinateConfig::new(sphere_dim, ManifoldType::Sphere)
            .map_err(map_topon_err)?;
        let tag = SpeedHasher::<FixedPoint>::new(tag_cfg).map_err(map_topon_err)?;

        Ok(Self {
            user_dims,
            taxonomy,
            domain,
            tag,
        })
    }

    /// Number of user semantic dimensions produced by this encoder.
    pub fn user_dims(&self) -> usize {
        self.user_dims
    }

    /// Encode a single slash-separated taxonomy path (e.g. `"science/physics/quantum"`)
    /// into `user_dims` Poincaré-ball coordinates in `(-1, 1)`.
    pub fn encode_taxonomy(&self, label: &str) -> HoronResult<Vec<FixedPoint>> {
        let norm = normalize_taxonomy_label(label)?;
        let hyp = self.taxonomy.hash(norm.as_bytes()).map_err(map_topon_err)?;
        hyperboloid_to_poincare(hyp.as_slice())
    }

    /// Encode one or more taxonomy labels into `user_dims` coordinates in `(-1, 1)`.
    ///
    /// - Single label: exact Poincaré projection of `encode_taxonomy(label)`.
    /// - Multiple labels: exact Q64.64 arithmetic mean (centroid) of their
    ///   Poincaré vectors — by convexity of the open unit ball, the centroid
    ///   stays strictly inside `(-1, 1)` and preserves family proximity.
    pub fn encode_labels(&self, labels: &[&str]) -> HoronResult<Vec<FixedPoint>> {
        if labels.is_empty() {
            return Err(HoronError::InvalidOperation(
                "at least one label is required".into(),
            ));
        }
        if labels.len() == 1 {
            return self.encode_taxonomy(labels[0]);
        }
        let mut sum = vec![FixedPoint::ZERO; self.user_dims];
        for &label in labels {
            let v = self.encode_taxonomy(label)?;
            for (acc, x) in sum.iter_mut().zip(v.iter()) {
                *acc = *acc + *x;
            }
        }
        let inv_n = FixedPoint::from_int(1) / FixedPoint::from_int(labels.len() as i32);
        for acc in &mut sum {
            *acc = *acc * inv_n;
        }
        Ok(sum)
    }

    /// Encode a dot-separated domain name (e.g. `"api.payments.stripe.com"`)
    /// root-last into `user_dims` Poincaré-ball coordinates in `(-1, 1)`.
    pub fn encode_domain(&self, domain: &str) -> HoronResult<Vec<FixedPoint>> {
        let hyp = self.domain.hash_domain(domain).map_err(map_topon_err)?;
        hyperboloid_to_poincare(hyp.as_slice())
    }

    /// Encode a flat categorical tag or arbitrary string into `user_dims`
    /// unit-sphere coordinates in `[-1, 1]` via `topon::SpeedHasher`.
    pub fn encode_tag(&self, tag: &str) -> HoronResult<Vec<FixedPoint>> {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            return Err(HoronError::InvalidOperation(
                "tag must not be empty".into(),
            ));
        }
        let sphere = self.tag.hash(trimmed.as_bytes()).map_err(map_topon_err)?;
        Ok(sphere.as_slice()[..self.user_dims].to_vec())
    }

    /// Encode `user_values` into a full raw semantic byte buffer of length
    /// `(16 + user_dims) * 16`, preserving `existing_reserved` (dims `0..16`,
    /// e.g. GACL access bands) if provided.
    pub fn pack_semantic_bytes(
        &self,
        user_values: &[FixedPoint],
        existing_reserved: Option<&[u8]>,
    ) -> HoronResult<Vec<u8>> {
        if user_values.len() != self.user_dims {
            return Err(HoronError::InvalidOperation(format!(
                "expected {} user dims, got {}",
                self.user_dims,
                user_values.len()
            )));
        }
        let total_dims = DIM_USER_DEFINED_START + self.user_dims;
        let mut buf = vec![0u8; total_dims * 16];
        if let Some(prev) = existing_reserved {
            let copy_len = prev.len().min(DIM_USER_DEFINED_START * 16);
            buf[..copy_len].copy_from_slice(&prev[..copy_len]);
        }
        for (i, &val) in user_values.iter().enumerate() {
            let off = (DIM_USER_DEFINED_START + i) * 16;
            buf[off..off + 16].copy_from_slice(&val.raw().to_le_bytes());
        }
        Ok(buf)
    }
}
