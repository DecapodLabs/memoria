//! Canonical Möbius ribbon identity generator for Memoria.
//!
//! Single pure-Rust source of truth (`#![forbid(unsafe_code)]`, zero extra crates) for:
//! - High-resolution transparent animated SVG (`memoria mascot svg`)
//! - High-resolution transparent animated GIF89a (`memoria mascot gif`)
//! - Interactive website renderer (`memoria mascot html`)
//! - Machine-readable parametric geometry & spectral palette (`memoria mascot geometry`)
//!
//! Preserves the original parametric Möbius geometry (`fbc2f86:docs/memoria.svg`) and
//! iridescent spectral palette (`906e192:assets/memoria.gif`), upgrades tessellation
//! (96x9 = 864 datagram tiles) and resolution (880x440), retains full transparency,
//! and incorporates the geometric Orbit `MEMORIA` wordmark.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{f64::consts::PI, fmt::Write as _, fs, path::Path};

type Result<T> = std::result::Result<T, String>;

/// Canonical parameters for the Memoria Möbius ribbon identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MascotSpec {
    pub width: u32,
    pub height: u32,
    pub u_segments: usize,
    pub v_bands: usize,
    pub frames: usize,
    pub delay_cs: u16,
    pub major_radius: f64,
    pub half_width: f64,
    pub tile_inset: f64,
    pub tilt_x: f64,
    pub tilt_z: f64,
    pub camera_dist: f64,
    pub ribbon_center_y: f64,
    pub ribbon_scale: f64,
    pub wordmark: String,
    pub wordmark_font: String,
}

impl Default for MascotSpec {
    fn default() -> Self {
        Self {
            width: 880,
            height: 440,
            u_segments: 96,
            v_bands: 9,
            frames: 72,
            delay_cs: 4, // 25 fps, 2.88s seamless loop
            major_radius: 1.0,
            half_width: 0.37,
            tile_inset: 0.035,
            tilt_x: 0.90,
            tilt_z: -0.15,
            camera_dist: 3.65,
            ribbon_center_y: 175.0,
            ribbon_scale: 660.0,
            wordmark: "Memoria".into(),
            wordmark_font: "Orbit".into(),
        }
    }
}

/// Preserved luminous spectral palette stops sampled from `906e192:assets/memoria.gif`.
pub const SPECTRAL_STOPS: &[(f64, [u8; 3])] = &[
    (0.00, [96, 118, 192]),  // Slate Indigo
    (0.16, [138, 114, 232]), // Electric Violet
    (0.32, [208, 126, 196]), // Orchid Magenta
    (0.47, [246, 178, 144]), // Warm Coral Peach
    (0.60, [56, 128, 174]),  // Deep Cerulean
    (0.76, [98, 236, 212]),  // Luminous Mint Aqua
    (0.90, [166, 200, 252]), // Ice Periwinkle
    (1.00, [96, 118, 192]),  // Wrap seamlessly
];

pub const GROUT_RGB: [u8; 3] = [66, 78, 106]; // Soft slate hairline grout for crisp tile separation
pub const WORDMARK_RGB: [u8; 3] = [126, 138, 166]; // Balanced for GitHub light & dark themes
pub const WORDMARK_ACCENT_RGB: [u8; 3] = [94, 228, 204]; // Luminous Mint Aqua accent

#[derive(Clone, Copy, Debug)]
struct Vec3 {
    x: f64,
    y: f64,
    z: f64,
}

impl Vec3 {
    fn sub(self, o: Self) -> Self {
        Self {
            x: self.x - o.x,
            y: self.y - o.y,
            z: self.z - o.z,
        }
    }
    fn cross(self, o: Self) -> Self {
        Self {
            x: self.y * o.z - self.z * o.y,
            y: self.z * o.x - self.x * o.z,
            z: self.x * o.y - self.y * o.x,
        }
    }
    fn dot(self, o: Self) -> f64 {
        self.x * o.x + self.y * o.y + self.z * o.z
    }
    fn norm(self) -> Self {
        let len = (self.x * self.x + self.y * self.y + self.z * self.z).sqrt();
        if len > 1e-12 {
            Self {
                x: self.x / len,
                y: self.y / len,
                z: self.z / len,
            }
        } else {
            Self {
                x: 0.0,
                y: 0.0,
                z: 1.0,
            }
        }
    }
}

#[derive(Clone, Debug)]
struct Quad2D {
    pts: [(f64, f64); 4],
    depth: f64,
    rgb: [u8; 3],
    u_idx: usize,
    v_idx: usize,
}

/// Evaluate a point on the parametric Möbius strip `(u in [0, 2*PI], v in [-w, w])`.
fn mobius_point(spec: &MascotSpec, u: f64, v: f64) -> Vec3 {
    let half_u = u * 0.5;
    let r = spec.major_radius + v * half_u.cos();
    Vec3 {
        x: r * u.cos(),
        y: r * u.sin(),
        z: v * half_u.sin(),
    }
}

/// Apply seamless 3D rotation for animation `phase in [0, 1)`.
fn rotate_point(spec: &MascotSpec, p: Vec3, phase: f64) -> Vec3 {
    // Rotate around Z (ribbon spin) + gentle breathing tilt + fixed camera tilt.
    let spin = phase * 2.0 * PI;
    let (cs, ss) = (spin.cos(), spin.sin());
    let x1 = p.x * cs - p.y * ss;
    let y1 = p.x * ss + p.y * cs;
    let z1 = p.z;

    let tx = spec.tilt_x + 0.08 * (phase * 2.0 * PI).sin();
    let (cx, sx) = (tx.cos(), tx.sin());
    let y2 = y1 * cx - z1 * sx;
    let z2 = y1 * sx + z1 * cx;

    let (cz, sz) = (spec.tilt_z.cos(), spec.tilt_z.sin());
    Vec3 {
        x: x1 * cz - y2 * sz,
        y: x1 * sz + y2 * cz,
        z: z2,
    }
}

fn project_point(spec: &MascotSpec, p: Vec3) -> (f64, f64) {
    let denom = (spec.camera_dist - p.z).max(0.5);
    let sx = (spec.width as f64) * 0.5 + (p.x * spec.ribbon_scale) / denom;
    let sy = spec.ribbon_center_y - (p.y * spec.ribbon_scale) / denom;
    (sx, sy)
}

/// Sample the periodic spectral palette at `t in [0, 1)`.
pub fn sample_spectral(t: f64) -> [u8; 3] {
    let t = t.rem_euclid(1.0);
    for w in SPECTRAL_STOPS.windows(2) {
        let (t0, c0) = w[0];
        let (t1, c1) = w[1];
        if t >= t0 && t <= t1 {
            let f = if (t1 - t0).abs() < 1e-12 {
                0.0
            } else {
                (t - t0) / (t1 - t0)
            };
            // Smoothstep interpolation for silky spectral transitions
            let s = f * f * (3.0 - 2.0 * f);
            return [
                (c0[0] as f64 + (c1[0] as f64 - c0[0] as f64) * s).round() as u8,
                (c0[1] as f64 + (c1[1] as f64 - c0[1] as f64) * s).round() as u8,
                (c0[2] as f64 + (c1[2] as f64 - c0[2] as f64) * s).round() as u8,
            ];
        }
    }
    SPECTRAL_STOPS[0].1
}

fn build_frame_quads(spec: &MascotSpec, phase: f64) -> Vec<Quad2D> {
    let light_dir = Vec3 {
        x: -0.35,
        y: 0.55,
        z: 0.76,
    }
    .norm();
    let mut quads = Vec::with_capacity(spec.u_segments * spec.v_bands);

    let du = (2.0 * PI) / (spec.u_segments as f64);
    let dv = (2.0 * spec.half_width) / (spec.v_bands as f64);
    let inset_u = du * spec.tile_inset;
    let inset_v = dv * spec.tile_inset;

    for ui in 0..spec.u_segments {
        let u0 = (ui as f64) * du + inset_u;
        let u1 = ((ui + 1) as f64) * du - inset_u;
        let u_mid = ((ui as f64) + 0.5) / (spec.u_segments as f64);

        for vi in 0..spec.v_bands {
            let v0 = -spec.half_width + (vi as f64) * dv + inset_v;
            let v1 = -spec.half_width + ((vi + 1) as f64) * dv - inset_v;
            let v_norm = ((vi as f64) + 0.5) / (spec.v_bands as f64);

            let p00 = rotate_point(spec, mobius_point(spec, u0, v0), phase);
            let p10 = rotate_point(spec, mobius_point(spec, u1, v0), phase);
            let p11 = rotate_point(spec, mobius_point(spec, u1, v1), phase);
            let p01 = rotate_point(spec, mobius_point(spec, u0, v1), phase);

            let normal = p10.sub(p00).cross(p01.sub(p00)).norm();
            let ndotl = normal.dot(light_dir).abs();
            // Luminous two-sided Lambertian shading preserving vibrant spectral tones
            let shade = 0.78 + 0.28 * ndotl;

            // Spectral wave traveling around the Möbius strip + slight transverse shift
            let wave_t = (u_mid + 0.14 * (v_norm - 0.5) - phase).rem_euclid(1.0);
            let base = sample_spectral(wave_t);

            // Center datagram lane luminous pulse
            let center_band = spec.v_bands / 2;
            let pulse = if vi == center_band {
                let d = ((u_mid - phase).rem_euclid(1.0)).min((phase - u_mid).rem_euclid(1.0));
                if d < 0.08 {
                    let k = 1.0 - d / 0.08;
                    k * k * 0.38
                } else {
                    0.0
                }
            } else {
                0.0
            };

            let rgb = [
                ((base[0] as f64) * shade + (255.0 - base[0] as f64) * pulse)
                    .clamp(0.0, 255.0)
                    .round() as u8,
                ((base[1] as f64) * shade + (255.0 - base[1] as f64) * pulse)
                    .clamp(0.0, 255.0)
                    .round() as u8,
                ((base[2] as f64) * shade + (255.0 - base[2] as f64) * pulse)
                    .clamp(0.0, 255.0)
                    .round() as u8,
            ];

            let depth = (p00.z + p10.z + p11.z + p01.z) * 0.25;
            let pts = [
                project_point(spec, p00),
                project_point(spec, p10),
                project_point(spec, p11),
                project_point(spec, p01),
            ];
            quads.push(Quad2D {
                pts,
                depth,
                rgb,
                u_idx: ui,
                v_idx: vi,
            });
        }
    }

    // Painter's algorithm: back-to-front by average Z depth.
    quads.sort_by(|a, b| a.depth.total_cmp(&b.depth));
    quads
}

/// Geometric Orbit-style rounded monoline stroke polylines for `Memoria` in normalized `[0..1, 0..1]` cell coordinates.
fn orbit_glyph_strokes(ch: char) -> &'static [&'static [(f64, f64)]] {
    match ch {
        'M' => &[&[
            (0.06, 0.94),
            (0.14, 0.14),
            (0.24, 0.08),
            (0.50, 0.58),
            (0.76, 0.08),
            (0.86, 0.14),
            (0.94, 0.94),
        ]],
        'e' | 'E' => &[&[
            (0.16, 0.62),
            (0.88, 0.62),
            (0.88, 0.46),
            (0.74, 0.34),
            (0.28, 0.34),
            (0.14, 0.48),
            (0.14, 0.78),
            (0.28, 0.94),
            (0.84, 0.94),
        ]],
        'm' => &[
            &[
                (0.06, 0.94),
                (0.06, 0.42),
                (0.16, 0.34),
                (0.38, 0.34),
                (0.48, 0.44),
                (0.48, 0.94),
            ],
            &[
                (0.48, 0.44),
                (0.58, 0.34),
                (0.82, 0.34),
                (0.92, 0.44),
                (0.92, 0.94),
            ],
        ],
        'o' | 'O' => &[&[
            (0.28, 0.34),
            (0.72, 0.34),
            (0.88, 0.48),
            (0.88, 0.78),
            (0.72, 0.94),
            (0.28, 0.94),
            (0.12, 0.78),
            (0.12, 0.48),
            (0.28, 0.34),
        ]],
        'r' | 'R' => &[&[(0.20, 0.94), (0.20, 0.48), (0.36, 0.34), (0.82, 0.34)]],
        'i' | 'I' => &[
            &[(0.50, 0.38), (0.50, 0.94)],
            &[
                (0.50, 0.14),
                (0.58, 0.22),
                (0.50, 0.30),
                (0.42, 0.22),
                (0.50, 0.14),
            ],
        ],
        'a' | 'A' => &[
            &[(0.20, 0.36), (0.72, 0.36), (0.86, 0.48), (0.86, 0.94)],
            &[
                (0.86, 0.62),
                (0.28, 0.62),
                (0.14, 0.74),
                (0.14, 0.82),
                (0.28, 0.94),
                (0.86, 0.94),
            ],
        ],
        _ => &[],
    }
}

/// Compute screen-space polylines for the centered Orbit `Memoria` wordmark.
fn wordmark_polylines(spec: &MascotSpec) -> Vec<Vec<(f64, f64)>> {
    let chars: Vec<char> = spec.wordmark.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    let glyph_w = (spec.width as f64) * 0.044;
    let glyph_h = glyph_w * 1.16;
    let gap = glyph_w * 0.28;
    let total_w = (chars.len() as f64) * glyph_w + ((chars.len() - 1) as f64) * gap;
    let start_x = ((spec.width as f64) - total_w) * 0.5;
    let start_y = (spec.height as f64) - glyph_h - 24.0;

    let mut lines = Vec::new();
    for (idx, ch) in chars.iter().enumerate() {
        let ox = start_x + (idx as f64) * (glyph_w + gap);
        for stroke in orbit_glyph_strokes(*ch) {
            let poly: Vec<(f64, f64)> = stroke
                .iter()
                .map(|&(nx, ny)| (ox + nx * glyph_w, start_y + ny * glyph_h))
                .collect();
            lines.push(poly);
        }
    }
    lines
}

/// Render high-resolution transparent animated SVG with spectral palette and Orbit wordmark.
pub fn render_svg(spec: &MascotSpec) -> String {
    let quads = build_frame_quads(spec, 0.0);
    let mut svg = String::with_capacity(quads.len() * 140 + 4096);
    let _ = writeln!(
        svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {} {}\" width=\"{}\" height=\"{}\" role=\"img\" aria-labelledby=\"title desc\">",
        spec.width, spec.height, spec.width, spec.height
    );
    let _ = writeln!(
        svg,
        "<title id=\"title\">Memoria</title><desc id=\"desc\">Canonical high-resolution transparent Möbius datagram ribbon ({}x{} tessellation) with spectral palette and Orbit wordmark.</desc>",
        spec.u_segments, spec.v_bands
    );
    let _ = writeln!(
        svg,
        "<defs><linearGradient id=\"wm-grad\" x1=\"0%\" y1=\"0%\" x2=\"100%\" y2=\"0%\"><stop offset=\"0%\" stop-color=\"#7c66d8\"/><stop offset=\"50%\" stop-color=\"#8a96ae\"/><stop offset=\"100%\" stop-color=\"#5ee4cc\"/></linearGradient></defs>"
    );

    let center_band = spec.v_bands / 2;
    let dur_s = 4.8_f64;

    let _ = writeln!(svg, "<g id=\"mobius-ribbon\">");
    for q in &quads {
        let pts = format!(
            "{:.1},{:.1} {:.1},{:.1} {:.1},{:.1} {:.1},{:.1}",
            q.pts[0].0,
            q.pts[0].1,
            q.pts[1].0,
            q.pts[1].1,
            q.pts[2].0,
            q.pts[2].1,
            q.pts[3].0,
            q.pts[3].1
        );
        let _ = write!(
            svg,
            "<polygon points=\"{pts}\" fill=\"rgb({},{},{})\" stroke=\"#424e6a\" stroke-width=\"0.55\" stroke-linejoin=\"round\"/>",
            q.rgb[0], q.rgb[1], q.rgb[2]
        );
        if q.v_idx == center_band {
            let begin = -dur_s * (q.u_idx as f64) / (spec.u_segments as f64);
            let _ = write!(
                svg,
                "<polygon points=\"{pts}\" fill=\"#5ee4cc\" opacity=\"0.02\"><animate attributeName=\"opacity\" values=\"0.02;0.85;0.02;0.02\" keyTimes=\"0;0.05;0.14;1\" dur=\"{dur_s:.1}s\" begin=\"{begin:.3}s\" repeatCount=\"indefinite\"/></polygon>"
            );
        }
        svg.push('\n');
    }
    let _ = writeln!(svg, "</g>");

    // Crisp vector Orbit-style MEMORIA wordmark (renders identically everywhere, transparent bg).
    let _ = writeln!(
        svg,
        "<g id=\"orbit-wordmark\" fill=\"none\" stroke=\"url(#wm-grad)\" stroke-width=\"4.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-label=\"{}\">",
        spec.wordmark
    );
    for poly in wordmark_polylines(spec) {
        let mut d = String::new();
        for (i, (x, y)) in poly.iter().enumerate() {
            if i == 0 {
                let _ = write!(d, "M{x:.1},{y:.1}");
            } else {
                let _ = write!(d, " L{x:.1},{y:.1}");
            }
        }
        let _ = writeln!(svg, "  <path d=\"{d}\"/>");
    }
    let _ = writeln!(svg, "</g>");
    let _ = writeln!(svg, "</svg>");
    svg
}

/// Build a dedicated 256-entry GIF palette (index 0 = transparent, 1..=255 = spectral + shading + grout + wordmark).
fn build_gif_palette() -> Vec<[u8; 3]> {
    let mut pal = Vec::with_capacity(256);
    pal.push([0, 0, 0]); // 0: transparent
    pal.push(GROUT_RGB); // 1: dark grout
    pal.push(WORDMARK_RGB); // 2: Orbit wordmark primary
    pal.push(WORDMARK_ACCENT_RGB); // 3: Orbit wordmark accent
    pal.push([124, 102, 216]); // 4: Orbit wordmark violet start

    // 48 spectral hues x 5 brightness levels = 240 colors (indices 5..245)
    let shades = [0.56, 0.70, 0.84, 0.96, 1.12];
    for hi in 0..48 {
        let base = sample_spectral((hi as f64) / 48.0);
        for &sh in &shades {
            let r = ((base[0] as f64) * sh).clamp(0.0, 255.0).round() as u8;
            let g = ((base[1] as f64) * sh).clamp(0.0, 255.0).round() as u8;
            let b = ((base[2] as f64) * sh).clamp(0.0, 255.0).round() as u8;
            pal.push([r, g, b]);
        }
    }
    // Fill remaining 11 entries with luminous aqua-white highlight ramp
    for i in 0..11 {
        let f = (i as f64) / 10.0;
        let r = (94.0 + (245.0 - 94.0) * f).round() as u8;
        let g = (228.0 + (252.0 - 228.0) * f).round() as u8;
        let b = (204.0 + (255.0 - 204.0) * f).round() as u8;
        pal.push([r, g, b]);
    }
    debug_assert_eq!(pal.len(), 256);
    pal
}

fn nearest_palette_index(pal: &[[u8; 3]], rgb: [u8; 3]) -> u8 {
    let mut best_idx = 1u8;
    let mut best_dist = u32::MAX;
    for (idx, c) in pal.iter().enumerate().skip(1) {
        let dr = (c[0] as i32) - (rgb[0] as i32);
        let dg = (c[1] as i32) - (rgb[1] as i32);
        let db = (c[2] as i32) - (rgb[2] as i32);
        let dist = (dr * dr + dg * dg + db * db) as u32;
        if dist < best_dist {
            best_dist = dist;
            best_idx = idx as u8;
            if dist == 0 {
                break;
            }
        }
    }
    best_idx
}

fn rasterize_quad(buf: &mut [u8], w: usize, h: usize, pts: [(f64, f64); 4], fill: u8, border: u8) {
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for &(_, y) in &pts {
        if y < min_y {
            min_y = y;
        }
        if y > max_y {
            max_y = y;
        }
    }
    let y0 = (min_y.floor() as isize).clamp(0, (h as isize) - 1) as usize;
    let y1 = (max_y.ceil() as isize).clamp(0, (h as isize) - 1) as usize;

    let mut xs = [0.0f64; 8];
    for y in y0..=y1 {
        let py = (y as f64) + 0.5;
        let mut n = 0usize;
        for i in 0..4 {
            let (ax, ay) = pts[i];
            let (bx, by) = pts[(i + 1) % 4];
            if (ay <= py && by > py) || (by <= py && ay > py) {
                let t = (py - ay) / (by - ay);
                if n < xs.len() {
                    xs[n] = ax + t * (bx - ax);
                    n += 1;
                }
            }
        }
        if n < 2 {
            continue;
        }
        xs[..n].sort_by(|a, b| a.total_cmp(b));
        let mut k = 0;
        while k + 1 < n {
            let x0 = (xs[k].ceil() as isize).clamp(0, (w as isize) - 1) as usize;
            let x1 = (xs[k + 1].floor() as isize).clamp(0, (w as isize) - 1) as usize;
            if x0 <= x1 {
                let row = y * w;
                for x in x0..=x1 {
                    buf[row + x] = fill;
                }
            }
            k += 2;
        }
    }

    // Crisp 1px hairline grout outline along the 4 edges.
    for i in 0..4 {
        draw_line_1px(buf, w, h, pts[i], pts[(i + 1) % 4], border);
    }
}

fn draw_line_1px(buf: &mut [u8], w: usize, h: usize, a: (f64, f64), b: (f64, f64), color: u8) {
    let dx = b.0 - a.0;
    let dy = b.1 - a.1;
    let steps = dx.abs().max(dy.abs()).ceil().max(1.0) as usize;
    for s in 0..=steps {
        let t = (s as f64) / (steps as f64);
        let px = (a.0 + dx * t).round() as isize;
        let py = (a.1 + dy * t).round() as isize;
        if px >= 0 && px < w as isize && py >= 0 && py < h as isize {
            buf[(py as usize) * w + (px as usize)] = color;
        }
    }
}

fn draw_line(
    buf: &mut [u8],
    w: usize,
    h: usize,
    a: (f64, f64),
    b: (f64, f64),
    color: u8,
    radius: f64,
) {
    let dx = b.0 - a.0;
    let dy = b.1 - a.1;
    let steps = dx.abs().max(dy.abs()).ceil().max(1.0) as usize;
    let r_i = radius.ceil() as isize;
    let r2 = radius * radius;
    for s in 0..=steps {
        let t = (s as f64) / (steps as f64);
        let cx = a.0 + dx * t;
        let cy = a.1 + dy * t;
        let ix = cx.round() as isize;
        let iy = cy.round() as isize;
        for oy in -r_i..=r_i {
            let py = iy + oy;
            if py < 0 || py >= h as isize {
                continue;
            }
            for ox in -r_i..=r_i {
                let px = ix + ox;
                if px < 0 || px >= w as isize {
                    continue;
                }
                let fx = (px as f64) - cx;
                let fy = (py as f64) - cy;
                if fx * fx + fy * fy <= r2.max(0.55) {
                    buf[(py as usize) * w + (px as usize)] = color;
                }
            }
        }
    }
}

/// Pure-Rust GIF LZW encoder (8-bit minimum code size -> 9..12-bit variable codes).
fn lzw_encode_gif(indices: &[u8]) -> Vec<u8> {
    const MIN_CODE_SIZE: u8 = 8;
    const CLEAR_CODE: u16 = 256;
    const EOI_CODE: u16 = 257;
    const MAX_TABLE: usize = 4096;

    let mut out = Vec::with_capacity(indices.len() / 2 + 64);
    out.push(MIN_CODE_SIZE);

    let mut subblock = Vec::with_capacity(255);
    let mut bit_buf: u32 = 0;
    let mut bit_count: u8 = 0;

    let emit_code = |code: u16,
                     code_size: u8,
                     bit_buf: &mut u32,
                     bit_count: &mut u8,
                     subblock: &mut Vec<u8>,
                     out: &mut Vec<u8>| {
        *bit_buf |= (code as u32) << *bit_count;
        *bit_count += code_size;
        while *bit_count >= 8 {
            subblock.push((*bit_buf & 0xff) as u8);
            *bit_buf >>= 8;
            *bit_count -= 8;
            if subblock.len() == 255 {
                out.push(255);
                out.extend_from_slice(subblock);
                subblock.clear();
            }
        }
    };

    // Flat open-addressed hash table for `(prefix: u16, suffix: u8) -> code: u16`.
    const HASH_SIZE: usize = 8192;
    let mut keys = vec![u32::MAX; HASH_SIZE];
    let mut vals = vec![0u16; HASH_SIZE];

    let mut next_code: u16 = 258;
    let mut code_size: u8 = 9;
    emit_code(
        CLEAR_CODE,
        code_size,
        &mut bit_buf,
        &mut bit_count,
        &mut subblock,
        &mut out,
    );

    if let Some((&first, rest)) = indices.split_first() {
        let mut prefix = first as u16;
        for &byte in rest {
            let key = ((prefix as u32) << 8) | (byte as u32);
            let mut slot = ((key.wrapping_mul(2654435761)) >> 19) as usize & (HASH_SIZE - 1);
            let mut found = None;
            loop {
                let k = keys[slot];
                if k == key {
                    found = Some(vals[slot]);
                    break;
                }
                if k == u32::MAX {
                    break;
                }
                slot = (slot + 1) & (HASH_SIZE - 1);
            }
            if let Some(c) = found {
                prefix = c;
            } else {
                emit_code(
                    prefix,
                    code_size,
                    &mut bit_buf,
                    &mut bit_count,
                    &mut subblock,
                    &mut out,
                );
                if (next_code as usize) < MAX_TABLE {
                    keys[slot] = key;
                    vals[slot] = next_code;
                    next_code += 1;
                    if next_code > (1u16 << code_size) && code_size < 12 {
                        code_size += 1;
                    }
                } else {
                    emit_code(
                        CLEAR_CODE,
                        code_size,
                        &mut bit_buf,
                        &mut bit_count,
                        &mut subblock,
                        &mut out,
                    );
                    keys.fill(u32::MAX);
                    next_code = 258;
                    code_size = 9;
                }
                prefix = byte as u16;
            }
        }
        emit_code(
            prefix,
            code_size,
            &mut bit_buf,
            &mut bit_count,
            &mut subblock,
            &mut out,
        );
    }

    emit_code(
        EOI_CODE,
        code_size,
        &mut bit_buf,
        &mut bit_count,
        &mut subblock,
        &mut out,
    );
    if bit_count > 0 {
        subblock.push((bit_buf & 0xff) as u8);
    }
    if !subblock.is_empty() {
        out.push(subblock.len() as u8);
        out.extend_from_slice(&subblock);
    }
    out.push(0); // block terminator
    out
}

/// Render high-resolution transparent animated GIF89a in pure Rust.
pub fn render_gif(spec: &MascotSpec) -> Vec<u8> {
    let w = spec.width as usize;
    let h = spec.height as usize;
    let pal = build_gif_palette();
    let wm_lines = wordmark_polylines(spec);

    let mut gif = Vec::with_capacity(spec.frames * 12_000 + 2048);
    // Header: GIF89a
    gif.extend_from_slice(b"GIF89a");
    // Logical Screen Descriptor
    gif.extend_from_slice(&(spec.width as u16).to_le_bytes());
    gif.extend_from_slice(&(spec.height as u16).to_le_bytes());
    gif.push(0b1111_0111); // GCT flag=1, color res=7, sort=0, size=7 (256 colors)
    gif.push(0); // background color index = 0 (transparent)
    gif.push(0); // pixel aspect ratio

    // Global Color Table (256 * 3 bytes)
    for c in &pal {
        gif.extend_from_slice(c);
    }

    // NETSCAPE2.0 Application Extension (infinite loop)
    gif.extend_from_slice(&[
        0x21, 0xFF, 0x0B, b'N', b'E', b'T', b'S', b'C', b'A', b'P', b'E', b'2', b'.', b'0', 0x03,
        0x01, 0x00, 0x00, 0x00,
    ]);

    let mut frame_buf = vec![0u8; w * h];
    let n_frames = spec.frames.max(1);
    for fi in 0..n_frames {
        frame_buf.fill(0);
        let phase = (fi as f64) / (n_frames as f64);
        let quads = build_frame_quads(spec, phase);
        for q in &quads {
            let fill = nearest_palette_index(&pal, q.rgb);
            rasterize_quad(&mut frame_buf, w, h, q.pts, fill, 1);
        }
        // Rasterize Orbit Memoria wordmark with bold rounded strokes and subtle spectral accent
        for (li, poly) in wm_lines.iter().enumerate() {
            let color = if li == 0 {
                4
            } else if li + 1 == wm_lines.len() || li == 6 {
                3
            } else {
                2
            };
            for seg in poly.windows(2) {
                draw_line(&mut frame_buf, w, h, seg[0], seg[1], color, 2.2);
            }
        }

        // Graphic Control Extension: disposal=2 (restore to transparent), transparent index=0
        gif.extend_from_slice(&[0x21, 0xF9, 0x04, 0b0000_1001]);
        gif.extend_from_slice(&spec.delay_cs.to_le_bytes());
        gif.push(0); // transparent color index
        gif.push(0); // block terminator

        // Image Descriptor
        gif.push(0x2C);
        gif.extend_from_slice(&0u16.to_le_bytes());
        gif.extend_from_slice(&0u16.to_le_bytes());
        gif.extend_from_slice(&(spec.width as u16).to_le_bytes());
        gif.extend_from_slice(&(spec.height as u16).to_le_bytes());
        gif.push(0); // no local color table, non-interlaced

        let lzw = lzw_encode_gif(&frame_buf);
        gif.extend_from_slice(&lzw);
    }

    gif.push(0x3B); // GIF Trailer
    gif
}

/// Render self-contained interactive website HTML5 Canvas showcase sharing the exact canonical spec & spectral palette.
pub fn render_interactive_html(spec: &MascotSpec) -> String {
    let stops_json: Vec<Value> = SPECTRAL_STOPS
        .iter()
        .map(|(t, c)| json!([t, c[0], c[1], c[2]]))
        .collect();
    let spec_json = serde_json::to_string(spec).unwrap_or_else(|_| "{}".into());
    let stops_str = serde_json::to_string(&stops_json).unwrap_or_else(|_| "[]".into());

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Memoria — Canonical Möbius Datagram Ribbon</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Orbit&display=swap" rel="stylesheet">
  <style>
    :root {{ --bg: transparent; --fg: #8a96ae; --panel: rgba(21,25,35,0.78); --border: rgba(152,188,246,0.22); }}
    body.dark {{ --bg: #0d1117; --fg: #e2e8f0; }}
    body.light {{ --bg: #ffffff; --fg: #1e293b; --panel: rgba(248,250,252,0.88); --border: rgba(30,41,59,0.16); }}
    * {{ box-sizing: border-box; }}
    html, body {{ margin: 0; padding: 0; width: 100%; height: 100%; background: var(--bg); color: var(--fg); font-family: 'Orbit', ui-sans-serif, system-ui, sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; overflow: hidden; }}
    .stage {{ position: relative; display: flex; flex-direction: column; align-items: center; user-select: none; }}
    canvas {{ cursor: grab; max-width: 96vw; height: auto; }}
    canvas:active {{ cursor: grabbing; }}
    .wordmark {{ font-family: 'Orbit', ui-sans-serif, system-ui, sans-serif; font-size: clamp(1.6rem, 3.6vw, 2.6rem); letter-spacing: 0.42em; padding-left: 0.42em; margin-top: -0.6rem; background: linear-gradient(90deg, #7c66d8, #8a96ae, #5ee4cc); -webkit-background-clip: text; background-clip: text; color: transparent; }}
    .controls {{ margin-top: 1.25rem; display: flex; gap: 0.75rem; align-items: center; flex-wrap: wrap; padding: 0.55rem 0.9rem; border-radius: 999px; background: var(--panel); border: 1px solid var(--border); font-size: 0.78rem; }}
    .controls button {{ background: transparent; color: inherit; border: 1px solid var(--border); border-radius: 999px; padding: 0.25rem 0.7rem; cursor: pointer; font-family: inherit; }}
    .controls label {{ display: inline-flex; align-items: center; gap: 0.35rem; }}
  </style>
</head>
<body class="dark">
  <main class="stage">
    <canvas id="memoria-canvas" width="{w}" height="{h}" aria-label="Interactive Memoria Möbius ribbon"></canvas>
    <div class="wordmark">{wordmark}</div>
    <div class="controls">
      <button id="toggle-play" type="button">Pause</button>
      <label>Speed <input id="speed" type="range" min="0" max="2" step="0.05" value="1"></label>
      <label>Tessellation <input id="tess" type="range" min="48" max="144" step="12" value="{u_seg}"></label>
      <button id="toggle-theme" type="button">Light / Dark</button>
      <button id="reset-view" type="button">Reset</button>
    </div>
  </main>
  <script>
    const SPEC = {spec_json};
    const STOPS = {stops_str};
    const canvas = document.getElementById('memoria-canvas');
    const ctx = canvas.getContext('2d');
    let playing = true, speed = 1.0, phase = 0.0, uSegs = SPEC.u_segments;
    let rotX = SPEC.tilt_x, rotZ = SPEC.tilt_z, drag = null;

    function sampleSpectral(t) {{
      t = ((t % 1) + 1) % 1;
      for (let i = 0; i < STOPS.length - 1; i++) {{
        const a = STOPS[i], b = STOPS[i + 1];
        if (t >= a[0] && t <= b[0]) {{
          const f = (t - a[0]) / Math.max(1e-9, b[0] - a[0]);
          const s = f * f * (3 - 2 * f);
          return [
            a[1] + (b[1] - a[1]) * s,
            a[2] + (b[2] - a[2]) * s,
            a[3] + (b[3] - a[3]) * s,
          ];
        }}
      }}
      return [STOPS[0][1], STOPS[0][2], STOPS[0][3]];
    }}

    function mobius(u, v) {{
      const hu = u * 0.5, r = SPEC.major_radius + v * Math.cos(hu);
      return [r * Math.cos(u), r * Math.sin(u), v * Math.sin(hu)];
    }}

    function rot(p, ph) {{
      const sp = ph * Math.PI * 2, cs = Math.cos(sp), ss = Math.sin(sp);
      const x1 = p[0] * cs - p[1] * ss, y1 = p[0] * ss + p[1] * cs, z1 = p[2];
      const tx = rotX + 0.08 * Math.sin(sp), cx = Math.cos(tx), sx = Math.sin(tx);
      const y2 = y1 * cx - z1 * sx, z2 = y1 * sx + z1 * cx;
      const cz = Math.cos(rotZ), sz = Math.sin(rotZ);
      return [x1 * cz - y2 * sz, x1 * sz + y2 * cz, z2];
    }}

    function proj(p) {{
      const d = Math.max(0.5, SPEC.camera_dist - p[2]);
      return [SPEC.width * 0.5 + (p[0] * SPEC.ribbon_scale) / d, SPEC.ribbon_center_y - (p[1] * SPEC.ribbon_scale) / d];
    }}

    function renderFrame() {{
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      const vBands = SPEC.v_bands, du = (Math.PI * 2) / uSegs, dv = (2 * SPEC.half_width) / vBands;
      const iu = du * SPEC.tile_inset, iv = dv * SPEC.tile_inset;
      const L = [-0.35, 0.55, 0.76], lLen = Math.hypot(...L);
      const lx = L[0]/lLen, ly = L[1]/lLen, lz = L[2]/lLen;
      const quads = [];
      for (let ui = 0; ui < uSegs; ui++) {{
        const u0 = ui * du + iu, u1 = (ui + 1) * du - iu, um = (ui + 0.5) / uSegs;
        for (let vi = 0; vi < vBands; vi++) {{
          const v0 = -SPEC.half_width + vi * dv + iv, v1 = -SPEC.half_width + (vi + 1) * dv - iv;
          const vn = (vi + 0.5) / vBands;
          const p00 = rot(mobius(u0, v0), phase), p10 = rot(mobius(u1, v0), phase);
          const p11 = rot(mobius(u1, v1), phase), p01 = rot(mobius(u0, v1), phase);
          const e1 = [p10[0]-p00[0], p10[1]-p00[1], p10[2]-p00[2]];
          const e2 = [p01[0]-p00[0], p01[1]-p00[1], p01[2]-p00[2]];
          const nx = e1[1]*e2[2]-e1[2]*e2[1], ny = e1[2]*e2[0]-e1[0]*e2[2], nz = e1[0]*e2[1]-e1[1]*e2[0];
          const nLen = Math.hypot(nx, ny, nz) || 1;
          const shade = 0.78 + 0.28 * Math.abs((nx*lx + ny*ly + nz*lz) / nLen);
          const base = sampleSpectral(um + 0.14 * (vn - 0.5) - phase);
          let pulse = 0;
          if (vi === (vBands >> 1)) {{
            const d = Math.min(((um - phase) % 1 + 1) % 1, ((phase - um) % 1 + 1) % 1);
            if (d < 0.08) {{ const k = 1 - d / 0.08; pulse = k * k * 0.38; }}
          }}
          const r = Math.min(255, Math.round(base[0] * shade + (255 - base[0]) * pulse));
          const g = Math.min(255, Math.round(base[1] * shade + (255 - base[1]) * pulse));
          const b = Math.min(255, Math.round(base[2] * shade + (255 - base[2]) * pulse));
          quads.push({{ z: (p00[2]+p10[2]+p11[2]+p01[2])*0.25, pts: [proj(p00), proj(p10), proj(p11), proj(p01)], fill: `rgb(${{r}},${{g}},${{b}})` }});
        }}
      }}
      quads.sort((a, b) => a.z - b.z);
      ctx.lineWidth = 0.65; ctx.strokeStyle = '#151923'; ctx.lineJoin = 'round';
      for (const q of quads) {{
        ctx.beginPath();
        ctx.moveTo(q.pts[0][0], q.pts[0][1]);
        ctx.lineTo(q.pts[1][0], q.pts[1][1]);
        ctx.lineTo(q.pts[2][0], q.pts[2][1]);
        ctx.lineTo(q.pts[3][0], q.pts[3][1]);
        ctx.closePath();
        ctx.fillStyle = q.fill; ctx.fill(); ctx.stroke();
      }}
    }}

    let last = performance.now();
    function tick(now) {{
      const dt = (now - last) / 1000; last = now;
      if (playing) phase = (phase + dt * 0.34 * speed) % 1;
      renderFrame();
      requestAnimationFrame(tick);
    }}
    requestAnimationFrame(tick);

    canvas.addEventListener('pointerdown', e => {{ drag = [e.clientX, e.clientY]; canvas.setPointerCapture(e.pointerId); }});
    canvas.addEventListener('pointermove', e => {{
      if (!drag) return;
      rotZ += (e.clientX - drag[0]) * 0.008;
      rotX += (e.clientY - drag[1]) * 0.008;
      drag = [e.clientX, e.clientY];
    }});
    canvas.addEventListener('pointerup', () => drag = null);
    document.getElementById('toggle-play').onclick = e => {{ playing = !playing; e.target.textContent = playing ? 'Pause' : 'Play'; }};
    document.getElementById('speed').oninput = e => speed = parseFloat(e.target.value);
    document.getElementById('tess').oninput = e => uSegs = parseInt(e.target.value, 10);
    document.getElementById('toggle-theme').onclick = () => {{ document.body.classList.toggle('light'); document.body.classList.toggle('dark'); }};
    document.getElementById('reset-view').onclick = () => {{ rotX = SPEC.tilt_x; rotZ = SPEC.tilt_z; speed = 1; uSegs = SPEC.u_segments; document.getElementById('speed').value = 1; document.getElementById('tess').value = SPEC.u_segments; }};
  </script>
</body>
</html>
"##,
        w = spec.width,
        h = spec.height.saturating_sub(64),
        wordmark = spec.wordmark,
        u_seg = spec.u_segments,
        spec_json = spec_json,
        stops_str = stops_str,
    )
}

/// Emit canonical geometry, tessellation, spectral palette, and Orbit wordmark metadata as JSON.
pub fn geometry_json(spec: &MascotSpec) -> Value {
    let quads = build_frame_quads(spec, 0.0);
    json!({
        "spec": spec,
        "quad_count": quads.len(),
        "transparent": true,
        "spectral_stops": SPECTRAL_STOPS.iter().map(|(t, c)| json!({"t": t, "rgb": c})).collect::<Vec<_>>(),
        "grout_rgb": GROUT_RGB,
        "wordmark_rgb": WORDMARK_RGB,
        "wordmark_accent_rgb": WORDMARK_ACCENT_RGB,
        "original_svg_path": "assets/memoria-original.svg",
    })
}

/// CLI entrypoint for `memoria mascot <svg|gif|html|geometry|all> [OUT]`.
pub fn run_mascot_cmd(mode: &str, out_path: Option<&str>) -> Result<Value> {
    let spec = MascotSpec::default();
    match mode {
        "geometry" => Ok(geometry_json(&spec)),
        "svg" => {
            let path = out_path.unwrap_or("assets/memoria.svg");
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
                }
            }
            let svg = render_svg(&spec);
            fs::write(path, &svg).map_err(|e| format!("write {path} failed: {e}"))?;
            Ok(json!({
                "status": "ok",
                "format": "svg",
                "path": path,
                "bytes": svg.len(),
                "width": spec.width,
                "height": spec.height,
                "quads": spec.u_segments * spec.v_bands,
                "transparent": true,
                "wordmark": spec.wordmark,
            }))
        }
        "gif" => {
            let path = out_path.unwrap_or("assets/memoria.gif");
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
                }
            }
            let gif = render_gif(&spec);
            fs::write(path, &gif).map_err(|e| format!("write {path} failed: {e}"))?;
            Ok(json!({
                "status": "ok",
                "format": "gif89a",
                "path": path,
                "bytes": gif.len(),
                "width": spec.width,
                "height": spec.height,
                "frames": spec.frames,
                "quads_per_frame": spec.u_segments * spec.v_bands,
                "transparent": true,
                "wordmark": spec.wordmark,
            }))
        }
        "html" => {
            let path = out_path.unwrap_or("assets/memoria-interactive.html");
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
                }
            }
            let html = render_interactive_html(&spec);
            fs::write(path, &html).map_err(|e| format!("write {path} failed: {e}"))?;
            Ok(json!({
                "status": "ok",
                "format": "html",
                "path": path,
                "bytes": html.len(),
                "transparent": true,
                "wordmark": spec.wordmark,
                "wordmark_font": spec.wordmark_font,
            }))
        }
        "all" => {
            let dir = Path::new(out_path.unwrap_or("assets"));
            fs::create_dir_all(dir).map_err(|e| format!("create dir failed: {e}"))?;
            let svg_path = dir.join("memoria.svg");
            let gif_path = dir.join("memoria.gif");
            let html_path = dir.join("memoria-interactive.html");
            let svg_res = run_mascot_cmd("svg", Some(svg_path.to_str().ok_or("invalid path")?))?;
            let gif_res = run_mascot_cmd("gif", Some(gif_path.to_str().ok_or("invalid path")?))?;
            let html_res = run_mascot_cmd("html", Some(html_path.to_str().ok_or("invalid path")?))?;
            Ok(json!({
                "status": "ok",
                "outputs": [svg_res, gif_res, html_res],
            }))
        }
        _ => Err("unknown mascot mode; expected svg, gif, html, geometry, or all".into()),
    }
}
