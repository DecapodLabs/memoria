//! Tests for the canonical Rust Möbius ribbon identity generator (`src/mascot.rs`).

use memoria::mascot::{
    geometry_json, render_gif, render_interactive_html, render_svg, sample_spectral, MascotSpec,
};
use std::path::Path;

#[test]
fn original_svg_preserved_and_canonical_spec_upgraded() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let orig = std::fs::read_to_string(root.join("assets/memoria-original.svg"))
        .expect("assets/memoria-original.svg must be preserved");
    assert!(orig.contains("viewBox=\"0 0 560 246\""));
    assert!(orig.contains("Möbius ribbon"));

    let spec = MascotSpec::default();
    assert!(spec.u_segments > 48, "tessellation u_segments upgraded");
    assert!(spec.v_bands > 5, "tessellation v_bands upgraded");
    assert!(spec.width > 560 && spec.height > 246, "resolution upgraded");
    assert_eq!(spec.wordmark, "Memoria");
    assert_eq!(spec.wordmark_font, "Orbit");

    let geo = geometry_json(&spec);
    assert_eq!(geo["transparent"], true);
    assert_eq!(geo["quad_count"], spec.u_segments * spec.v_bands);
    assert_eq!(sample_spectral(0.0), sample_spectral(1.0));
}

#[test]
fn svg_gif_and_interactive_html_are_transparent_deterministic_and_include_orbit_wordmark() {
    let spec = MascotSpec::default();

    let svg1 = render_svg(&spec);
    let svg2 = render_svg(&spec);
    assert_eq!(svg1, svg2, "SVG output must be deterministic");
    assert!(svg1.contains("id=\"mobius-ribbon\""));
    assert!(svg1.contains("id=\"orbit-wordmark\""));
    assert!(
        !svg1.contains("<rect "),
        "SVG must preserve transparent background without opaque rect"
    );

    // Use a fast 4-frame spec for unit-test GIF verification
    let mut fast = spec.clone();
    fast.frames = 4;
    fast.width = 220;
    fast.height = 110;
    let gif1 = render_gif(&fast);
    let gif2 = render_gif(&fast);
    assert_eq!(gif1, gif2, "GIF output must be deterministic");
    assert!(gif1.starts_with(b"GIF89a"));
    assert_eq!(gif1.last(), Some(&0x3B));
    assert!(
        gif1.windows(11).any(|w| w == b"NETSCAPE2.0"),
        "GIF must include infinite loop extension"
    );

    let html = render_interactive_html(&spec);
    assert!(html.contains("family=Orbit"));
    assert!(html.contains("Memoria"));
    assert!(html.contains("memoria-canvas"));
}
