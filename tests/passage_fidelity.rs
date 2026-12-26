use memoria::share_intake::{
    reresolve_selection_anchor as resolve, AnchorResolution::*, SelectionAnchor,
};

#[test]
fn explicit_range_cannot_override_conflicting_speaker_context() {
    let mut anchor = SelectionAnchor {
        char_start: 3,
        char_end: 6,
        selected_text: "猫é🙂".into(),
        prefix_context: Some("A: ".into()),
        suffix_context: Some(".".into()),
        section: None,
        source_url: None,
        source_sha256: None,
    };
    assert!(matches!(
        resolve(&anchor, Some("A: 猫é🙂. B: 猫é🙂.")),
        Resolved {
            char_start: 3,
            char_end: 6
        }
    ));
    for source in [
        None,
        Some("B: 猫é🙂."),
        Some("A: corrected. B: 猫é🙂."),
        Some("A: 猫é🙂!"),
        Some("A: 猫é"),
        Some("A: 猫e\u{301}🙂."),
    ] {
        assert!(matches!(resolve(&anchor, source), SourceUnavailable { .. }));
    }
    assert!(matches!(
        resolve(&anchor, Some("B: 猫é🙂. A: 猫é🙂.")),
        Moved {
            char_start: 11,
            char_end: 14
        }
    ));
    anchor.char_start = 99;
    anchor.char_end = 102;
    assert_eq!(
        resolve(&anchor, Some("A: 猫é🙂. B: 猫é🙂. A: 猫é🙂.")),
        Ambiguous {
            candidate_offsets: vec![3, 19]
        }
    );
}
