//! The plain words of the screens (UI-CONTRACT.md): a cheap guard so a later edit does not bring the old wording back.

const APP: &str = include_str!("../ui/app.js");

#[test]
fn the_idle_lock_toast_and_the_switch_use_the_same_words() {
    assert!(APP.contains("minutes without use"));
    assert!(!APP.contains("minutes of no use"));
    assert!(APP.contains("Locked after ${"), "the locked event shows a toast that says why");
}

#[test]
fn settings_and_error_words_stay_plain() {
    assert!(!APP.contains("pop-up"), "the screens say a message or a toast, not a pop-up");
    assert!(APP.contains("Saved. Traffic goes direct."));
    assert!(!APP.contains("Saved. No proxy."));
    assert!(APP.contains("esc(dot(e.message))"), "the start-up error line ends in a full stop like the others");
}

#[test]
fn every_tab_has_the_bug_button() {
    // issue #200: the shell draws it once, so every tab has it; it opens the report sheet and names the tab
    assert!(APP.contains("${bugBtn('rail')}") && APP.contains("${bugBtn('fab')}"));
    assert!(APP.contains(r#"data-act="report" data-from="tab" title="Report a bug" aria-label="Report a bug""#));
}
