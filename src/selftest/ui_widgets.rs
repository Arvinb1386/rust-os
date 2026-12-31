//! UI library checks: pure layout/hit-test helpers and an off-screen render of
//! the public widgets (button, toggle, list row, text field, window chrome).

use alloc::format;

use super::Tally;

pub(super) fn run_ui_widgets(t: &mut Tally) {
    match crate::ui::self_test() {
        Ok(detail) => t.pass("ui_widgets", &detail),
        Err(e) => t.fail("ui_widgets", &format!("reason={}", super::one_line(&e))),
    }
}
