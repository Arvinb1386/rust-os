//! Persian/Arabic GUI text rendering checks: shaping, BiDi ordering, glyph coverage
//! and a real compositor render of a mixed Persian + Latin string.

use alloc::format;

use super::Tally;

pub(super) fn run_text_render(t: &mut Tally) {
    if !crate::text_bidi::self_check() {
        t.fail("text_render", "reason=bidi-self-check");
        return;
    }
    let glyph_count = crate::text_bidi::required_glyph_chars().len();
    let sample = "سلام OS ۱۲۳";
    match crate::gui::text_render_check(sample) {
        Ok(detail) => match crate::gui::text_render_check("سلام دنیا") {
            Ok(_) => t.pass(
                "text_render",
                &format!("glyphs={} mixed=ok persian=ok {}", glyph_count, detail),
            ),
            Err(e) => t.fail("text_render", &format!("reason=persian-probe {}", e)),
        },
        Err(e) => t.fail("text_render", &format!("reason={}", super::one_line(&e))),
    }
}
