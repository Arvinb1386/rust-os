//! Phase 3: `no_std` Unicode BiDi reordering & Persian/Arabic contextual shaping.
//!
//! Powered by `unicode-bidi` (`hardcoded-data`, zero `std`), this module provides:
//! - RTL detection for Persian/Arabic/Hebrew script ranges
//! - Contextual joining (`Isolated` / `Initial` / `Medial` / `Final`) for all
//!   Persian and Arabic letters (`پ`, `چ`, `ژ`, `گ`, `ک`, `ی`, ...)
//! - Visual-order BiDi reordering for mixed Persian + English text.

use alloc::string::String;
use unicode_bidi::BidiInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArabicForm {
    Isolated,
    Final,
    Initial,
    Medial,
}

/// Returns `true` if `ch` belongs to an RTL script block (Arabic, Persian, Hebrew).
#[inline]
pub fn is_rtl_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF
    )
}

/// Returns `true` if `text` contains any RTL character.
pub fn contains_rtl(text: &str) -> bool {
    text.chars().any(is_rtl_char)
}

/// `(isolated, final, initial, medial)` Unicode Presentation Forms-B table
/// covering Arabic and Persian letters (`پ`, `چ`, `ژ`, `گ`, `ک`, `ی`, etc.).
fn forms(ch: char) -> Option<(char, char, char, char)> {
    Some(match ch {
        'ا' => ('\u{FE8D}', '\u{FE8E}', '\u{FE8D}', '\u{FE8E}'),
        'آ' => ('\u{FE81}', '\u{FE82}', '\u{FE81}', '\u{FE82}'),
        'أ' => ('\u{FE83}', '\u{FE84}', '\u{FE83}', '\u{FE84}'),
        'إ' => ('\u{FE87}', '\u{FE88}', '\u{FE87}', '\u{FE88}'),
        'ب' => ('\u{FE8F}', '\u{FE90}', '\u{FE91}', '\u{FE92}'),
        'پ' => ('\u{FB56}', '\u{FB57}', '\u{FB58}', '\u{FB59}'),
        'ت' => ('\u{FE95}', '\u{FE96}', '\u{FE97}', '\u{FE98}'),
        'ث' => ('\u{FE99}', '\u{FE9A}', '\u{FE9B}', '\u{FE9C}'),
        'ج' => ('\u{FE9D}', '\u{FE9E}', '\u{FE9F}', '\u{FEA0}'),
        'چ' => ('\u{FB7A}', '\u{FB7B}', '\u{FB7C}', '\u{FB7D}'),
        'ح' => ('\u{FEA1}', '\u{FEA2}', '\u{FEA3}', '\u{FEA4}'),
        'خ' => ('\u{FEA5}', '\u{FEA6}', '\u{FEA7}', '\u{FEA8}'),
        'د' => ('\u{FEA9}', '\u{FEAA}', '\u{FEA9}', '\u{FEAA}'),
        'ذ' => ('\u{FEAB}', '\u{FEAC}', '\u{FEAB}', '\u{FEAC}'),
        'ر' => ('\u{FEAD}', '\u{FEAE}', '\u{FEAD}', '\u{FEAE}'),
        'ز' => ('\u{FEAF}', '\u{FEB0}', '\u{FEAF}', '\u{FEB0}'),
        'ژ' => ('\u{FB8A}', '\u{FB8B}', '\u{FB8A}', '\u{FB8B}'),
        'س' => ('\u{FEB1}', '\u{FEB2}', '\u{FEB3}', '\u{FEB4}'),
        'ش' => ('\u{FEB5}', '\u{FEB6}', '\u{FEB7}', '\u{FEB8}'),
        'ص' => ('\u{FEB9}', '\u{FEBA}', '\u{FEBB}', '\u{FEBC}'),
        'ض' => ('\u{FEBD}', '\u{FEBE}', '\u{FEBF}', '\u{FEC0}'),
        'ط' => ('\u{FEC1}', '\u{FEC2}', '\u{FEC3}', '\u{FEC4}'),
        'ظ' => ('\u{FEC5}', '\u{FEC6}', '\u{FEC7}', '\u{FEC8}'),
        'ع' => ('\u{FEC9}', '\u{FECA}', '\u{FECB}', '\u{FECC}'),
        'غ' => ('\u{FECD}', '\u{FECE}', '\u{FECF}', '\u{FED0}'),
        'ف' => ('\u{FED1}', '\u{FED2}', '\u{FED3}', '\u{FED4}'),
        'ق' => ('\u{FED5}', '\u{FED6}', '\u{FED7}', '\u{FED8}'),
        'ک' | 'ك' => ('\u{FB8E}', '\u{FB8F}', '\u{FB90}', '\u{FB91}'),
        'گ' => ('\u{FB92}', '\u{FB93}', '\u{FB94}', '\u{FB95}'),
        'ل' => ('\u{FEDD}', '\u{FEDE}', '\u{FEDF}', '\u{FEE0}'),
        'م' => ('\u{FEE1}', '\u{FEE2}', '\u{FEE3}', '\u{FEE4}'),
        'ن' => ('\u{FEE5}', '\u{FEE6}', '\u{FEE7}', '\u{FEE8}'),
        'و' => ('\u{FEED}', '\u{FEEE}', '\u{FEED}', '\u{FEEE}'),
        'ه' => ('\u{FEE9}', '\u{FEEA}', '\u{FEEB}', '\u{FEEC}'),
        'ی' | 'ي' => ('\u{FBFC}', '\u{FBFD}', '\u{FBFE}', '\u{FBFF}'),
        'ة' => ('\u{FE93}', '\u{FE94}', '\u{FE93}', '\u{FE94}'),
        'ئ' => ('\u{FE89}', '\u{FE8A}', '\u{FE8B}', '\u{FE8C}'),
        'ؤ' => ('\u{FE85}', '\u{FE86}', '\u{FE85}', '\u{FE86}'),
        _ => return None,
    })
}

/// Returns `true` if `ch` connects forward (to the next letter in logical order).
#[inline]
fn joins_forward(ch: char) -> bool {
    forms(ch).is_some_and(|(iso, fin, ini, med)| ini != iso || med != fin)
}

/// Computes the contextual joining form of `ch` given its logical neighbors.
pub fn arabic_form(ch: char, prev: Option<char>, next: Option<char>) -> ArabicForm {
    let prev_joins = prev.is_some_and(joins_forward);
    let next_joins = next.is_some_and(|n| forms(n).is_some()) && joins_forward(ch);
    match (prev_joins, next_joins) {
        (true, true) => ArabicForm::Medial,
        (true, false) => ArabicForm::Final,
        (false, true) => ArabicForm::Initial,
        (false, false) => ArabicForm::Isolated,
    }
}

/// Applies contextual Persian/Arabic presentation forms to a logical string.
pub fn shape_persian(input: &str) -> String {
    if !contains_rtl(input) {
        return String::from(input);
    }
    let chars: alloc::vec::Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    for i in 0..chars.len() {
        let ch = chars[i];
        if let Some((iso, fin, ini, med)) = forms(ch) {
            let prev = if i > 0 { Some(chars[i - 1]) } else { None };
            let next = if i + 1 < chars.len() { Some(chars[i + 1]) } else { None };
            let shaped = match arabic_form(ch, prev, next) {
                ArabicForm::Isolated => iso,
                ArabicForm::Final => fin,
                ArabicForm::Initial => ini,
                ArabicForm::Medial => med,
            };
            out.push(shaped);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Converts a logical string (Persian + English mixed) into visual order using `unicode-bidi`.
#[allow(dead_code)]
pub fn visual_reorder(input: &str) -> String {
    if !contains_rtl(input) {
        return String::from(input);
    }
    let shaped = shape_persian(input);
    let bidi = BidiInfo::new(&shaped, None);
    let mut out = String::with_capacity(shaped.len());
    for para in &bidi.paragraphs {
        let line = para.range.clone();
        out.push_str(&bidi.reorder_line(para, line));
    }
    out
}

/// Runs a tiny deterministic self-check of BiDi detection and Persian shaping.
pub fn self_check() -> bool {
    let ok_rtl = contains_rtl("سلام Allin OS") && !contains_rtl("Allin OS");
    let shaped = shape_persian("سلام");
    let ok_shape = shaped.chars().count() == 4 && shaped != "سلام";
    let reordered = visual_reorder("سلام OS");
    ok_rtl && ok_shape && reordered.contains("OS")
}
