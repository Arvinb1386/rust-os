//! Pure safe-Rust CSS parser, color resolver & cascade matcher (zero `unsafe`).
//!
//! Supports:
//! - `<style>` rules with comma-separated selectors (`*`, `tag`, `.class`, `#id`, `tag.class`)
//! - Inline `style="..."` declarations (highest specificity)
//! - Properties: `color`, `background`, `background-color`, `border`, `border-color`,
//!   `border-radius`, `padding`, `padding-left/right/top/bottom`, `margin`,
//!   `margin-top/bottom`, `text-align`, `text-decoration`, `display: none`
//! - Colors: `#rgb`, `#rrggbb`, `rgb(r, g, b)`, and common CSS named colors.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    pub fg: Option<u32>,
    pub bg: Option<u32>,
    pub border_color: Option<u32>,
    pub border_radius: i32,
    pub pad_x: i32,
    pub pad_y: i32,
    pub margin_top: i32,
    pub margin_bottom: i32,
    pub align: TextAlign,
    pub underline: Option<bool>,
    pub hidden: bool,
}

impl Style {
    pub const fn default() -> Self {
        Self {
            fg: None,
            bg: None,
            border_color: None,
            border_radius: 0,
            pad_x: 0,
            pad_y: 0,
            margin_top: 0,
            margin_bottom: 0,
            align: TextAlign::Left,
            underline: None,
            hidden: false,
        }
    }

    pub fn merge_from(&mut self, other: &Style) {
        if other.fg.is_some() {
            self.fg = other.fg;
        }
        if other.bg.is_some() {
            self.bg = other.bg;
        }
        if other.border_color.is_some() {
            self.border_color = other.border_color;
        }
        if other.border_radius > 0 {
            self.border_radius = other.border_radius;
        }
        if other.pad_x > 0 {
            self.pad_x = other.pad_x;
        }
        if other.pad_y > 0 {
            self.pad_y = other.pad_y;
        }
        if other.margin_top > 0 {
            self.margin_top = other.margin_top;
        }
        if other.margin_bottom > 0 {
            self.margin_bottom = other.margin_bottom;
        }
        if other.align != TextAlign::Left {
            self.align = other.align;
        }
        if other.underline.is_some() {
            self.underline = other.underline;
        }
        if other.hidden {
            self.hidden = true;
        }
    }
}

#[derive(Clone, Debug)]
struct Selector {
    tag: Option<String>,
    class: Option<String>,
    id: Option<String>,
    specificity: u16,
}

impl Selector {
    fn parse(raw: &str) -> Option<Self> {
        // Use the rightmost simple selector for descendant selectors (e.g. "div p.note" -> "p.note").
        let s = raw.split_whitespace().last()?.trim();
        if s.is_empty() || s.contains(':') || s.contains('[') {
            return None;
        }
        if s == "*" {
            return Some(Self {
                tag: None,
                class: None,
                id: None,
                specificity: 0,
            });
        }
        let mut tag = None;
        let mut class = None;
        let mut id = None;
        let mut spec = 0u16;

        let mut rest = s;
        let first_delim = rest.find(['.', '#']).unwrap_or(rest.len());
        if first_delim > 0 {
            tag = Some(rest[..first_delim].to_ascii_lowercase());
            spec += 1;
            rest = &rest[first_delim..];
        }
        while !rest.is_empty() {
            let mut chars = rest.chars();
            let prefix = chars.next()?;
            let after = &rest[1..];
            let end = after.find(['.', '#']).unwrap_or(after.len());
            let name = &after[..end];
            if !name.is_empty() {
                if prefix == '.' {
                    class = Some(name.to_ascii_lowercase());
                    spec += 10;
                } else if prefix == '#' {
                    id = Some(name.to_ascii_lowercase());
                    spec += 100;
                }
            }
            rest = &after[end..];
        }
        Some(Self {
            tag,
            class,
            id,
            specificity: spec,
        })
    }

    fn matches(&self, tag: &str, classes: &[&str], id: Option<&str>) -> bool {
        if let Some(ref t) = self.tag {
            if !t.eq_ignore_ascii_case(tag) {
                return false;
            }
        }
        if let Some(ref c) = self.class {
            if !classes.iter().any(|cl| cl.eq_ignore_ascii_case(c)) {
                return false;
            }
        }
        if let Some(ref sid) = self.id {
            match id {
                Some(eid) if eid.eq_ignore_ascii_case(sid) => {}
                _ => return false,
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
struct Rule {
    selector: Selector,
    style: Style,
    order: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Stylesheet {
    rules: Vec<Rule>,
}

impl Stylesheet {
    pub fn parse(&mut self, css: &str) {
        let cleaned = strip_comments(css);
        let mut rest = cleaned.as_str();
        while let Some(open) = rest.find('{') {
            let sel_part = rest[..open].trim();
            let after_open = &rest[open + 1..];
            // Skip nested @media / @keyframes blocks gracefully.
            if sel_part.starts_with('@') {
                let mut depth = 1usize;
                let mut end = 0usize;
                for (i, b) in after_open.bytes().enumerate() {
                    if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            end = i + 1;
                            break;
                        }
                    }
                }
                rest = if end > 0 { &after_open[end..] } else { "" };
                continue;
            }
            let Some(close) = after_open.find('}') else {
                break;
            };
            let decls = &after_open[..close];
            let style = parse_declarations(decls);
            for raw_sel in sel_part.split(',') {
                if let Some(selector) = Selector::parse(raw_sel) {
                    let order = self.rules.len();
                    self.rules.push(Rule {
                        selector,
                        style,
                        order,
                    });
                }
            }
            rest = &after_open[close + 1..];
        }
    }

    pub fn compute(
        &self,
        tag: &str,
        class_attr: Option<&str>,
        id_attr: Option<&str>,
        inline_style: Option<&str>,
    ) -> Style {
        let classes: Vec<&str> = class_attr
            .map(|s| s.split_whitespace().collect())
            .unwrap_or_default();
        let mut matched: Vec<(u16, usize, &Style)> = Vec::new();
        for rule in &self.rules {
            if rule.selector.matches(tag, &classes, id_attr) {
                matched.push((rule.selector.specificity, rule.order, &rule.style));
            }
        }
        matched.sort_by_key(|m| (m.0, m.1));
        let mut out = Style::default();
        for (_, _, st) in matched {
            out.merge_from(st);
        }
        if let Some(inline) = inline_style {
            let ist = parse_declarations(inline);
            out.merge_from(&ist);
        }
        out
    }
}

fn strip_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            rest = &after[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

pub fn parse_declarations(decls: &str) -> Style {
    let mut st = Style::default();
    for item in decls.split(';') {
        let Some((k, v)) = item.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        let val_low = val.to_ascii_lowercase();
        match key.as_str() {
            "color" => {
                if let Some(c) = parse_color(&val_low) {
                    st.fg = Some(c);
                }
            }
            "background" | "background-color" => {
                if val_low == "transparent" || val_low == "none" {
                    st.bg = None;
                } else {
                    for tok in val_low.split_whitespace() {
                        if let Some(c) = parse_color(tok) {
                            st.bg = Some(c);
                            break;
                        }
                    }
                }
            }
            "border-color" => {
                if let Some(c) = parse_color(&val_low) {
                    st.border_color = Some(c);
                }
            }
            "border" => {
                if val_low == "none" || val_low == "0" {
                    st.border_color = None;
                } else {
                    for tok in val_low.split_whitespace() {
                        if let Some(c) = parse_color(tok) {
                            st.border_color = Some(c);
                        }
                    }
                }
            }
            "border-radius" => {
                st.border_radius = parse_px(&val_low).clamp(0, 18);
            }
            "padding" => {
                let parts: Vec<i32> = val_low.split_whitespace().map(parse_px).collect();
                match parts.as_slice() {
                    [a] => {
                        st.pad_y = (*a).clamp(0, 20);
                        st.pad_x = (*a).clamp(0, 28);
                    }
                    [v, h] | [v, h, ..] => {
                        st.pad_y = (*v).clamp(0, 20);
                        st.pad_x = (*h).clamp(0, 28);
                    }
                    _ => {}
                }
            }
            "padding-left" | "padding-right" => {
                st.pad_x = parse_px(&val_low).clamp(0, 28);
            }
            "padding-top" | "padding-bottom" => {
                st.pad_y = parse_px(&val_low).clamp(0, 20);
            }
            "margin" => {
                let parts: Vec<i32> = val_low.split_whitespace().map(parse_px).collect();
                if let Some(&v) = parts.first() {
                    st.margin_top = v.clamp(0, 24);
                    st.margin_bottom = v.clamp(0, 24);
                }
            }
            "margin-top" => st.margin_top = parse_px(&val_low).clamp(0, 24),
            "margin-bottom" => st.margin_bottom = parse_px(&val_low).clamp(0, 24),
            "text-align" => match val_low.as_str() {
                "center" => st.align = TextAlign::Center,
                "right" => st.align = TextAlign::Right,
                _ => st.align = TextAlign::Left,
            },
            "text-decoration" => {
                if val_low.contains("none") {
                    st.underline = Some(false);
                } else if val_low.contains("underline") {
                    st.underline = Some(true);
                }
            }
            "display" => {
                if val_low == "none" {
                    st.hidden = true;
                }
            }
            _ => {}
        }
    }
    st
}

fn parse_px(val: &str) -> i32 {
    let num_str = val
        .trim()
        .trim_end_matches("px")
        .trim_end_matches("rem")
        .trim_end_matches("em");
    if let Ok(n) = num_str.parse::<i32>() {
        if val.ends_with("em") || val.ends_with("rem") {
            n.saturating_mul(12)
        } else {
            n
        }
    } else {
        0
    }
}

pub fn parse_color(val: &str) -> Option<u32> {
    let s = val.trim().trim_end_matches("!important").trim();
    if let Some(hex) = s.strip_prefix('#') {
        if hex.len() == 3 {
            let mut cs = hex.chars();
            let r = cs.next()?.to_digit(16)?;
            let g = cs.next()?.to_digit(16)?;
            let b = cs.next()?.to_digit(16)?;
            return Some(((r * 17) << 16) | ((g * 17) << 8) | (b * 17));
        } else if hex.len() == 6 || hex.len() == 8 {
            return u32::from_str_radix(&hex[..6], 16).ok();
        }
        return None;
    }
    if let Some(inner) = s.strip_prefix("rgb(").and_then(|x| x.strip_suffix(')')) {
        let mut parts = inner.split(',').map(|p| p.trim().parse::<u32>().ok());
        let r = parts.next()??.min(255);
        let g = parts.next()??.min(255);
        let b = parts.next()??.min(255);
        return Some((r << 16) | (g << 8) | b);
    }
    match s {
        "black" => Some(0x00_00_00),
        "white" => Some(0xFF_FF_FF),
        "red" => Some(0xE0_52_52),
        "green" => Some(0x3F_A6_6E),
        "blue" => Some(0x3B_82_F6),
        "yellow" => Some(0xEA_B3_08),
        "orange" => Some(0xF9_73_16),
        "purple" => Some(0x93_33_EA),
        "pink" => Some(0xEC_48_99),
        "cyan" | "aqua" => Some(0x06_B6_D4),
        "teal" => Some(0x14_B8_A6),
        "navy" => Some(0x1E_3A_8A),
        "gold" => Some(0xF5_9E_0B),
        "silver" => Some(0xCB_D5_E1),
        "gray" | "grey" => Some(0x80_80_80),
        "darkgray" | "darkgrey" => Some(0x47_55_69),
        "lightgray" | "lightgrey" => Some(0xD1_D5_DB),
        "lightblue" => Some(0x93_C5_FD),
        "lightgreen" => Some(0x86_EF_AC),
        "coral" => Some(0xFB_71_85),
        "tomato" => Some(0xEF_44_44),
        _ => None,
    }
}
