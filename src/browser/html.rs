//! Pure safe-Rust HTML + CSS tokenizer & block-document parser (inspired by Southstar Browser).
//!
//! Collects `<style>` blocks, matches selectors (`*`, `tag`, `.class`, `#id`, inline `style`),
//! and produces styled display blocks (`Heading`, `Paragraph`, `Link`, `ListItem`, `Code`, `Rule`)
//! with zero `unsafe`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::css::{Style, Stylesheet};

#[derive(Clone, Debug)]
pub enum BlockKind {
    Heading(u8, String),
    Paragraph(String),
    Link { text: String, href: String },
    ListItem(String),
    Code(String),
    Rule,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub kind: BlockKind,
    pub style: Style,
    /// DOM node that produced this block (set by the DOM renderer so clicks can be
    /// dispatched to JS event handlers). None for static/streaming parses.
    pub node: Option<usize>,
}

impl Block {
    pub fn plain(kind: BlockKind) -> Self {
        Self {
            kind,
            style: Style::default(),
            node: None,
        }
    }

    pub fn styled(kind: BlockKind, style: Style) -> Self {
        Self { kind, style, node: None }
    }

    pub fn with_node(mut self, node: usize) -> Self {
        self.node = Some(node);
        self
    }
}

#[derive(Clone, Debug)]
pub struct Document {
    pub title: String,
    pub page_bg: Option<u32>,
    pub page_fg: Option<u32>,
    pub blocks: Vec<Block>,
    /// Target of `<meta http-equiv="refresh" content="0; url=...">` when present.
    pub redirect: Option<String>,
}

/// Upper bound on rendered blocks for one page (large portals like google.com
/// produce many link/heading blocks; the renderer only draws the visible ones).
const MAX_BLOCKS: usize = 1200;

fn named_entity(ent: &str) -> Option<&'static str> {
    Some(match ent {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" | "ensp" | "emsp" | "thinsp" => " ",
        "ndash" | "mdash" | "minus" => "-",
        "lsquo" | "rsquo" | "sbquo" => "'",
        "ldquo" | "rdquo" | "bdquo" => "\"",
        "hellip" => "...",
        "laquo" | "raquo" | "lsaquo" | "rsaquo" | "bull" | "middot" => "-",
        "copy" | "reg" | "trade" => "(c)",
        "times" => "x",
        "divide" => "/",
        "deg" => "deg",
        "zwj" | "zwnj" | "shy" | "lrm" | "rlm" => "",
        "rarr" => "->",
        "larr" => "<-",
        _ => return None,
    })
}

/// Decodes the HTML entities commonly found on real-world pages, including numeric
/// (`&#39;`, `&#x2F;`) forms. Non-ASCII code points are folded to readable ASCII so
/// the built-in 8-bit bitmap font can draw them.
pub(crate) fn decode_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let semi = after.as_bytes().iter().take(12).position(|&b| b == b';');
        let mut handled = false;
        if let Some(semi) = semi {
            let ent = &after[..semi];
            if let Some(num) = ent.strip_prefix('#') {
                let cp = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    num.parse::<u32>().ok()
                };
                if let Some(c) = cp {
                    match c {
                        0x09 | 0x0a | 0x0d | 0xa0 => out.push(' '),
                        0x20..=0x7e => {
                            if let Some(ch) = char::from_u32(c) {
                                out.push(ch);
                            }
                        }
                        0x2013 | 0x2014 | 0x2212 => out.push('-'),
                        0x2018 | 0x2019 | 0x2032 => out.push('\''),
                        0x201c | 0x201d | 0x2033 => out.push('"'),
                        0x2026 => out.push_str("..."),
                        _ => {}
                    }
                    rest = &after[semi + 1..];
                    handled = true;
                }
            } else if let Some(repl) = named_entity(ent) {
                out.push_str(repl);
                rest = &after[semi + 1..];
                handled = true;
            }
        }
        if !handled {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

pub(crate) fn collapse_ws(s: &str) -> String {
    let mut out = String::new();
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else if ch.is_ascii() && !ch.is_ascii_control() {
            out.push(ch);
            prev_ws = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Finds an attribute value by exact attribute-name boundary (so `href` does not
/// match `data-href`), supporting quoted and unquoted values plus spaces around `=`.
fn extract_attr(attrs: &str, key: &str) -> Option<String> {
    let lower = attrs.to_ascii_lowercase();
    let bytes = attrs.as_bytes();
    let kb = key.as_bytes();
    let mut from = 0usize;
    while from + kb.len() <= bytes.len() {
        let rel = lower[from..].find(key)?;
        let start = from + rel;
        let end_name = start + kb.len();
        let before_ok = start == 0
            || bytes[start - 1].is_ascii_whitespace()
            || bytes[start - 1] == b'/'
            || bytes[start - 1] == b'"'
            || bytes[start - 1] == b'\'';
        // The key itself must be a full ASCII name (lowercased copy keeps byte offsets).
        let after_name_ok = end_name >= bytes.len()
            || bytes[end_name].is_ascii_whitespace()
            || bytes[end_name] == b'=';
        if before_ok && after_name_ok {
            let mut j = end_name;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                let mut v = j + 1;
                while v < bytes.len() && bytes[v].is_ascii_whitespace() {
                    v += 1;
                }
                if v < bytes.len() {
                    let q = bytes[v];
                    if q == b'"' || q == b'\'' {
                        let inner = &attrs[v + 1..];
                        let stop = inner.find(q as char).unwrap_or(inner.len());
                        return Some(String::from(&inner[..stop]));
                    }
                    let stop = attrs[v..]
                        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                        .unwrap_or(attrs.len() - v);
                    return Some(String::from(&attrs[v..v + stop]));
                }
            }
        }
        from = start + 1;
    }
    None
}

/// First pass: collect all `<style>...</style>` CSS rules into a `Stylesheet`.
fn collect_stylesheets(input: &str) -> Stylesheet {
    let mut sheet = Stylesheet::default();
    let lower = input.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<style") {
        let tag_start = pos + rel;
        let Some(gt_rel) = input[tag_start..].find('>') else {
            break;
        };
        let css_start = tag_start + gt_rel + 1;
        let Some(end_rel) = lower[css_start..].find("</style") else {
            break;
        };
        sheet.parse(&input[css_start..css_start + end_rel]);
        pos = css_start + end_rel + 8;
    }
    sheet
}

/// Extracts `<link rel="stylesheet" href="...">` URLs from an HTML document.
pub fn extract_stylesheet_urls(input: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let lower = input.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<link") {
        let start = pos + rel;
        let Some(gt_rel) = input[start..].find('>') else {
            break;
        };
        let tag = &input[start..start + gt_rel + 1];
        let tag_low = tag.to_ascii_lowercase();
        if tag_low.contains("stylesheet") {
            if let Some(href) = extract_attr(tag, "href") {
                let href = decode_entities(&href);
                let href = href.trim();
                if !href.is_empty() && urls.len() < 4 && !urls.iter().any(|u| u == href) {
                    urls.push(String::from(href));
                }
            }
        }
        pos = start + gt_rel + 1;
    }
    urls
}

/// Parses an HTML document with embedded CSS (plus optional external CSS) into styled blocks.
pub fn parse_html(input: &str) -> Document {
    parse_html_with_css(input, None)
}

/// Parses an HTML document with embedded `<style>` rules and an optional external stylesheet.
pub fn parse_html_with_css(input: &str, extra_css: Option<&str>) -> Document {
    let mut sheet = collect_stylesheets(input);
    if let Some(css) = extra_css {
        sheet.parse(css);
    }
    let mut doc = Document {
        title: String::new(),
        page_bg: None,
        page_fg: None,
        blocks: Vec::new(),
        redirect: None,
    };

    // Seed page-level colors from `html` / `body` rules if present.
    let html_st = sheet.compute("html", None, None, None);
    let body_st = sheet.compute("body", None, None, None);
    doc.page_bg = body_st.bg.or(html_st.bg);
    doc.page_fg = body_st.fg.or(html_st.fg);

    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut cur_text = String::new();
    let mut cur_style = Style::default();
    let mut skip_tag: Option<&'static str> = None;
    let mut in_title = false;
    let mut in_code = false;
    let mut heading_level: Option<u8> = None;
    let mut in_li = false;
    let mut cur_href: Option<String> = None;
    let mut cur_aria: Option<String> = None;

    let flush_text = |doc: &mut Document,
                      buf: &mut String,
                      style: &Style,
                      heading: Option<u8>,
                      is_li: bool,
                      is_code: bool,
                      href: Option<&str>| {
        if buf.is_empty() {
            return;
        }
        let decoded = decode_entities(buf);
        buf.clear();
        if style.hidden || doc.blocks.len() >= MAX_BLOCKS {
            return;
        }
        let clean = if is_code {
            decoded.trim_matches('\n').trim_matches('\r').into()
        } else {
            collapse_ws(&decoded)
        };
        if clean.is_empty() {
            return;
        }
        let kind = if let Some(url) = href {
            BlockKind::Link {
                text: clean,
                href: String::from(url),
            }
        } else if let Some(lvl) = heading {
            BlockKind::Heading(lvl, clean)
        } else if is_li {
            BlockKind::ListItem(clean)
        } else if is_code {
            BlockKind::Code(clean)
        } else {
            BlockKind::Paragraph(clean)
        };
        doc.blocks.push(Block::styled(kind, *style));
    };

    while i < bytes.len() && doc.blocks.len() < MAX_BLOCKS {
        if bytes[i] == b'<' {
            if input[i..].starts_with("<!--") {
                if let Some(end) = input[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                } else {
                    break;
                }
            }
            let Some(gt_rel) = input[i + 1..].find('>') else {
                break;
            };
            let raw_tag = input[i + 1..i + 1 + gt_rel].trim();
            i += gt_rel + 2;

            if raw_tag.is_empty() || raw_tag.starts_with('!') || raw_tag.starts_with('?') {
                continue;
            }

            let is_close = raw_tag.starts_with('/');
            let tag_body = if is_close { &raw_tag[1..] } else { raw_tag };
            let (tag_name_raw, attrs) =
                match tag_body.find(|c: char| c.is_ascii_whitespace() || c == '/') {
                    Some(p) => (&tag_body[..p], &tag_body[p..]),
                    None => (tag_body, ""),
                };
            let tag = tag_name_raw.to_ascii_lowercase();

            if let Some(st) = skip_tag {
                if is_close && tag == st {
                    skip_tag = None;
                }
                continue;
            }

            // `noscript` is intentionally NOT skipped: no-JS fallbacks (as used by
            // google.com and many portals) keep the useful content inside <noscript>.
            if !is_close && matches!(tag.as_str(), "script" | "style" | "svg" | "template") {
                skip_tag = Some(match tag.as_str() {
                    "script" => "script",
                    "style" => "style",
                    "svg" => "svg",
                    _ => "template",
                });
                continue;
            }

            let class_attr = if !is_close {
                extract_attr(attrs, "class")
            } else {
                None
            };
            let id_attr = if !is_close {
                extract_attr(attrs, "id")
            } else {
                None
            };
            let inline_attr = if !is_close {
                extract_attr(attrs, "style")
            } else {
                None
            };

            if !is_close && tag == "body" {
                let st = sheet.compute(
                    "body",
                    class_attr.as_deref(),
                    id_attr.as_deref(),
                    inline_attr.as_deref(),
                );
                if st.bg.is_some() {
                    doc.page_bg = st.bg;
                }
                if st.fg.is_some() {
                    doc.page_fg = st.fg;
                }
                continue;
            }

            match tag.as_str() {
                "title" => {
                    if is_close {
                        if doc.title.is_empty() {
                            doc.title = collapse_ws(&decode_entities(&cur_text));
                        }
                        cur_text.clear();
                        in_title = false;
                    } else {
                        cur_text.clear();
                        in_title = true;
                    }
                }
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    if is_close {
                        flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, false, false, None);
                        heading_level = None;
                        cur_style = Style::default();
                    } else {
                        flush_text(&mut doc, &mut cur_text, &cur_style, None, in_li, in_code, cur_href.as_deref());
                        heading_level = Some(tag.as_bytes()[1].saturating_sub(b'0'));
                        cur_style = sheet.compute(&tag, class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                    }
                }
                "p" | "div" | "section" | "article" | "header" | "footer" | "main" | "nav"
                | "aside" | "blockquote" | "table" | "tr" | "td" | "th" | "button" | "figure"
                | "figcaption" | "dl" | "dt" | "dd" | "address" | "details" | "summary"
                | "center" | "fieldset" | "legend" | "form" | "caption" | "thead" | "tbody"
                | "tfoot" | "menu" => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                    if is_close {
                        cur_style = Style::default();
                    } else {
                        cur_style = sheet.compute(&tag, class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                    }
                }
                "input" if !is_close => {
                    let typ = extract_attr(attrs, "type")
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase();
                    if typ != "hidden" {
                        flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                        let mut label = if matches!(typ.as_str(), "submit" | "button" | "reset") {
                            extract_attr(attrs, "value")
                        } else {
                            None
                        };
                        if label.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true) {
                            label = extract_attr(attrs, "placeholder")
                                .or_else(|| extract_attr(attrs, "aria-label"))
                                .or_else(|| extract_attr(attrs, "title"));
                        }
                        if label.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true)
                            && !matches!(typ.as_str(), "checkbox" | "radio" | "file" | "image")
                        {
                            label = extract_attr(attrs, "value").filter(|s| !s.trim().is_empty());
                        }
                        if let Some(l) = label {
                            let clean = collapse_ws(&decode_entities(&l));
                            if !clean.is_empty() && doc.blocks.len() < MAX_BLOCKS {
                                let st = sheet.compute("input", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                                if !st.hidden {
                                    doc.blocks.push(Block::styled(
                                        BlockKind::Paragraph(format!("[ {} ]", clean)),
                                        st,
                                    ));
                                }
                            }
                        }
                    }
                }
                "textarea" if !is_close => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                    let label = extract_attr(attrs, "placeholder")
                        .or_else(|| extract_attr(attrs, "aria-label"))
                        .or_else(|| extract_attr(attrs, "title"));
                    if let Some(l) = label {
                        let clean = collapse_ws(&decode_entities(&l));
                        if !clean.is_empty() && doc.blocks.len() < MAX_BLOCKS {
                            let st = sheet.compute("textarea", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                            if !st.hidden {
                                doc.blocks.push(Block::styled(
                                    BlockKind::Paragraph(format!("[ {} ]", clean)),
                                    st,
                                ));
                            }
                        }
                    }
                    // Default textarea content is editable text, not page markup.
                    skip_tag = Some("textarea");
                }
                "meta" if !is_close => {
                    let is_refresh = extract_attr(attrs, "http-equiv")
                        .map(|v| v.trim().eq_ignore_ascii_case("refresh"))
                        .unwrap_or(false);
                    if is_refresh && doc.redirect.is_none() {
                        if let Some(content) = extract_attr(attrs, "content") {
                            let lower = content.to_ascii_lowercase();
                            if let Some(pos) = lower.find("url=") {
                                let target = decode_entities(
                                    content[pos + 4..].trim().trim_matches(|c| c == '"' || c == '\''),
                                );
                                let target = target.trim();
                                if !target.is_empty() {
                                    doc.redirect = Some(String::from(target));
                                }
                            }
                        }
                    }
                }
                "img" if !is_close => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                    let alt = extract_attr(attrs, "alt")
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| extract_attr(attrs, "aria-label"))
                        .or_else(|| extract_attr(attrs, "title"));
                    if let Some(alt) = alt {
                        let clean_alt = collapse_ws(&decode_entities(&alt));
                        if !clean_alt.is_empty() && doc.blocks.len() < MAX_BLOCKS {
                            let st = sheet.compute("img", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                            if !st.hidden {
                                doc.blocks.push(Block::styled(
                                    BlockKind::Paragraph(format!("[IMG: {}]", clean_alt)),
                                    st,
                                ));
                            }
                        }
                    }
                }
                "br" => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                }
                "hr" => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                    if doc.blocks.len() < MAX_BLOCKS {
                        let st = sheet.compute("hr", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                        doc.blocks.push(Block::styled(BlockKind::Rule, st));
                    }
                }
                "li" => {
                    if is_close {
                        flush_text(&mut doc, &mut cur_text, &cur_style, None, true, false, None);
                        in_li = false;
                        cur_style = Style::default();
                    } else {
                        flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                        in_li = true;
                        cur_style = sheet.compute("li", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                    }
                }
                "pre" | "code" => {
                    if is_close {
                        flush_text(&mut doc, &mut cur_text, &cur_style, None, false, true, None);
                        in_code = false;
                        cur_style = Style::default();
                    } else {
                        flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, false, cur_href.as_deref());
                        in_code = true;
                        cur_style = sheet.compute(&tag, class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                    }
                }
                "a" => {
                    if is_close {
                        let had_text = !cur_text.trim().is_empty();
                        flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                        if !had_text && !cur_style.hidden && doc.blocks.len() < MAX_BLOCKS {
                            if let (Some(href), Some(label)) = (cur_href.as_ref(), cur_aria.as_ref()) {
                                let clean = collapse_ws(&decode_entities(label));
                                if !clean.is_empty() {
                                    doc.blocks.push(Block::styled(
                                        BlockKind::Link {
                                            text: clean,
                                            href: href.clone(),
                                        },
                                        cur_style,
                                    ));
                                }
                            }
                        }
                        cur_href = None;
                        cur_aria = None;
                        cur_style = Style::default();
                    } else if let Some(href) = extract_attr(attrs, "href") {
                        let href = decode_entities(&href);
                        let href = href.trim();
                        if !href.is_empty() {
                            flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, None);
                            cur_href = Some(String::from(href));
                            cur_aria = extract_attr(attrs, "aria-label").or_else(|| extract_attr(attrs, "title"));
                            cur_style = sheet.compute("a", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                        }
                    }
                }
                _ => {}
            }
        } else if skip_tag.is_some() {
            i += 1;
        } else {
            let next_lt = input[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            if in_title || !input[i..next_lt].trim().is_empty() || !cur_text.is_empty() {
                cur_text.push_str(&input[i..next_lt]);
            }
            i = next_lt;
        }
    }

    if !in_title {
        flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
    }
    doc
}