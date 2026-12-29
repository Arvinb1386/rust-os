//! Pure safe-Rust HTML + CSS tokenizer & block-document parser (inspired by Southstar Browser).
//!
//! Collects `<style>` blocks, matches selectors (`*`, `tag`, `.class`, `#id`, inline `style`),
//! and produces styled display blocks (`Heading`, `Paragraph`, `Link`, `ListItem`, `Code`, `Rule`)
//! with zero `unsafe`.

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
}

impl Block {
    pub fn plain(kind: BlockKind) -> Self {
        Self {
            kind,
            style: Style::default(),
        }
    }

    pub fn styled(kind: BlockKind, style: Style) -> Self {
        Self { kind, style }
    }
}

#[derive(Clone, Debug)]
pub struct Document {
    pub title: String,
    pub page_bg: Option<u32>,
    pub page_fg: Option<u32>,
    pub blocks: Vec<Block>,
}

fn decode_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            let repl = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" | "#39" => Some('\''),
                "nbsp" => Some(' '),
                "ndash" | "mdash" => Some('-'),
                _ => None,
            };
            if let Some(ch) = repl {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::new();
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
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

fn extract_attr(attrs: &str, key: &str) -> Option<String> {
    let lower = attrs.to_ascii_lowercase();
    let needle = alloc::format!("{}=", key);
    let idx = lower.find(&needle)?;
    let val = attrs[idx + needle.len()..].trim_start();
    if let Some(q) = val.chars().next() {
        if q == '"' || q == '\'' {
            let inner = &val[1..];
            let end = inner.find(q)?;
            return Some(String::from(&inner[..end]));
        }
    }
    let end = val
        .find(|c: char| c.is_ascii_whitespace() || c == '>')
        .unwrap_or(val.len());
    Some(String::from(&val[..end]))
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
                if !href.is_empty() && urls.len() < 3 {
                    urls.push(href);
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
        if style.hidden {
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

    while i < bytes.len() && doc.blocks.len() < 400 {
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

            if !is_close && matches!(tag.as_str(), "script" | "style" | "noscript" | "svg") {
                skip_tag = Some(match tag.as_str() {
                    "script" => "script",
                    "style" => "style",
                    "noscript" => "noscript",
                    _ => "svg",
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
                | "aside" | "blockquote" | "table" | "tr" | "td" | "th" | "button" => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                    if is_close {
                        cur_style = Style::default();
                    } else {
                        cur_style = sheet.compute(&tag, class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                    }
                }
                "img" if !is_close => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                    if let Some(alt) = extract_attr(attrs, "alt") {
                        let clean_alt = collapse_ws(&decode_entities(&alt));
                        if !clean_alt.is_empty() {
                            let st = sheet.compute("img", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                            doc.blocks.push(Block::styled(
                                BlockKind::Paragraph(alloc::format!("[IMG: {}]", clean_alt)),
                                st,
                            ));
                        }
                    }
                }
                "br" => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                }
                "hr" => {
                    flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                    let st = sheet.compute("hr", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
                    doc.blocks.push(Block::styled(BlockKind::Rule, st));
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
                        flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, cur_href.as_deref());
                        cur_href = None;
                        cur_style = Style::default();
                    } else if let Some(href) = extract_attr(attrs, "href") {
                        flush_text(&mut doc, &mut cur_text, &cur_style, heading_level, in_li, in_code, None);
                        cur_href = Some(href);
                        cur_style = sheet.compute("a", class_attr.as_deref(), id_attr.as_deref(), inline_attr.as_deref());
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
