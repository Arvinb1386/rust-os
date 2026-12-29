//! Pure safe-Rust HTML tokenizer & block-document parser (inspired by Southstar Browser).
//!
//! Produces a compact sequence of display blocks (`Heading`, `Paragraph`, `Link`,
//! `ListItem`, `Code`, `Rule`) with zero `unsafe`, skipping `<script>`, `<style>`,
//! `<head>` metadata (except `<title>`), and HTML comments.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
pub enum Block {
    Heading(u8, String),
    Paragraph(String),
    Link { text: String, href: String },
    ListItem(String),
    Code(String),
    Rule,
}

#[derive(Clone, Debug)]
pub struct Document {
    pub title: String,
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
    let end = val.find(|c: char| c.is_ascii_whitespace() || c == '>').unwrap_or(val.len());
    Some(String::from(&val[..end]))
}

/// Parses an HTML document into displayable blocks using safe Rust only.
pub fn parse_html(input: &str) -> Document {
    let mut doc = Document {
        title: String::new(),
        blocks: Vec::new(),
    };

    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut cur_text = String::new();
    let mut skip_tag: Option<&'static str> = None;
    let mut in_title = false;
    let mut in_code = false;
    let mut heading_level: Option<u8> = None;
    let mut in_li = false;
    let mut cur_href: Option<String> = None;

    let flush_text = |doc: &mut Document,
                      buf: &mut String,
                      heading: Option<u8>,
                      is_li: bool,
                      is_code: bool,
                      href: Option<&str>| {
        if buf.is_empty() {
            return;
        }
        let decoded = decode_entities(buf);
        buf.clear();
        let clean = if is_code {
            decoded.trim_matches('\n').trim_matches('\r').into()
        } else {
            collapse_ws(&decoded)
        };
        if clean.is_empty() {
            return;
        }
        if let Some(url) = href {
            doc.blocks.push(Block::Link {
                text: clean,
                href: String::from(url),
            });
        } else if let Some(lvl) = heading {
            doc.blocks.push(Block::Heading(lvl, clean));
        } else if is_li {
            doc.blocks.push(Block::ListItem(clean));
        } else if is_code {
            doc.blocks.push(Block::Code(clean));
        } else {
            doc.blocks.push(Block::Paragraph(clean));
        }
    };

    while i < bytes.len() && doc.blocks.len() < 200 {
        if bytes[i] == b'<' {
            // Skip HTML comments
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
            let (tag_name_raw, attrs) = match tag_body.find(|c: char| c.is_ascii_whitespace() || c == '/') {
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
                "h1" | "h2" | "h3" | "h4" => {
                    if is_close {
                        flush_text(&mut doc, &mut cur_text, heading_level, false, false, None);
                        heading_level = None;
                    } else {
                        flush_text(&mut doc, &mut cur_text, None, in_li, in_code, cur_href.as_deref());
                        heading_level = Some(tag.as_bytes()[1].saturating_sub(b'0'));
                    }
                }
                "p" | "div" | "section" | "article" | "header" | "footer" | "tr" => {
                    flush_text(&mut doc, &mut cur_text, heading_level, in_li, in_code, cur_href.as_deref());
                }
                "br" => {
                    flush_text(&mut doc, &mut cur_text, heading_level, in_li, in_code, cur_href.as_deref());
                }
                "hr" => {
                    flush_text(&mut doc, &mut cur_text, heading_level, in_li, in_code, cur_href.as_deref());
                    doc.blocks.push(Block::Rule);
                }
                "li" => {
                    if is_close {
                        flush_text(&mut doc, &mut cur_text, None, true, false, None);
                        in_li = false;
                    } else {
                        flush_text(&mut doc, &mut cur_text, heading_level, in_li, in_code, cur_href.as_deref());
                        in_li = true;
                    }
                }
                "pre" | "code" => {
                    if is_close {
                        flush_text(&mut doc, &mut cur_text, None, false, true, None);
                        in_code = false;
                    } else {
                        flush_text(&mut doc, &mut cur_text, heading_level, in_li, false, cur_href.as_deref());
                        in_code = true;
                    }
                }
                "a" => {
                    if is_close {
                        flush_text(&mut doc, &mut cur_text, heading_level, in_li, in_code, cur_href.as_deref());
                        cur_href = None;
                    } else if let Some(href) = extract_attr(attrs, "href") {
                        flush_text(&mut doc, &mut cur_text, heading_level, in_li, in_code, None);
                        cur_href = Some(href);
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
        flush_text(&mut doc, &mut cur_text, heading_level, in_li, in_code, cur_href.as_deref());
    }
    doc
}
