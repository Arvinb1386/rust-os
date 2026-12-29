//! Lightweight DOM tree, tolerant HTML parser/serializer, CSS renderer and script
//! extractor for the Allin OS Browser. Pure safe Rust (no_std + alloc).

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use super::css::{Style, Stylesheet};
use super::html::{self, Block, BlockKind, Document};

const MAX_BLOCKS: usize = 1200;

const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
    "source", "track", "wbr",
];

const BLOCK_TAGS: &[&str] = &[
    "p", "div", "section", "article", "header", "footer", "main", "nav", "aside", "blockquote",
    "table", "tr", "td", "th", "figure", "figcaption", "dl", "dt", "dd", "address", "details",
    "summary", "center", "fieldset", "legend", "form", "caption", "thead", "tbody", "tfoot",
    "menu", "body", "html", "noscript", "ul", "ol", "option", "select", "dialog", "hgroup",
];

fn is_void(tag: &str) -> bool {
    VOID_TAGS.contains(&tag)
}

pub struct Node {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<usize>,
    pub parent: Option<usize>,
    pub text: String,
}

pub struct Dom {
    pub nodes: Vec<Node>,
    pub root: usize,
}

pub type DomRef = Rc<RefCell<Dom>>;

fn find_tag_end(html: &str, start: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote = 0u8;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i - start);
        }
        i += 1;
    }
    None
}

fn find_ci(hay: &str, from: usize, pat: &str) -> Option<usize> {
    let h = hay.as_bytes();
    let p = pat.as_bytes();
    if p.is_empty() || from + p.len() > h.len() {
        return None;
    }
    let first = p[0].to_ascii_lowercase();
    let mut i = from;
    while i + p.len() <= h.len() {
        if h[i].to_ascii_lowercase() == first {
            let mut ok = true;
            for j in 1..p.len() {
                if h[i + j].to_ascii_lowercase() != p[j].to_ascii_lowercase() {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn split_tag_name(body: &str) -> (&str, &str) {
    match body.find(|c: char| c.is_ascii_whitespace() || c == '/') {
        Some(p) => (&body[..p], &body[p..]),
        None => (body, ""),
    }
}

fn parse_attrs(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        while i < n && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let name_start = i;
        while i < n && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' && bytes[i] != b'>' {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = raw[name_start..i].to_ascii_lowercase();
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < n && bytes[i] == b'=' {
            i += 1;
            while i < n && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < n && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let vs = i;
                while i < n && bytes[i] != q {
                    i += 1;
                }
                value = html::decode_entities(&raw[vs..i]);
                if i < n {
                    i += 1;
                }
            } else {
                let vs = i;
                while i < n && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = html::decode_entities(&raw[vs..i]);
            }
        }
        if !name.is_empty() && !out.iter().any(|(k, _)| *k == name) {
            out.push((name, value));
        }
    }
    out
}

fn auto_close(dom: &mut Dom, stack: &mut Vec<usize>, new_tag: &str) {
    loop {
        if stack.len() <= 1 {
            return;
        }
        let top_tag = dom.nodes[*stack.last().unwrap()].tag.clone();
        let should_pop = match new_tag {
            "li" => top_tag == "li",
            "dt" | "dd" => top_tag == "dt" || top_tag == "dd",
            "option" => top_tag == "option",
            "tr" => matches!(top_tag.as_str(), "td" | "th" | "tr"),
            "td" | "th" => matches!(top_tag.as_str(), "td" | "th"),
            "body" => top_tag == "head",
            "p" => top_tag == "p",
            t if BLOCK_TAGS.contains(&t) => top_tag == "p",
            _ => false,
        };
        if should_pop {
            stack.pop();
        } else {
            return;
        }
    }
}

fn escape_text(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn escape_attr(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
}

impl Dom {
    fn new_node(&mut self, tag: &str, text: &str) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node {
            tag: String::from(tag),
            attrs: Vec::new(),
            children: Vec::new(),
            parent: None,
            text: String::from(text),
        });
        id
    }

    fn attach(&mut self, parent: usize, child: usize) {
        self.nodes[child].parent = Some(parent);
        self.nodes[parent].children.push(child);
    }

    fn detach(&mut self, node: usize) {
        if let Some(p) = self.nodes[node].parent.take() {
            if p != node {
                self.nodes[p].children.retain(|&c| c != node);
            }
        }
    }

    /// Parses an HTML document into a fresh DOM tree.
    pub fn parse(html_text: &str) -> Dom {
        let mut dom = Dom {
            nodes: Vec::new(),
            root: 0,
        };
        let root = dom.new_node("#document", "");
        dom.root = root;
        dom.parse_into(root, html_text);
        dom
    }

    fn parse_into(&mut self, parent: usize, html_text: &str) {
        let bytes = html_text.as_bytes();
        let n = bytes.len();
        let mut i = 0usize;
        let mut stack: Vec<usize> = vec![parent];
        while i < n {
            if bytes[i] == b'<' {
                if html_text[i..].starts_with("<!--") {
                    if let Some(end) = html_text[i + 4..].find("-->") {
                        i += 4 + end + 3;
                        continue;
                    }
                    break;
                }
                if html_text[i..].starts_with("<!") || html_text[i..].starts_with("<?") {
                    if let Some(gt) = html_text[i..].find('>') {
                        i += gt + 1;
                        continue;
                    }
                    break;
                }
                let Some(gt_rel) = find_tag_end(html_text, i + 1) else {
                    break;
                };
                let raw = &html_text[i + 1..i + 1 + gt_rel];
                i = i + gt_rel + 2;
                let raw_trim = raw.trim();
                if raw_trim.is_empty() {
                    continue;
                }
                if let Some(close) = raw_trim.strip_prefix('/') {
                    let name = close
                        .split(|c: char| c.is_ascii_whitespace())
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if name.is_empty() {
                        continue;
                    }
                    if let Some(pos) = stack.iter().rposition(|&id| self.nodes[id].tag == name) {
                        if pos > 0 {
                            stack.truncate(pos);
                        }
                    }
                    continue;
                }
                let self_closing = raw_trim.ends_with('/');
                let body = if self_closing {
                    raw_trim[..raw_trim.len() - 1].trim_end()
                } else {
                    raw_trim
                };
                let (name, attrs_str) = split_tag_name(body);
                let tag = name.to_ascii_lowercase();
                if tag.is_empty() {
                    continue;
                }
                auto_close(self, &mut stack, &tag);
                let attrs = parse_attrs(attrs_str);

                if matches!(
                    tag.as_str(),
                    "script" | "style" | "title" | "textarea" | "xmp" | "iframe" | "noembed"
                        | "noframes" | "plaintext"
                ) {
                    let el = self.new_node(&tag, "");
                    self.nodes[el].attrs = attrs;
                    let cur = *stack.last().unwrap();
                    self.attach(cur, el);
                    if tag == "plaintext" {
                        let rest = String::from(&html_text[i..]);
                        if !rest.is_empty() {
                            let t = self.new_node("#text", &rest);
                            self.attach(el, t);
                        }
                        break;
                    }
                    let close_pat = format!("</{}", tag);
                    let mut content_end = n;
                    let mut next_i = n;
                    let mut search_from = i;
                    while let Some(rel) = find_ci(html_text, search_from, &close_pat) {
                        let after = rel + close_pat.len();
                        let next_ok = after >= n
                            || match bytes[after] {
                                b'>' | b'/' => true,
                                b => b.is_ascii_whitespace(),
                            };
                        if next_ok {
                            content_end = rel;
                            next_i = html_text[after..]
                                .find('>')
                                .map(|g| after + g + 1)
                                .unwrap_or(n);
                            break;
                        }
                        search_from = after;
                    }
                    let content = &html_text[i..content_end];
                    let decoded = if tag == "title" || tag == "textarea" {
                        html::decode_entities(content)
                    } else {
                        String::from(content)
                    };
                    if !decoded.is_empty() {
                        let t = self.new_node("#text", &decoded);
                        self.attach(el, t);
                    }
                    i = next_i;
                    continue;
                }

                let el = self.new_node(&tag, "");
                self.nodes[el].attrs = attrs;
                let cur = *stack.last().unwrap();
                self.attach(cur, el);
                if !is_void(&tag) && !self_closing {
                    stack.push(el);
                }
                continue;
            }
            let next = html_text[i..].find('<').map(|p| i + p).unwrap_or(n);
            let raw = &html_text[i..next];
            if !raw.is_empty() {
                let decoded = html::decode_entities(raw);
                let t = self.new_node("#text", &decoded);
                let cur = *stack.last().unwrap();
                self.attach(cur, t);
            }
            i = next;
        }
    }

    /// Parses an HTML fragment and appends the resulting nodes as children of parent.
    pub fn append_html_fragment(&mut self, parent: usize, html_text: &str) {
        let mut frag = Dom::parse(html_text);
        let kids: Vec<usize> = frag.nodes[frag.root].children.clone();
        for k in kids {
            self.import_node(parent, &mut frag, k);
        }
    }

    fn import_node(&mut self, parent: usize, src: &mut Dom, src_id: usize) {
        let tag = src.nodes[src_id].tag.clone();
        let text = src.nodes[src_id].text.clone();
        let attrs = src.nodes[src_id].attrs.clone();
        let children = src.nodes[src_id].children.clone();
        let new_id = self.new_node(&tag, &text);
        self.nodes[new_id].attrs = attrs;
        self.attach(parent, new_id);
        for c in children {
            self.import_node(new_id, src, c);
        }
    }

    pub fn create_element(&mut self, tag: &str) -> usize {
        self.new_node(&tag.to_ascii_lowercase(), "")
    }

    pub fn create_text(&mut self, text: &str) -> usize {
        self.new_node("#text", text)
    }

    pub fn append_child(&mut self, parent: usize, child: usize) {
        if child == parent || self.is_ancestor(child, parent) {
            return;
        }
        self.detach(child);
        self.attach(parent, child);
    }

    pub fn insert_before(&mut self, parent: usize, new_node: usize, before: usize) {
        if new_node == before || new_node == parent || self.is_ancestor(new_node, parent) {
            return;
        }
        self.detach(new_node);
        self.nodes[new_node].parent = Some(parent);
        let kids = &mut self.nodes[parent].children;
        if let Some(pos) = kids.iter().position(|&c| c == before) {
            kids.insert(pos, new_node);
        } else {
            kids.push(new_node);
        }
    }

    fn is_ancestor(&self, maybe_ancestor: usize, node: usize) -> bool {
        let mut cur = self.nodes[node].parent;
        let mut guard = 0;
        while let Some(p) = cur {
            if p == maybe_ancestor {
                return true;
            }
            cur = self.nodes[p].parent;
            guard += 1;
            if guard > 4096 {
                break;
            }
        }
        false
    }

    pub fn remove_node(&mut self, node: usize) {
        if node == self.root {
            return;
        }
        self.detach(node);
    }

    pub fn tag(&self, node: usize) -> &str {
        &self.nodes[node].tag
    }

    pub fn get_attr(&self, node: usize, name: &str) -> Option<String> {
        let n = &self.nodes[node];
        n.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }

    pub fn has_attr(&self, node: usize, name: &str) -> bool {
        self.nodes[node].attrs.iter().any(|(k, _)| k == name)
    }

    pub fn set_attr(&mut self, node: usize, name: &str, value: &str) {
        if node == self.root || self.nodes[node].tag == "#text" {
            return;
        }
        let name = name.to_ascii_lowercase();
        let n = &mut self.nodes[node];
        if let Some(slot) = n.attrs.iter_mut().find(|(k, _)| *k == name) {
            slot.1 = String::from(value);
        } else {
            n.attrs.push((name, String::from(value)));
        }
    }

    pub fn remove_attr(&mut self, node: usize, name: &str) {
        let name = name.to_ascii_lowercase();
        self.nodes[node].attrs.retain(|(k, _)| *k != name);
    }

    pub fn text_content(&self, node: usize) -> String {
        let mut out = String::new();
        // Raw-text elements (script/style) return their own text; ancestors skip them.
        if matches!(self.nodes[node].tag.as_str(), "script" | "style" | "template") {
            for &c in &self.nodes[node].children {
                if self.nodes[c].tag == "#text" {
                    out.push_str(&self.nodes[c].text);
                }
            }
            return out;
        }
        self.collect_text(node, &mut out);
        out
    }

    fn collect_text(&self, node: usize, out: &mut String) {
        let n = &self.nodes[node];
        if n.tag == "#text" {
            out.push_str(&n.text);
            return;
        }
        if matches!(n.tag.as_str(), "script" | "style" | "template") {
            return;
        }
        for &c in &n.children {
            self.collect_text(c, out);
        }
    }

    pub fn set_text_content(&mut self, node: usize, text: &str) {
        if self.nodes[node].tag == "#text" {
            self.nodes[node].text = String::from(text);
            return;
        }
        let kids = core::mem::take(&mut self.nodes[node].children);
        for k in kids {
            self.nodes[k].parent = None;
        }
        if !text.is_empty() {
            let t = self.create_text(text);
            self.attach(node, t);
        }
    }

    /// Replaces the children of node with a parsed HTML fragment (innerHTML setter).
    pub fn set_html(&mut self, node: usize, html_text: &str) {
        if self.nodes[node].tag == "#text" {
            self.nodes[node].text = String::from(html_text);
            return;
        }
        let kids = core::mem::take(&mut self.nodes[node].children);
        for k in kids {
            self.nodes[k].parent = None;
        }
        self.append_html_fragment(node, html_text);
    }

    pub fn inner_html(&self, node: usize) -> String {
        let mut out = String::new();
        for &c in &self.nodes[node].children {
            self.serialize(c, &mut out);
        }
        out
    }

    pub fn outer_html(&self, node: usize) -> String {
        let mut out = String::new();
        self.serialize(node, &mut out);
        out
    }

    fn serialize(&self, node: usize, out: &mut String) {
        let n = &self.nodes[node];
        if n.tag == "#text" {
            escape_text(&n.text, out);
            return;
        }
        if n.tag == "#document" {
            for &c in &n.children {
                self.serialize(c, out);
            }
            return;
        }
        out.push('<');
        out.push_str(&n.tag);
        for (k, v) in &n.attrs {
            out.push(' ');
            out.push_str(k);
            out.push_str("=\"");
            escape_attr(v, out);
            out.push('"');
        }
        out.push('>');
        if is_void(&n.tag) {
            return;
        }
        if n.tag == "script" || n.tag == "style" {
            for &c in &n.children {
                if self.nodes[c].tag == "#text" {
                    out.push_str(&self.nodes[c].text);
                }
            }
        } else {
            for &c in &n.children {
                self.serialize(c, out);
            }
        }
        out.push_str("</");
        out.push_str(&n.tag);
        out.push('>');
    }

    pub fn element_children(&self, node: usize) -> Vec<usize> {
        self.nodes[node]
            .children
            .iter()
            .copied()
            .filter(|&c| self.nodes[c].tag != "#text")
            .collect()
    }

    pub fn body(&self) -> usize {
        for (id, n) in self.nodes.iter().enumerate() {
            if n.tag == "body" {
                return id;
            }
        }
        for (id, n) in self.nodes.iter().enumerate() {
            if n.tag == "html" {
                return id;
            }
        }
        self.root
    }

    pub fn document_title(&self) -> String {
        for (id, n) in self.nodes.iter().enumerate() {
            if n.tag == "title" {
                return html::collapse_ws(&self.text_content(id));
            }
        }
        String::new()
    }

    pub fn set_document_title(&mut self, title: &str) {
        let existing = self.nodes.iter().position(|n| n.tag == "title");
        if let Some(id) = existing {
            self.set_text_content(id, title);
            return;
        }
        let head = self.nodes.iter().position(|n| n.tag == "head");
        let parent = match head {
            Some(h) => h,
            None => {
                let html_el = self.nodes.iter().position(|n| n.tag == "html");
                match html_el {
                    Some(h) => h,
                    None => self.root,
                }
            }
        };
        let t = self.create_element("title");
        let txt = self.create_text(title);
        self.attach(t, txt);
        let first = self.nodes[parent].children.first().copied();
        if let Some(f) = first {
            self.insert_before(parent, t, f);
        } else {
            self.attach(parent, t);
        }
    }

    pub fn find_by_id(&self, id: &str) -> Option<usize> {
        self.nodes
            .iter()
            .position(|n| n.tag != "#text" && n.tag != "#document" && n.attrs.iter().any(|(k, v)| k == "id" && v == id))
    }

    pub fn elements_in(&self, root: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            let tag = self.nodes[id].tag.as_str();
            if tag != "#text" && tag != "#document" {
                out.push(id);
            }
            for &c in self.nodes[id].children.iter().rev() {
                if self.nodes[c].tag != "#text" {
                    stack.push(c);
                }
            }
        }
        out
    }

    pub fn by_tag(&self, root: usize, tag: &str) -> Vec<usize> {
        let want = tag.to_ascii_lowercase();
        self.elements_in(root)
            .into_iter()
            .filter(|&id| self.nodes[id].tag == want)
            .collect()
    }

    pub fn by_class(&self, root: usize, class: &str) -> Vec<usize> {
        self.elements_in(root)
            .into_iter()
            .filter(|&id| self.class_list_has(id, class))
            .collect()
    }

    pub fn class_list(&self, node: usize) -> Vec<String> {
        self.get_attr(node, "class")
            .map(|c| c.split_whitespace().map(String::from).collect())
            .unwrap_or_default()
    }

    pub fn class_list_has(&self, node: usize, class: &str) -> bool {
        self.get_attr(node, "class")
            .map(|c| c.split_whitespace().any(|x| x == class))
            .unwrap_or(false)
    }

    pub fn query_selector(&self, root: usize, selector: &str) -> Option<usize> {
        self.query_selector_all(root, selector).into_iter().next()
    }

    pub fn query_selector_all(&self, root: usize, selector: &str) -> Vec<usize> {
        let mut out = Vec::new();
        for part in selector.split(',') {
            let sel = part.trim();
            if sel.is_empty() {
                continue;
            }
            for id in self.elements_in(root) {
                if self.matches_selector(id, sel) && !out.contains(&id) {
                    out.push(id);
                }
            }
        }
        out
    }

    pub fn matches_selector(&self, node: usize, selector: &str) -> bool {
        let parts: Vec<&str> = selector
            .split_whitespace()
            .filter(|p| *p != ">")
            .collect();
        if parts.is_empty() {
            return false;
        }
        if !self.compound_matches(node, parts[parts.len() - 1]) {
            return false;
        }
        let mut cur = node;
        let mut idx = parts.len() as isize - 2;
        while idx >= 0 {
            let want = parts[idx as usize];
            let mut found = false;
            let mut p = self.nodes[cur].parent;
            let mut guard = 0;
            while let Some(pid) = p {
                if self.compound_matches(pid, want) {
                    cur = pid;
                    found = true;
                    break;
                }
                p = self.nodes[pid].parent;
                guard += 1;
                if guard > 4096 {
                    break;
                }
            }
            if !found {
                return false;
            }
            idx -= 1;
        }
        true
    }

    fn compound_matches(&self, node: usize, comp: &str) -> bool {
        let tag = self.nodes[node].tag.as_str();
        if tag == "#text" || tag == "#document" {
            return false;
        }
        let bytes = comp.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && !matches!(bytes[i], b'#' | b'.' | b'[') {
            i += 1;
        }
        let want_tag = &comp[..i];
        if !want_tag.is_empty() && want_tag != "*" && !want_tag.eq_ignore_ascii_case(tag) {
            return false;
        }
        while i < bytes.len() {
            match bytes[i] {
                b'#' => {
                    let s = i + 1;
                    let mut e = s;
                    while e < bytes.len() && !matches!(bytes[e], b'#' | b'.' | b'[') {
                        e += 1;
                    }
                    if self.get_attr(node, "id").as_deref() != Some(&comp[s..e]) {
                        return false;
                    }
                    i = e;
                }
                b'.' => {
                    let s = i + 1;
                    let mut e = s;
                    while e < bytes.len() && !matches!(bytes[e], b'#' | b'.' | b'[') {
                        e += 1;
                    }
                    if !self.class_list_has(node, &comp[s..e]) {
                        return false;
                    }
                    i = e;
                }
                b'[' => {
                    let Some(rel) = comp[i..].find(']') else {
                        return false;
                    };
                    let inner = &comp[i + 1..i + rel];
                    let (name, val) = match inner.find('=') {
                        Some(p) => (
                            inner[..p].trim(),
                            Some(inner[p + 1..].trim().trim_matches(|c| c == '"' || c == '\'')),
                        ),
                        None => (inner.trim(), None),
                    };
                    let Some(actual) = self.get_attr(node, name) else {
                        return false;
                    };
                    if let Some(v) = val {
                        if actual != v {
                            return false;
                        }
                    }
                    i += rel + 1;
                }
                _ => i += 1,
            }
        }
        true
    }

    /// Extracts the text of every style element in document order.
    pub fn collect_css(&self) -> String {
        let mut css = String::new();
        for (id, n) in self.nodes.iter().enumerate() {
            if n.tag == "style" {
                css.push_str(&self.text_content(id));
                css.push('\n');
            }
        }
        css
    }
}

// ---------------------------------------------------------------------------
// Script extraction
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum ScriptItem {
    Inline(String),
    External(String),
}

fn is_js_type(ty: &str) -> bool {
    let t = ty.trim().to_ascii_lowercase();
    if t.is_empty() {
        return true;
    }
    let t = t.split(';').next().unwrap_or("").trim();
    matches!(
        t,
        "text/javascript" | "application/javascript" | "application/x-javascript" | "text/ecmascript"
            | "application/ecmascript" | "module" | "text/jscript" | "text/livescript"
    )
}

/// Collects classic script elements in document order. Inline scripts are returned
/// as-is; external ones (with a `src` attribute) are returned as `External(url)`.
pub fn extract_scripts(dom: &Dom) -> Vec<ScriptItem> {
    let mut out = Vec::new();
    for id in dom.elements_in(dom.root) {
        let n = &dom.nodes[id];
        if n.tag != "script" {
            continue;
        }
        if let Some(ty) = dom.get_attr(id, "type") {
            if !is_js_type(&ty) {
                continue;
            }
        }
        if let Some(src) = dom.get_attr(id, "src") {
            let src = src.trim();
            if !src.is_empty() {
                out.push(ScriptItem::External(String::from(src)));
            }
            continue;
        }
        let code = dom.text_content(id);
        if !code.trim().is_empty() {
            out.push(ScriptItem::Inline(code));
        }
        if out.len() >= 24 {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// DOM -> styled blocks renderer (uses the existing CSS engine)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RunState {
    style: Style,
    heading: Option<u8>,
    li: bool,
    code: bool,
    href: Option<(String, usize)>,
    click: Option<usize>,
    aria: Option<String>,
}

impl RunState {
    fn new() -> Self {
        Self {
            style: Style::default(),
            heading: None,
            li: false,
            code: false,
            href: None,
            click: None,
            aria: None,
        }
    }
}

struct Renderer<'a> {
    dom: &'a Dom,
    sheet: Stylesheet,
    doc: Document,
    text: String,
    run: RunState,
}

impl<'a> Renderer<'a> {
    fn computed(&self, node: usize, tag: &str) -> Style {
        let class = self.dom.get_attr(node, "class");
        let id = self.dom.get_attr(node, "id");
        let inline = self.dom.get_attr(node, "style");
        self.sheet
            .compute(tag, class.as_deref(), id.as_deref(), inline.as_deref())
    }

    fn flush(&mut self) {
        if self.text.is_empty() {
            return;
        }
        let raw = core::mem::take(&mut self.text);
        let st = self.run.style;
        if st.hidden || self.doc.blocks.len() >= MAX_BLOCKS {
            return;
        }
        let clean: String = if self.run.code {
            String::from(raw.trim_matches('\n').trim_matches('\r'))
        } else {
            html::collapse_ws(&raw)
        };
        if clean.is_empty() {
            return;
        }
        let block = if let Some((href, node)) = self.run.href.clone() {
            Block::styled(BlockKind::Link { text: clean, href }, st).with_node(node)
        } else if let Some(lvl) = self.run.heading {
            Block::styled(BlockKind::Heading(lvl, clean), st)
        } else if let Some(click) = self.run.click {
            Block::styled(
                BlockKind::Link {
                    text: clean,
                    href: String::new(),
                },
                st,
            )
            .with_node(click)
        } else if self.run.li {
            Block::styled(BlockKind::ListItem(clean), st)
        } else if self.run.code {
            Block::styled(BlockKind::Code(clean), st)
        } else {
            Block::styled(BlockKind::Paragraph(clean), st)
        };
        self.doc.blocks.push(block);
    }

    fn push_block(&mut self, block: Block) {
        if self.doc.blocks.len() < MAX_BLOCKS && !block.style.hidden {
            self.doc.blocks.push(block);
        }
    }

    fn walk(&mut self, node: usize) {
        for c in self.dom.nodes[node].children.clone() {
            self.visit(c);
        }
    }

    fn visit(&mut self, id: usize) {
        let tag = self.dom.nodes[id].tag.clone();
        match tag.as_str() {
            "#text" => {
                let t = self.dom.nodes[id].text.clone();
                self.text.push_str(&t);
            }
            "#document" => self.walk(id),
            "script" | "style" | "template" | "svg" | "title" | "link" | "base" | "head" => {
                if tag == "head" {
                    self.walk(id);
                }
            }
            "meta" => self.handle_meta(id),
            "br" => self.flush(),
            "hr" => {
                self.flush();
                let st = self.computed(id, "hr");
                self.push_block(Block::styled(BlockKind::Rule, st).with_node(id));
            }
            "img" => {
                self.flush();
                self.handle_img(id);
            }
            "input" => {
                self.flush();
                self.handle_input(id);
            }
            "textarea" => {
                self.flush();
                self.handle_textarea(id);
            }
            "button" => {
                self.flush();
                let st = self.computed(id, "button");
                if !st.hidden {
                    let saved = self.run.clone();
                    self.run.style = st;
                    self.run.heading = None;
                    self.run.li = false;
                    self.run.code = false;
                    self.run.href = None;
                    self.run.click = Some(id);
                    self.walk(id);
                    self.flush();
                    self.run = saved;
                }
            }
            "a" => self.handle_anchor(id),
            "code" | "pre" => {
                self.flush();
                let st = self.computed(id, &tag);
                if !st.hidden {
                    let saved = self.run.clone();
                    self.run.style = st;
                    self.run.heading = None;
                    self.run.li = false;
                    self.run.code = true;
                    self.run.href = None;
                    self.run.click = None;
                    self.walk(id);
                    self.flush();
                    self.run = saved;
                }
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.flush();
                let lvl = tag.as_bytes()[1].saturating_sub(b'0');
                let st = self.computed(id, &tag);
                if !st.hidden {
                    let saved = self.run.clone();
                    self.run.style = st;
                    self.run.heading = Some(lvl);
                    self.run.li = false;
                    self.run.code = false;
                    self.run.href = None;
                    self.run.click = None;
                    self.walk(id);
                    self.flush();
                    self.run = saved;
                }
            }
            "li" => {
                self.flush();
                let st = self.computed(id, "li");
                if !st.hidden {
                    let saved = self.run.clone();
                    self.run.style = st;
                    self.run.heading = None;
                    self.run.li = true;
                    self.run.code = false;
                    self.run.href = None;
                    self.run.click = None;
                    self.walk(id);
                    self.flush();
                    self.run = saved;
                }
            }
            t if BLOCK_TAGS.contains(&t) => {
                self.flush();
                let st = self.computed(id, &t);
                if !st.hidden {
                    let saved = self.run.clone();
                    self.run.style = st;
                    self.run.heading = None;
                    self.run.li = false;
                    self.run.code = false;
                    self.run.href = None;
                    self.run.click = None;
                    self.walk(id);
                    self.flush();
                    self.run = saved;
                }
            }
            _ => {
                let st = self.computed(id, &tag);
                if st.hidden {
                    return;
                }
                let saved = self.run.clone();
                let mut merged = saved.clone();
                merged.style.merge_from(&st);
                self.run = merged;
                self.walk(id);
                self.run = saved;
            }
        }
    }

    fn handle_meta(&mut self, id: usize) {
        let is_refresh = self
            .dom
            .get_attr(id, "http-equiv")
            .map(|v| v.trim().eq_ignore_ascii_case("refresh"))
            .unwrap_or(false);
        if is_refresh && self.doc.redirect.is_none() {
            if let Some(content) = self.dom.get_attr(id, "content") {
                let lower = content.to_ascii_lowercase();
                if let Some(pos) = lower.find("url=") {
                    let target = html::decode_entities(
                        content[pos + 4..].trim().trim_matches(|c| c == '"' || c == '\''),
                    );
                    let target = target.trim();
                    if !target.is_empty() {
                        self.doc.redirect = Some(String::from(target));
                    }
                }
            }
        }
    }

    fn handle_img(&mut self, id: usize) {
        let alt = self
            .dom
            .get_attr(id, "alt")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.dom.get_attr(id, "aria-label"))
            .or_else(|| self.dom.get_attr(id, "title"));
        if let Some(alt) = alt {
            let clean = html::collapse_ws(&html::decode_entities(&alt));
            if !clean.is_empty() {
                let st = self.computed(id, "img");
                self.push_block(Block::styled(
                    BlockKind::Paragraph(format!("[IMG: {}]", clean)),
                    st,
                ));
            }
        }
    }

    fn handle_input(&mut self, id: usize) {
        let typ = self
            .dom
            .get_attr(id, "type")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if typ == "hidden" {
            return;
        }
        let mut label = if matches!(typ.as_str(), "submit" | "button" | "reset") {
            self.dom.get_attr(id, "value")
        } else {
            None
        };
        if label.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true) {
            label = self
                .dom
                .get_attr(id, "placeholder")
                .or_else(|| self.dom.get_attr(id, "aria-label"))
                .or_else(|| self.dom.get_attr(id, "title"));
        }
        if label.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true)
            && !matches!(typ.as_str(), "checkbox" | "radio" | "file" | "image")
        {
            label = self.dom.get_attr(id, "value").filter(|s| !s.trim().is_empty());
        }
        if let Some(l) = label {
            let clean = html::collapse_ws(&html::decode_entities(&l));
            if !clean.is_empty() {
                let st = self.computed(id, "input");
                let text = format!("[ {} ]", clean);
                if matches!(typ.as_str(), "submit" | "button" | "reset") {
                    self.push_block(
                        Block::styled(
                            BlockKind::Link {
                                text,
                                href: String::new(),
                            },
                            st,
                        )
                        .with_node(id),
                    );
                } else {
                    self.push_block(Block::styled(BlockKind::Paragraph(text), st));
                }
            }
        }
    }

    fn handle_textarea(&mut self, id: usize) {
        let label = self
            .dom
            .get_attr(id, "placeholder")
            .or_else(|| self.dom.get_attr(id, "aria-label"))
            .or_else(|| self.dom.get_attr(id, "title"));
        if let Some(l) = label {
            let clean = html::collapse_ws(&html::decode_entities(&l));
            if !clean.is_empty() {
                let st = self.computed(id, "textarea");
                self.push_block(Block::styled(
                    BlockKind::Paragraph(format!("[ {} ]", clean)),
                    st,
                ));
            }
        }
    }

    fn handle_anchor(&mut self, id: usize) {
        let href = self
            .dom
            .get_attr(id, "href")
            .map(|h| String::from(h.trim()))
            .filter(|h| !h.is_empty());
        let has_click = self.dom.has_attr(id, "onclick");
        if let Some(href) = href {
            self.flush();
            let st = self.computed(id, "a");
            if st.hidden {
                return;
            }
            let saved = self.run.clone();
            let before = self.doc.blocks.len();
            self.run.style = st;
            self.run.heading = None;
            self.run.li = false;
            self.run.code = false;
            self.run.href = Some((href, id));
            self.run.click = None;
            self.run.aria = self
                .dom
                .get_attr(id, "aria-label")
                .or_else(|| self.dom.get_attr(id, "title"));
            self.walk(id);
            let had_any = self.doc.blocks.len() > before || !self.text.trim().is_empty();
            self.flush();
            if !had_any {
                if let (Some((href2, _)), Some(label)) = (self.run.href.clone(), self.run.aria.clone()) {
                    let clean = html::collapse_ws(&label);
                    if !clean.is_empty() {
                        self.push_block(
                            Block::styled(BlockKind::Link { text: clean, href: href2 }, st)
                                .with_node(id),
                        );
                    }
                }
            }
            self.run = saved;
        } else if has_click {
            self.flush();
            let saved = self.run.clone();
            self.run.click = Some(id);
            self.walk(id);
            self.flush();
            self.run = saved;
        } else {
            self.walk(id);
        }
    }
}

/// Renders the DOM to styled blocks using embedded style elements plus optional CSS.
pub fn render(dom: &Dom, extra_css: Option<&str>) -> Document {
    let mut sheet = Stylesheet::default();
    sheet.parse(&dom.collect_css());
    if let Some(css) = extra_css {
        sheet.parse(css);
    }
    let html_st = sheet.compute("html", None, None, None);
    let body_st = sheet.compute("body", None, None, None);
    let mut doc = Document {
        title: dom.document_title(),
        page_bg: body_st.bg.or(html_st.bg),
        page_fg: body_st.fg.or(html_st.fg),
        blocks: Vec::new(),
        redirect: None,
    };
    {
        let body_id = dom.body();
        if dom.tag(body_id) == "body" {
            let class = dom.get_attr(body_id, "class");
            let id = dom.get_attr(body_id, "id");
            let inline = dom.get_attr(body_id, "style");
            let bst = sheet.compute("body", class.as_deref(), id.as_deref(), inline.as_deref());
            if bst.bg.is_some() {
                doc.page_bg = bst.bg;
            }
            if bst.fg.is_some() {
                doc.page_fg = bst.fg;
            }
        }
    }
    let mut r = Renderer {
        dom,
        sheet,
        doc,
        text: String::new(),
        run: RunState::new(),
    };
    r.walk(dom.root);
    r.flush();
    r.doc
}