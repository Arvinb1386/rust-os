//! Modular safe-Rust Web Browser app inspired by `nordstjernen-web/southstar-browser`.
//!
//! Uses Allin OS's in-tree pure-Rust HTTP/TLS stack (`crate::net::HttpJob`) with
//! a lightweight CSS parser & cascade matcher (`css.rs`), non-blocking page fetches,
//! history navigation, entity decoding, and styled box rendering.

pub mod css;
pub mod dom;
pub mod html;
pub mod js;

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::interrupts::{self, TIMER_HZ};
use crate::net::{HttpJob, JobPoll};
use crate::version;

pub use css::{Style, TextAlign};
pub use html::{Block, BlockKind};

use dom::{DomRef, ScriptItem};

pub const HOME_URL: &str = "about:home";

pub struct Browser {
    pub url_input: String,
    pub current_url: String,
    pub title: String,
    pub page_bg: Option<u32>,
    pub page_fg: Option<u32>,
    pub blocks: Vec<Block>,
    pub history: Vec<String>,
    pub scroll: usize,
    pub status: String,
    pub loading: bool,
    http: Option<HttpJob>,
    css_job: Option<HttpJob>,
    last_html: String,
    css_queue: Vec<String>,
    css_text: String,
    meta_refresh_left: u8,
    dom: Option<DomRef>,
    js: Option<js::Interp>,
    script_queue: Vec<ScriptItem>,
    script_job: Option<HttpJob>,
    scripts_ran: usize,
    http_code: u16,
    http_len: usize,
}

/// Largest index <= max that lies on a UTF-8 character boundary of s.
fn floor_char_boundary(s: &str, max: usize) -> usize {
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn url_encode_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn origin_of(url: &str) -> &str {
    let Some(after_scheme) = url.find("://").map(|i| i + 3) else {
        return url;
    };
    match url[after_scheme..].find('/') {
        Some(slash) => &url[..after_scheme + slash],
        None => url,
    }
}

pub fn resolve_url(base: &str, href: &str) -> String {
    let h = href.trim();
    if h.is_empty() || h.starts_with('#') || h.starts_with("javascript:") || h.starts_with("mailto:") {
        return String::new();
    }
    if h.starts_with("http://") || h.starts_with("https://") || h.starts_with("about:") {
        return String::from(h);
    }
    if h.starts_with("//") {
        let scheme = if base.starts_with("http://") { "http" } else { "https" };
        return format!("{}:{}", scheme, h);
    }
    if h.starts_with('/') {
        return format!("{}{}", origin_of(base), h);
    }
    // Relative path against directory of `base`.
    let base_no_q = base.split(['?', '#']).next().unwrap_or(base);
    let dir = match base_no_q.rfind('/') {
        Some(p) if p > base_no_q.find("://").map(|i| i + 2).unwrap_or(0) => &base_no_q[..p + 1],
        _ => {
            return format!("{}/{}", origin_of(base), h);
        }
    };
    format!("{}{}", dir, h)
}

impl Browser {
    pub fn new() -> Self {
        let mut b = Self {
            url_input: String::from(HOME_URL),
            current_url: String::from(HOME_URL),
            title: String::from("Allin OS Browser"),
            page_bg: None,
            page_fg: None,
            blocks: Vec::new(),
            history: Vec::new(),
            scroll: 0,
            status: String::from("Ready"),
            loading: false,
            http: None,
            css_job: None,
            last_html: String::new(),
            css_queue: Vec::new(),
            css_text: String::new(),
            meta_refresh_left: 2,
            dom: None,
            js: None,
            script_queue: Vec::new(),
            script_job: None,
            scripts_ran: 0,
            http_code: 0,
            http_len: 0,
        };
        b.load_home();
        b
    }

    fn load_home(&mut self) {
        self.title = String::from("New Tab");
        self.page_bg = None;
        self.page_fg = None;
        self.blocks = vec![
            Block::plain(BlockKind::Heading(1, format!("Allin OS Browser ({})", version::VERSION_TAG))),
            Block::plain(BlockKind::Paragraph(String::from(
                "Safe-Rust HTML + CSS engine over in-tree pure-Rust TLS/HTTPS.",
            ))),
            Block::plain(BlockKind::Rule),
            Block::plain(BlockKind::Heading(2, String::from("Quick Links"))),
            Block::plain(BlockKind::Link {
                text: String::from("Google (HTTPS)"),
                href: String::from("https://www.google.com/"),
            }),
            Block::plain(BlockKind::Link {
                text: String::from("CSS Engine Demo (about:css)"),
                href: String::from("about:css"),
            }),
            Block::plain(BlockKind::Link {
                text: String::from("example.com (HTTPS)"),
                href: String::from("https://example.com"),
            }),
            Block::plain(BlockKind::Link {
                text: String::from("example.com (HTTP)"),
                href: String::from("http://example.com"),
            }),
            Block::plain(BlockKind::Link {
                text: String::from("About & Help"),
                href: String::from("about:help"),
            }),
            Block::plain(BlockKind::Rule),
            Block::plain(BlockKind::Paragraph(String::from(
                "Type any http:// or https:// URL in the address bar and press Enter or Go. Type words to search the web.",
            ))),
        ];
        self.scroll = 0;
        self.status = String::from("Home");
        self.loading = false;
        self.http = None;
    }

    fn load_help(&mut self) {
        self.title = String::from("Browser Help");
        self.page_bg = None;
        self.page_fg = None;
        self.blocks = vec![
            Block::plain(BlockKind::Heading(1, String::from("Allin OS Browser Help"))),
            Block::plain(BlockKind::ListItem(String::from("Supports HTTP and TLS 1.3/1.2 HTTPS via rustls."))),
            Block::plain(BlockKind::ListItem(String::from("CSS engine parses <style> rules & inline styles."))),
            Block::plain(BlockKind::ListItem(String::from("Supports colors, bg, borders, padding, margins, align."))),
            Block::plain(BlockKind::ListItem(String::from("Use Up/Down arrows to scroll long pages."))),
            Block::plain(BlockKind::Rule),
            Block::plain(BlockKind::Link {
                text: String::from("Return Home"),
                href: String::from(HOME_URL),
            }),
        ];
        self.scroll = 0;
        self.status = String::from("Help");
        self.loading = false;
        self.http = None;
    }

    fn load_css_demo(&mut self) {
        let sample = "\
<title>CSS Engine Demo</title>
<style>
  body { background: #141923; color: #e2e8f0; }
  h1 { color: #93c5fd; text-align: center; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 8px 12px; margin: 6px; color: #f8fafc; }
  .badge { background: #0f766e; color: #ffffff; border-radius: 6px; padding: 4px 10px; }
  .warn { background: #451a03; border: 1px solid #f59e0b; border-radius: 8px; padding: 6px 12px; color: #fcd34d; }
  .hidden { display: none; }
  a { color: #7dd3fc; text-decoration: none; }
</style>
<body>
  <h1>Allin OS CSS Engine</h1>
  <div class=\"card\">This card uses &lt;style&gt; background, border, border-radius, and padding!</div>
  <p class=\"badge\">Selectors: tag, .class, #id, inline style=&quot;...&quot;</p>
  <p class=\"warn\">display: none hides elements automatically.</p>
  <p class=\"hidden\">You should never see this hidden text.</p>
  <p style=\"color: lightgreen; text-align: right;\">Inline style: lightgreen, right-aligned.</p>
  <hr>
  <a href=\"about:home\">Back to Home</a>
</body>";
        let doc = html::parse_html(sample);
        self.title = doc.title;
        self.page_bg = doc.page_bg;
        self.page_fg = doc.page_fg;
        self.blocks = doc.blocks;
        self.scroll = 0;
        self.status = String::from("CSS Demo");
        self.loading = false;
        self.http = None;
    }

    pub fn navigate(&mut self, raw_url: &str, push_history: bool) {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return;
        }
        let target = if trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("about:")
        {
            String::from(trimmed)
        } else if trimmed.starts_with('/') && self.current_url.starts_with("http") {
            resolve_url(&self.current_url, trimmed)
        } else if trimmed.contains(' ') || !trimmed.contains('.') {
            format!("https://html.duckduckgo.com/html/?q={}", url_encode_query(trimmed))
        } else {
            format!("https://{}", trimmed)
        };

        if target.is_empty() {
            return;
        }

        if push_history && !self.current_url.is_empty() && self.current_url != target {
            self.history.push(self.current_url.clone());
            if self.history.len() > 24 {
                self.history.remove(0);
            }
        }
        self.current_url = target.clone();
        self.url_input = target.clone();
        self.scroll = 0;
        self.css_job = None;
        self.last_html.clear();
        self.css_queue.clear();
        self.css_text.clear();
        self.dom = None;
        self.js = None;
        self.script_queue.clear();
        self.script_job = None;
        self.scripts_ran = 0;
        if push_history {
            self.meta_refresh_left = 2;
        }

        if target == HOME_URL {
            self.load_home();
            return;
        }
        if target == "about:help" {
            self.load_help();
            return;
        }
        if target == "about:css" {
            self.load_css_demo();
            return;
        }

        match HttpJob::start(&target, TIMER_HZ * 30) {
            Ok(job) => {
                self.http = Some(job);
                self.loading = true;
                self.status = String::from("Connecting...");
            }
            Err(e) => {
                self.http = None;
                self.loading = false;
                self.page_bg = None;
                self.page_fg = None;
                self.status = format!("Error: {}", e);
                self.blocks = vec![
                    Block::plain(BlockKind::Heading(1, String::from("Navigation Error"))),
                    Block::plain(BlockKind::Paragraph(String::from(e))),
                ];
            }
        }
    }

    pub fn go_back(&mut self) {
        if let Some(prev) = self.history.pop() {
            self.meta_refresh_left = 2;
            self.navigate(&prev, false);
        }
    }

    /// Starts fetching the next queued external stylesheet, or re-renders when done.
    fn start_next_css(&mut self) {
        while let Some(href) = self.css_queue.first().cloned() {
            self.css_queue.remove(0);
            let resolved = resolve_url(&self.current_url, &href);
            if !(resolved.starts_with("http://") || resolved.starts_with("https://")) {
                continue;
            }
            if let Ok(job) = HttpJob::start(&resolved, TIMER_HZ * 20) {
                self.css_job = Some(job);
                self.loading = true;
                return;
            }
        }
        self.reparse_with_css();
    }

    fn reparse_with_css(&mut self) {
        // Called once the HTML and every queued stylesheet have arrived: build the
        // DOM, run page scripts (which may mutate the DOM), then render it.
        self.loading = false;
        if self.last_html.is_empty() {
            return;
        }
        let dom_rc: DomRef = Rc::new(RefCell::new(dom::Dom::parse(&self.last_html)));
        let interp = js::Interp::new(dom_rc.clone(), &self.current_url);
        let scripts = {
            let d = dom_rc.borrow();
            dom::extract_scripts(&d)
        };
        self.dom = Some(dom_rc);
        self.js = Some(interp);
        self.script_queue = scripts;
        self.script_job = None;
        self.scripts_ran = 0;
        self.render_dom();
        self.pump_scripts();
    }

    /// Re-renders the current DOM (after JS mutations) into browser blocks.
    fn render_dom(&mut self) {
        let Some(dom_rc) = self.dom.as_ref() else {
            return;
        };
        let doc = {
            let d = dom_rc.borrow();
            let extra = if self.css_text.is_empty() {
                None
            } else {
                Some(self.css_text.as_str())
            };
            dom::render(&d, extra)
        };
        if doc.page_bg.is_some() {
            self.page_bg = doc.page_bg;
        }
        if doc.page_fg.is_some() {
            self.page_fg = doc.page_fg;
        }
        if !doc.title.is_empty() {
            self.title = doc.title;
        }
        self.blocks = if doc.blocks.is_empty() {
            vec![Block::plain(BlockKind::Paragraph(String::from("(empty document)")))]
        } else {
            doc.blocks
        };
        if let Some(js) = self.js.as_mut() {
            js.clear_mutated();
        }
    }

    /// Runs queued scripts in document order; external scripts are fetched one at a
    /// time. When everything has run the DOM is rendered for the last time.
    fn pump_scripts(&mut self) {
        loop {
            if let Some(nav) = self.js.as_mut().and_then(|j| j.take_pending_nav()) {
                self.script_queue.clear();
                self.navigate(&nav, true);
                return;
            }
            if self.script_job.is_some() {
                return;
            }
            let Some(item) = (if self.script_queue.is_empty() {
                None
            } else {
                Some(self.script_queue.remove(0))
            }) else {
                break;
            };
            match item {
                ScriptItem::Inline(code) => {
                    if let Some(js) = self.js.as_mut() {
                        js.run_script(&code);
                        self.scripts_ran += 1;
                    }
                }
                ScriptItem::External(src) => {
                    let resolved = resolve_url(&self.current_url, &src);
                    if resolved.starts_with("http://") || resolved.starts_with("https://") {
                        match HttpJob::start(&resolved, TIMER_HZ * 20) {
                            Ok(job) => {
                                self.script_job = Some(job);
                                self.loading = true;
                                self.status = format!("Loading script...");
                                return;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        }
        self.loading = false;
        self.render_dom();
        let errs = self.js.as_mut().map(|j| j.take_errors().len()).unwrap_or(0);
        self.status = if self.scripts_ran > 0 {
            format!(
                "HTTP {} ({}B, {} blk, {} js{})",
                self.http_code,
                self.http_len,
                self.blocks.len(),
                self.scripts_ran,
                if errs > 0 { format!(", {} err", errs) } else { String::new() }
            )
        } else {
            format!("HTTP {} ({}B, {} blk)", self.http_code, self.http_len, self.blocks.len())
        };
    }

    /// Dispatches a click on a rendered block that is bound to a DOM node.
    /// Returns true when the caller must not follow the block's href (JS called
    /// preventDefault, or JS requested navigation which is started here).
    pub fn click_node(&mut self, node: usize) -> bool {
        let Some(js) = self.js.as_mut() else {
            return false;
        };
        let allowed = js.dispatch_click(node);
        let pending = js.take_pending_nav();
        let mutated = js.mutated();
        let handled = !allowed || pending.is_some();
        if let Some(target) = pending {
            self.navigate(&target, true);
            return true;
        }
        if mutated {
            self.render_dom();
        }
        handled
    }

    /// Advances JS timers and re-renders when the DOM was modified.
    fn pump_timers(&mut self) -> bool {
        let now_ms = interrupts::ticks() as f64 * 1000.0 / TIMER_HZ as f64;
        let Some(js) = self.js.as_mut() else {
            return false;
        };
        js.set_now(now_ms);
        if !js.has_pending_timers() {
            let mutated = js.mutated();
            if mutated {
                self.render_dom();
            }
            return mutated;
        }
        js.fire_timers(now_ms);
        let pending = js.take_pending_nav();
        let mutated = js.mutated();
        if let Some(target) = pending {
            self.navigate(&target, true);
            return true;
        }
        if mutated {
            self.render_dom();
        }
        mutated
    }

    pub fn step(&mut self) -> bool {
        if let Some(job) = self.css_job.as_mut() {
            match job.step() {
                JobPoll::Pending(_) => return false,
                JobPoll::Done(res) => {
                    self.css_job = None;
                    if let Ok(resp) = res {
                        if let Ok(css_text) = core::str::from_utf8(&resp.body) {
                            const CSS_CAP: usize = 512 * 1024;
                            if self.css_text.len() < CSS_CAP {
                                let room = CSS_CAP - self.css_text.len();
                                let end = floor_char_boundary(css_text, room);
                                self.css_text.push_str(&css_text[..end]);
                                self.css_text.push('\n');
                            }
                        }
                    }
                    self.start_next_css();
                    return true;
                }
            }
        }

        if let Some(job) = self.script_job.as_mut() {
            match job.step() {
                JobPoll::Pending(_) => return false,
                JobPoll::Done(res) => {
                    self.script_job = None;
                    if let Ok(resp) = res {
                        let body = String::from_utf8_lossy(&resp.body);
                        let end = floor_char_boundary(&body, 512 * 1024);
                        if let Some(js) = self.js.as_mut() {
                            js.run_script(&body[..end]);
                            self.scripts_ran += 1;
                        }
                    }
                    self.pump_scripts();
                    return true;
                }
            }
        }

        let Some(job) = self.http.as_mut() else {
            return self.pump_timers();
        };
        let _ = match job.step() {
            JobPoll::Pending(stage) => {
                if self.status != stage {
                    self.status = stage;
                    return true;
                }
                false
            }
            JobPoll::Done(res) => {
                self.http = None;
                self.loading = false;
                match res {
                    Ok(resp) => {
                        // Redirects are followed inside HttpJob: keep the address bar and
                        // relative-link resolution in sync with the final URL.
                        self.current_url = resp.url.clone();
                        self.url_input = resp.url.clone();
                        let text = String::from_utf8_lossy(&resp.body);
                        if text.contains('<') && text.contains('>') {
                            self.http_code = resp.status_code;
                            self.http_len = resp.body.len();
                            self.title = self.current_url.clone();
                            self.page_bg = None;
                            self.page_fg = None;
                            self.blocks = vec![Block::plain(BlockKind::Paragraph(String::from("Loading...")))];

                            // Meta refresh (consent / moved pages), with a small loop budget.
                            if text.to_ascii_lowercase().contains("refresh") {
                                let doc = html::parse_html(&text);
                                if let Some(target) = doc.redirect {
                                    if self.meta_refresh_left > 0 {
                                        let next = resolve_url(&self.current_url, &target);
                                        if (next.starts_with("http://") || next.starts_with("https://"))
                                            && next != self.current_url
                                        {
                                            self.meta_refresh_left -= 1;
                                            self.navigate(&next, false);
                                            return true;
                                        }
                                    }
                                }
                            }

                            // Keep the HTML for the DOM/script phase and queue external
                            // stylesheets; DOM creation, script execution and rendering
                            // happen once all stylesheets have arrived.
                            let end = floor_char_boundary(&text, 1024 * 1024);
                            self.last_html = String::from(&text[..end]);
                            self.css_queue = html::extract_stylesheet_urls(&text);
                            self.css_text.clear();
                            self.dom = None;
                            self.js = None;
                            self.script_queue.clear();
                            self.script_job = None;
                            self.scripts_ran = 0;
                            self.scroll = 0;
                            self.status = format!(
                                "HTTP {} ({}B) - loading page...",
                                resp.status_code,
                                resp.body.len()
                            );
                            self.start_next_css();
                            return true;
                        }
                        self.title = self.current_url.clone();
                        self.page_bg = None;
                        self.page_fg = None;
                        self.dom = None;
                        self.js = None;
                        self.script_queue.clear();
                        self.script_job = None;
                        let limit = floor_char_boundary(&text, 4096);
                        self.blocks = vec![Block::plain(BlockKind::Code(String::from(&text[..limit])))];
                        self.scroll = 0;
                        self.status = format!(
                            "HTTP {} ({}B, {} blk)",
                            resp.status_code,
                            resp.body.len(),
                            self.blocks.len()
                        );
                    }
                    Err(e) => {
                        self.title = String::from("Load Failed");
                        self.page_bg = None;
                        self.page_fg = None;
                        self.dom = None;
                        self.js = None;
                        self.script_queue.clear();
                        self.script_job = None;
                        self.blocks = vec![
                            Block::plain(BlockKind::Heading(1, String::from("Could not load page"))),
                            Block::plain(BlockKind::Paragraph(e.clone())),
                            Block::plain(BlockKind::Link {
                                text: String::from("Return Home"),
                                href: String::from(HOME_URL),
                            }),
                        ];
                        self.status = format!("Error: {}", e);
                    }
                }
                true
            }
        };
        self.pump_timers()
    }
}