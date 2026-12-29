//! Modular safe-Rust Web Browser app inspired by `nordstjernen-web/southstar-browser`.
//!
//! Uses Allin OS's in-tree pure-Rust HTTP/TLS stack (`crate::net::HttpJob`) with
//! a lightweight CSS parser & cascade matcher (`css.rs`), non-blocking page fetches,
//! history navigation, entity decoding, and styled box rendering.

pub mod css;
pub mod html;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::interrupts::TIMER_HZ;
use crate::net::{HttpJob, JobPoll};
use crate::version;

pub use css::{Style, TextAlign};
pub use html::{Block, BlockKind};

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
                "Type any http:// or https:// URL in the address bar and press Enter or Go.",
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
        } else {
            format!("https://{}", trimmed)
        };

        if push_history && !self.current_url.is_empty() && self.current_url != target {
            self.history.push(self.current_url.clone());
            if self.history.len() > 24 {
                self.history.remove(0);
            }
        }
        self.current_url = target.clone();
        self.url_input = target.clone();
        self.scroll = 0;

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

        match HttpJob::start(&target, TIMER_HZ * 15) {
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
            self.navigate(&prev, false);
        }
    }

    pub fn step(&mut self) -> bool {
        let Some(job) = self.http.as_mut() else {
            return false;
        };
        match job.step() {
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
                        let text = core::str::from_utf8(&resp.body).unwrap_or("(binary response)");
                        if text.contains('<') && text.contains('>') {
                            let doc = html::parse_html(text);
                            self.title = if doc.title.is_empty() {
                                self.current_url.clone()
                            } else {
                                doc.title
                            };
                            self.page_bg = doc.page_bg;
                            self.page_fg = doc.page_fg;
                            self.blocks = if doc.blocks.is_empty() {
                                vec![Block::plain(BlockKind::Paragraph(String::from("(empty document)")))]
                            } else {
                                doc.blocks
                            };
                        } else {
                            self.title = self.current_url.clone();
                            self.page_bg = None;
                            self.page_fg = None;
                            let limit = text.len().min(4096);
                            self.blocks = vec![Block::plain(BlockKind::Code(String::from(&text[..limit])))];
                        }
                        self.scroll = 0;
                        self.status = format!("HTTP {} ({}B)", resp.status_code, resp.body.len());
                    }
                    Err(e) => {
                        self.title = String::from("Load Failed");
                        self.page_bg = None;
                        self.page_fg = None;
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
        }
    }
}
