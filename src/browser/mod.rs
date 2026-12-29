//! Modular safe-Rust Web Browser app inspired by `nordstjernen-web/southstar-browser`.
//!
//! Uses Rust OS's in-tree pure-Rust HTTP/TLS stack (`crate::net::HttpJob`) with
//! non-blocking page fetches, history navigation, entity decoding, and a clean
//! obsidian reader layout.

pub mod html;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::interrupts::TIMER_HZ;
use crate::net::{HttpJob, JobPoll};
use crate::version;

pub use html::{Block, Document};

pub const HOME_URL: &str = "about:home";

pub struct Browser {
    pub url_input: String,
    pub current_url: String,
    pub title: String,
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
        self.blocks = vec![
            Block::Heading(1, format!("Allin OS Browser ({})", version::VERSION_TAG)),
            Block::Paragraph(String::from(
                "Inspired by Southstar Browser: safe-Rust HTML parser over in-tree pure-Rust TLS/HTTPS.",
            )),
            Block::Rule,
            Block::Heading(2, String::from("Quick Links")),
            Block::Link {
                text: String::from("example.com (HTTPS)"),
                href: String::from("https://example.com"),
            },
            Block::Link {
                text: String::from("example.com (HTTP)"),
                href: String::from("http://example.com"),
            },
            Block::Link {
                text: String::from("About & Help"),
                href: String::from("about:help"),
            },
            Block::Rule,
            Block::Paragraph(String::from(
                "Type any http:// or https:// URL in the address bar and press Enter or Go.",
            )),
        ];
        self.scroll = 0;
        self.status = String::from("Home");
        self.loading = false;
        self.http = None;
    }

    fn load_help(&mut self) {
        self.title = String::from("Browser Help");
        self.blocks = vec![
            Block::Heading(1, String::from("Allin OS Browser Help")),
            Block::ListItem(String::from("Supports HTTP and TLS 1.3/1.2 HTTPS via rustls.")),
            Block::ListItem(String::from("Safe-Rust HTML parser skips scripts/styles/comments.")),
            Block::ListItem(String::from("Use Up/Down arrows to scroll long pages.")),
            Block::ListItem(String::from("Click Back or Home to navigate history.")),
            Block::Rule,
            Block::Link {
                text: String::from("Return Home"),
                href: String::from(HOME_URL),
            },
        ];
        self.scroll = 0;
        self.status = String::from("Help");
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

        match HttpJob::start(&target, TIMER_HZ * 15) {
            Ok(job) => {
                self.http = Some(job);
                self.loading = true;
                self.status = String::from("Connecting...");
            }
            Err(e) => {
                self.http = None;
                self.loading = false;
                self.status = format!("Error: {}", e);
                self.blocks = vec![
                    Block::Heading(1, String::from("Navigation Error")),
                    Block::Paragraph(String::from(e)),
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
                            self.blocks = if doc.blocks.is_empty() {
                                vec![Block::Paragraph(String::from("(empty document)"))]
                            } else {
                                doc.blocks
                            };
                        } else {
                            self.title = self.current_url.clone();
                            let limit = text.len().min(4096);
                            self.blocks = vec![Block::Code(String::from(&text[..limit]))];
                        }
                        self.scroll = 0;
                        self.status = format!("HTTP {} ({}B)", resp.status_code, resp.body.len());
                    }
                    Err(e) => {
                        self.title = String::from("Load Failed");
                        self.blocks = vec![
                            Block::Heading(1, String::from("Could not load page")),
                            Block::Paragraph(e.clone()),
                            Block::Link {
                                text: String::from("Return Home"),
                                href: String::from(HOME_URL),
                            },
                        ];
                        self.status = format!("Error: {}", e);
                    }
                }
                true
            }
        }
    }
}
