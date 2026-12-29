//! Minimal ECMAScript-like interpreter with DOM bindings for the Allin OS Browser.
//! Pure safe Rust (no_std + alloc): var/let/const, functions/closures/arrows,
//! objects/arrays, loops, switch, try/catch/throw, template literals, basic regex,
//! common String/Array/Math/JSON built-ins and a DOM API (document, elements,
//! style, classList, events, timers, console).

use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::Write as _;

use super::dom::DomRef;

/// libm-backed float helpers (core has no transcendental f64 methods on bare-metal targets).
trait F64X {
    fn abs(self) -> f64;
    fn floor(self) -> f64;
    fn ceil(self) -> f64;
    fn round(self) -> f64;
    fn trunc(self) -> f64;
    fn fract(self) -> f64;
    fn sqrt(self) -> f64;
    fn cbrt(self) -> f64;
    fn powf(self, n: f64) -> f64;
    fn sin(self) -> f64;
    fn cos(self) -> f64;
    fn tan(self) -> f64;
    fn asin(self) -> f64;
    fn acos(self) -> f64;
    fn atan(self) -> f64;
    fn atan2(self, x: f64) -> f64;
    fn exp(self) -> f64;
    fn exp_m1(self) -> f64;
    fn ln(self) -> f64;
    fn ln_1p(self) -> f64;
    fn log2(self) -> f64;
    fn log10(self) -> f64;
    fn sinh(self) -> f64;
    fn cosh(self) -> f64;
    fn tanh(self) -> f64;
}

impl F64X for f64 {
    fn abs(self) -> f64 { libm::fabs(self) }
    fn floor(self) -> f64 { libm::floor(self) }
    fn ceil(self) -> f64 { libm::ceil(self) }
    fn round(self) -> f64 { libm::round(self) }
    fn trunc(self) -> f64 { libm::trunc(self) }
    fn fract(self) -> f64 { self - libm::trunc(self) }
    fn sqrt(self) -> f64 { libm::sqrt(self) }
    fn cbrt(self) -> f64 { libm::cbrt(self) }
    fn powf(self, n: f64) -> f64 { libm::pow(self, n) }
    fn sin(self) -> f64 { libm::sin(self) }
    fn cos(self) -> f64 { libm::cos(self) }
    fn tan(self) -> f64 { libm::tan(self) }
    fn asin(self) -> f64 { libm::asin(self) }
    fn acos(self) -> f64 { libm::acos(self) }
    fn atan(self) -> f64 { libm::atan(self) }
    fn atan2(self, x: f64) -> f64 { libm::atan2(self, x) }
    fn exp(self) -> f64 { libm::exp(self) }
    fn exp_m1(self) -> f64 { libm::expm1(self) }
    fn ln(self) -> f64 { libm::log(self) }
    fn ln_1p(self) -> f64 { libm::log1p(self) }
    fn log2(self) -> f64 { libm::log2(self) }
    fn log10(self) -> f64 { libm::log10(self) }
    fn sinh(self) -> f64 { libm::sinh(self) }
    fn cosh(self) -> f64 { libm::cosh(self) }
    fn tanh(self) -> f64 { libm::tanh(self) }
}
// ===========================================================================
// Lexer
// ===========================================================================

#[derive(Clone, Debug, PartialEq)]
enum TplPart {
    Lit(String),
    Code(String),
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(f64),
    Str(String),
    Tpl(Vec<TplPart>),
    Regex(String, String),
    Ident(String),
    Kw(&'static str),
    P(&'static str),
    Eof,
}

const KEYWORDS: &[&str] = &[
    "var", "let", "const", "function", "return", "if", "else", "while", "do", "for", "break",
    "continue", "new", "typeof", "void", "delete", "in", "instanceof", "this", "null", "true",
    "false", "undefined", "try", "catch", "finally", "throw", "switch", "case", "default", "class",
    "of", "debugger", "async", "await", "yield",
];

struct Lexer {
    c: Vec<char>,
    i: usize,
    out: Vec<Tok>,
    regex_ok: bool,
}

fn is_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || ch == '$' || (ch as u32) >= 0x80
}

fn is_ident_part(ch: char) -> bool {
    is_ident_start(ch) || ch.is_ascii_digit()
}

impl Lexer {
    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn peek_at(&self, off: usize) -> Option<char> {
        self.c.get(self.i + off).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        for (k, ch) in s.chars().enumerate() {
            if self.peek_at(k) != Some(ch) {
                return false;
            }
        }
        true
    }

    fn push(&mut self, tok: Tok) {
        self.regex_ok = match &tok {
            Tok::Num(_) | Tok::Str(_) | Tok::Tpl(_) | Tok::Regex(_, _) => false,
            Tok::Ident(_) => false,
            Tok::Kw(k) => !matches!(
                *k,
                "this" | "null" | "true" | "false" | "undefined" | "super"
            ),
            Tok::P(p) => !matches!(*p, ")" | "]" | "}" | "++" | "--"),
            Tok::Eof => true,
        };
        self.out.push(tok);
    }

    fn run(mut self) -> Result<Vec<Tok>, String> {
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                self.i += 1;
                continue;
            }
            if ch == '/' && self.peek_at(1) == Some('/') {
                while let Some(c) = self.peek() {
                    if c == '\n' {
                        break;
                    }
                    self.i += 1;
                }
                continue;
            }
            if ch == '/' && self.peek_at(1) == Some('*') {
                self.i += 2;
                let mut closed = false;
                while let Some(c) = self.peek() {
                    if c == '*' && self.peek_at(1) == Some('/') {
                        self.i += 2;
                        closed = true;
                        break;
                    }
                    self.i += 1;
                }
                if !closed {
                    return Err(String::from("unterminated comment"));
                }
                continue;
            }
            if is_ident_start(ch) {
                let start = self.i;
                while let Some(c) = self.peek() {
                    if is_ident_part(c) {
                        self.i += 1;
                    } else {
                        break;
                    }
                }
                let word: String = self.c[start..self.i].iter().collect();
                if let Some(k) = KEYWORDS.iter().find(|k| **k == word) {
                    self.push(Tok::Kw(k));
                } else {
                    self.push(Tok::Ident(word));
                }
                continue;
            }
            if ch.is_ascii_digit() || (ch == '.' && self.peek_at(1).map(|d| d.is_ascii_digit()).unwrap_or(false)) {
                let num = self.read_number()?;
                self.push(Tok::Num(num));
                continue;
            }
            if ch == '"' || ch == '\'' {
                let s = self.read_string(ch)?;
                self.push(Tok::Str(s));
                continue;
            }
            if ch == '`' {
                let parts = self.read_template()?;
                self.push(Tok::Tpl(parts));
                continue;
            }
            if ch == '/' && self.regex_ok && self.peek_at(1) != Some('=') {
                let (src, flags) = self.read_regex()?;
                self.push(Tok::Regex(src, flags));
                continue;
            }
            if let Some(p) = self.read_punct() {
                self.push(Tok::P(p));
                continue;
            }
            return Err(format!("unexpected character '{}'", ch));
        }
        self.out.push(Tok::Eof);
        Ok(self.out)
    }

    fn read_number(&mut self) -> Result<f64, String> {
        let start = self.i;
        if self.peek() == Some('0') {
            match self.peek_at(1) {
                Some('x') | Some('X') => {
                    self.i += 2;
                    let ds = self.i;
                    while let Some(c) = self.peek() {
                        if c.is_ascii_hexdigit() || c == '_' {
                            self.i += 1;
                        } else {
                            break;
                        }
                    }
                    let raw: String = self.c[ds..self.i].iter().filter(|c| **c != '_').collect();
                    return u64::from_str_radix(&raw, 16)
                        .map(|v| v as f64)
                        .map_err(|_| String::from("bad hex number"));
                }
                Some('b') | Some('B') => {
                    self.i += 2;
                    let ds = self.i;
                    while let Some(c) = self.peek() {
                        if c == '0' || c == '1' || c == '_' {
                            self.i += 1;
                        } else {
                            break;
                        }
                    }
                    let raw: String = self.c[ds..self.i].iter().filter(|c| **c != '_').collect();
                    return u64::from_str_radix(&raw, 2)
                        .map(|v| v as f64)
                        .map_err(|_| String::from("bad binary number"));
                }
                Some('o') | Some('O') => {
                    self.i += 2;
                    let ds = self.i;
                    while let Some(c) = self.peek() {
                        if ('0'..='7').contains(&c) || c == '_' {
                            self.i += 1;
                        } else {
                            break;
                        }
                    }
                    let raw: String = self.c[ds..self.i].iter().filter(|c| **c != '_').collect();
                    return u64::from_str_radix(&raw, 8)
                        .map(|v| v as f64)
                        .map_err(|_| String::from("bad octal number"));
                }
                _ => {}
            }
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || c == '_' {
                self.i += 1;
            } else {
                break;
            }
        }
        if self.peek() == Some('.') {
            self.i += 1;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() || c == '_' {
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some('e') | Some('E')) {
            let save = self.i;
            self.i += 1;
            if matches!(self.peek(), Some('+') | Some('-')) {
                self.i += 1;
            }
            if self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        self.i += 1;
                    } else {
                        break;
                    }
                }
            } else {
                self.i = save;
            }
        }
        let raw: String = self.c[start..self.i].iter().filter(|c| **c != '_').collect();
        raw.parse::<f64>()
            .map_err(|_| format!("bad number '{}'", raw))
    }

    fn read_escape(&mut self) -> Result<char, String> {
        let Some(c) = self.peek() else {
            return Err(String::from("unterminated escape"));
        };
        self.i += 1;
        Ok(match c {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'v' => '\u{b}',
            '0' => '\0',
            'x' => {
                let h: String = self.c.get(self.i..self.i + 2).map(|s| s.iter().collect()).unwrap_or_default();
                self.i += 2;
                u32::from_str_radix(&h, 16).ok().and_then(char::from_u32).unwrap_or('?')
            }
            'u' => {
                if self.peek() == Some('{') {
                    self.i += 1;
                    let s = self.i;
                    while let Some(ch) = self.peek() {
                        if ch == '}' {
                            break;
                        }
                        self.i += 1;
                    }
                    let h: String = self.c[s..self.i].iter().collect();
                    if self.peek() == Some('}') {
                        self.i += 1;
                    }
                    u32::from_str_radix(&h, 16).ok().and_then(char::from_u32).unwrap_or('?')
                } else {
                    let h: String = self.c.get(self.i..self.i + 4).map(|s| s.iter().collect()).unwrap_or_default();
                    self.i += 4;
                    let cp = u32::from_str_radix(&h, 16).unwrap_or(0xFFFD);
                    if (0xD800..0xE000).contains(&cp) {
                        '?'
                    } else {
                        char::from_u32(cp).unwrap_or('?')
                    }
                }
            }
            '\n' => '\0',
            other => other,
        })
    }

    fn read_string(&mut self, quote: char) -> Result<String, String> {
        self.i += 1;
        let mut out = String::new();
        while let Some(c) = self.peek() {
            if c == quote {
                self.i += 1;
                return Ok(out);
            }
            if c == '\\' {
                self.i += 1;
                let esc = self.read_escape()?;
                if esc != '\0' {
                    out.push(esc);
                }
                continue;
            }
            if c == '\n' {
                return Err(String::from("unterminated string"));
            }
            out.push(c);
            self.i += 1;
        }
        Err(String::from("unterminated string"))
    }

    fn read_template(&mut self) -> Result<Vec<TplPart>, String> {
        self.i += 1;
        let mut parts = Vec::new();
        let mut lit = String::new();
        while let Some(c) = self.peek() {
            if c == '`' {
                self.i += 1;
                if !lit.is_empty() {
                    parts.push(TplPart::Lit(lit));
                }
                return Ok(parts);
            }
            if c == '\\' {
                self.i += 1;
                let esc = self.read_escape()?;
                if esc != '\0' {
                    lit.push(esc);
                }
                continue;
            }
            if c == '$' && self.peek_at(1) == Some('{') {
                self.i += 2;
                if !lit.is_empty() {
                    parts.push(TplPart::Lit(core::mem::take(&mut lit)));
                }
                let start = self.i;
                let mut depth = 1usize;
                while let Some(ch) = self.peek() {
                    if ch == '{' {
                        depth += 1;
                        self.i += 1;
                    } else if ch == '}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        self.i += 1;
                    } else if ch == '"' || ch == '\'' || ch == '`' {
                        let q = ch;
                        self.i += 1;
                        while let Some(sc) = self.peek() {
                            if sc == '\\' {
                                self.i += 2;
                            } else if sc == q {
                                self.i += 1;
                                break;
                            } else {
                                self.i += 1;
                            }
                        }
                    } else {
                        self.i += 1;
                    }
                }
                let code: String = self.c[start..self.i.min(self.c.len())].iter().collect();
                if self.peek() != Some('}') {
                    return Err(String::from("unterminated template expression"));
                }
                self.i += 1;
                parts.push(TplPart::Code(code));
                continue;
            }
            lit.push(c);
            self.i += 1;
        }
        Err(String::from("unterminated template literal"))
    }

    fn read_regex(&mut self) -> Result<(String, String), String> {
        self.i += 1;
        let mut src = String::new();
        let mut in_class = false;
        while let Some(c) = self.peek() {
            if c == '\\' {
                src.push(c);
                self.i += 1;
                if let Some(n) = self.peek() {
                    src.push(n);
                    self.i += 1;
                }
                continue;
            }
            if c == '[' {
                in_class = true;
            } else if c == ']' {
                in_class = false;
            } else if c == '/' && !in_class {
                self.i += 1;
                let mut flags = String::new();
                while let Some(f) = self.peek() {
                    if f.is_ascii_alphabetic() {
                        flags.push(f);
                        self.i += 1;
                    } else {
                        break;
                    }
                }
                return Ok((src, flags));
            } else if c == '\n' {
                return Err(String::from("unterminated regex"));
            }
            src.push(c);
            self.i += 1;
        }
        Err(String::from("unterminated regex"))
    }

    fn read_punct(&mut self) -> Option<&'static str> {
        const OPS: &[&str] = &[
            ">>>=", "<<=", ">>=", "===", "!==", "**=", "&&=", "||=", "??=", "...", ">>>", "==", "!=", "<=", ">=",
            "&&", "||", "??", "=>", "++", "--", "+=", "-=", "*=", "/=", "%=", "**", "<<", ">>",
            "?.", "&=", "|=", "^=",
        ];
        for op in OPS {
            if self.starts_with(op) {
                self.i += op.chars().count();
                return Some(op);
            }
        }
        let ch = self.peek()?;
        let singles = "{}()[];,.?:~+-*/%<>=!&|^";
        if singles.contains(ch) {
            self.i += 1;
            for s in ["{", "}", "(", ")", "[", "]", ";", ",", ".", "?", ":", "~", "+", "-", "*", "/", "%", "<", ">", "=", "!", "&", "|", "^"] {
                if s.chars().next() == Some(ch) {
                    return Some(s);
                }
            }
        }
        None
    }
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let lexer = Lexer {
        c: src.chars().collect(),
        i: 0,
        out: Vec::new(),
        regex_ok: true,
    };
    lexer.run()
}

// ===========================================================================
// AST
// ===========================================================================

#[derive(Clone, Copy, PartialEq, Debug)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
    StrictEq,
    StrictNe,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    UShr,
    In,
    InstanceOf,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum LogOp {
    And,
    Or,
    Nullish,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum UnOp {
    Not,
    Neg,
    Pos,
    BitNot,
    Typeof,
    Void,
}

#[derive(Clone, Debug)]
enum Expr {
    Num(f64),
    Str(String),
    Bool(bool),
    Null,
    Undef,
    Ident(String),
    This,
    Array(Vec<Expr>),
    Object(Vec<(String, Expr)>),
    Member(Box<Expr>, Box<Expr>),
    Call(Box<Expr>, Vec<Expr>),
    New(Box<Expr>, Vec<Expr>),
    Unary(UnOp, Box<Expr>),
    Update { inc: bool, prefix: bool, target: Box<Expr> },
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Logical(LogOp, Box<Expr>, Box<Expr>),
    Assign(Option<(BinOp, u8)>, Box<Expr>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Func(Rc<FuncDef>),
    Seq(Vec<Expr>),
    Template(Vec<Expr>),
    Regex(String, String),
}

#[derive(Debug)]
pub struct FuncDef {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
    pub is_arrow: bool,
}

#[derive(Clone, Debug)]
enum Stmt {
    Expr(Expr),
    VarDecl(Vec<(String, Option<Expr>)>),
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    DoWhile(Box<Stmt>, Expr),
    For {
        init: Option<Box<Stmt>>,
        test: Option<Expr>,
        update: Option<Expr>,
        body: Box<Stmt>,
    },
    ForIn {
        var: String,
        iter: Expr,
        body: Box<Stmt>,
        of: bool,
    },
    Switch(Expr, Vec<(Option<Expr>, Vec<Stmt>)>),
    Block(Vec<Stmt>),
    FuncDecl(String, Rc<FuncDef>),
    Return(Option<Expr>),
    Break,
    Continue,
    Try {
        body: Vec<Stmt>,
        catch: Option<(String, Vec<Stmt>)>,
        finally: Option<Vec<Stmt>>,
    },
    Throw(Expr),
    Empty,
}

// ===========================================================================
// Parser
// ===========================================================================

struct Parser {
    t: Vec<Tok>,
    p: usize,
    depth: usize,
}

impl Parser {
    fn new(t: Vec<Tok>) -> Self {
        Self { t, p: 0, depth: 0 }
    }

    fn peek(&self) -> &Tok {
        self.t.get(self.p).unwrap_or(&Tok::Eof)
    }

    fn peek_at(&self, off: usize) -> &Tok {
        self.t.get(self.p + off).unwrap_or(&Tok::Eof)
    }

    fn is_p(&self, s: &str) -> bool {
        matches!(self.peek(), Tok::P(p) if *p == s)
    }

    fn is_kw(&self, s: &str) -> bool {
        matches!(self.peek(), Tok::Kw(k) if *k == s)
    }

    fn eat_p(&mut self, s: &str) -> bool {
        if self.is_p(s) {
            self.p += 1;
            true
        } else {
            false
        }
    }

    fn eat_kw(&mut self, s: &str) -> bool {
        if self.is_kw(s) {
            self.p += 1;
            true
        } else {
            false
        }
    }

    fn expect_p(&mut self, s: &str) -> Result<(), String> {
        if self.eat_p(s) {
            Ok(())
        } else {
            Err(format!("expected '{}' but found {:?}", s, self.peek()))
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > 96 {
            return Err(String::from("script too deeply nested"));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn ident_name(&mut self) -> Result<String, String> {
        match self.peek().clone() {
            Tok::Ident(n) => {
                self.p += 1;
                Ok(n)
            }
            Tok::Kw(k)
                if matches!(
                    k,
                    "var" | "let" | "const" | "function" | "return" | "if" | "else" | "while"
                        | "do" | "for" | "break" | "continue" | "new" | "typeof" | "void" | "delete"
                        | "in" | "instanceof" | "this" | "null" | "true" | "false" | "undefined"
                        | "try" | "catch" | "finally" | "throw" | "switch" | "case" | "default"
                        | "of" | "class" | "debugger" | "async" | "await" | "yield"
                ) =>
            {
                // Property names after '.' or as object keys may be reserved words.
                self.p += 1;
                Ok(String::from(k))
            }
            other => Err(format!("expected identifier but found {:?}", other)),
        }
    }

    fn parse_program(&mut self) -> Result<Vec<Stmt>, String> {
        let mut out = Vec::new();
        while !matches!(self.peek(), Tok::Eof) {
            out.push(self.parse_stmt()?);
            if out.len() > 20000 {
                return Err(String::from("script too long"));
            }
        }
        Ok(out)
    }

    fn eat_semi(&mut self) {
        self.eat_p(";");
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        self.enter()?;
        let r = self.parse_stmt_inner();
        self.leave();
        r
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt, String> {
        if self.eat_p(";") {
            return Ok(Stmt::Empty);
        }
        if self.is_p("{") {
            let body = self.parse_block_body()?;
            return Ok(Stmt::Block(body));
        }
        if self.is_kw("var") || self.is_kw("let") || self.is_kw("const") {
            self.p += 1;
            let decls = self.parse_var_list()?;
            self.eat_semi();
            return Ok(Stmt::VarDecl(decls));
        }
        if self.eat_kw("function") {
            let name = self.ident_name()?;
            let params = self.parse_params()?;
            let body = self.parse_block_body()?;
            let def = Rc::new(FuncDef {
                name: name.clone(),
                params,
                body,
                is_arrow: false,
            });
            return Ok(Stmt::FuncDecl(name, def));
        }
        if self.eat_kw("if") {
            self.expect_p("(")?;
            let cond = self.parse_expr()?;
            self.expect_p(")")?;
            let then = self.parse_stmt()?;
            let els = if self.eat_kw("else") {
                Some(Box::new(self.parse_stmt()?))
            } else {
                None
            };
            return Ok(Stmt::If(cond, Box::new(then), els));
        }
        if self.eat_kw("while") {
            self.expect_p("(")?;
            let cond = self.parse_expr()?;
            self.expect_p(")")?;
            let body = self.parse_stmt()?;
            return Ok(Stmt::While(cond, Box::new(body)));
        }
        if self.eat_kw("do") {
            let body = self.parse_stmt()?;
            if !self.eat_kw("while") {
                return Err(String::from("expected 'while' after do body"));
            }
            self.expect_p("(")?;
            let cond = self.parse_expr()?;
            self.expect_p(")")?;
            self.eat_semi();
            return Ok(Stmt::DoWhile(Box::new(body), cond));
        }
        if self.eat_kw("for") {
            return self.parse_for();
        }
        if self.eat_kw("return") {
            let val = if self.is_p(";") || self.is_p("}") || matches!(self.peek(), Tok::Eof) {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.eat_semi();
            return Ok(Stmt::Return(val));
        }
        if self.eat_kw("break") {
            if matches!(self.peek(), Tok::Ident(_)) {
                self.p += 1;
            }
            self.eat_semi();
            return Ok(Stmt::Break);
        }
        if self.eat_kw("continue") {
            if matches!(self.peek(), Tok::Ident(_)) {
                self.p += 1;
            }
            self.eat_semi();
            return Ok(Stmt::Continue);
        }
        if self.eat_kw("try") {
            let body = self.parse_block_body()?;
            let mut catch = None;
            if self.eat_kw("catch") {
                let name = if self.eat_p("(") {
                    let n = self.ident_name()?;
                    self.expect_p(")")?;
                    n
                } else {
                    String::from("_error")
                };
                let cbody = self.parse_block_body()?;
                catch = Some((name, cbody));
            }
            let finally = if self.eat_kw("finally") {
                Some(self.parse_block_body()?)
            } else {
                None
            };
            if catch.is_none() && finally.is_none() {
                return Err(String::from("try without catch or finally"));
            }
            return Ok(Stmt::Try { body, catch, finally });
        }
        if self.eat_kw("throw") {
            let e = self.parse_expr()?;
            self.eat_semi();
            return Ok(Stmt::Throw(e));
        }
        if self.eat_kw("switch") {
            self.expect_p("(")?;
            let disc = self.parse_expr()?;
            self.expect_p(")")?;
            self.expect_p("{")?;
            let mut cases = Vec::new();
            while !self.eat_p("}") {
                if matches!(self.peek(), Tok::Eof) {
                    return Err(String::from("unterminated switch"));
                }
                let test = if self.eat_kw("case") {
                    let e = self.parse_expr()?;
                    self.expect_p(":")?;
                    Some(e)
                } else if self.eat_kw("default") {
                    self.expect_p(":")?;
                    None
                } else {
                    return Err(String::from("expected case or default in switch"));
                };
                let mut body = Vec::new();
                while !self.is_kw("case") && !self.is_kw("default") && !self.is_p("}") {
                    if matches!(self.peek(), Tok::Eof) {
                        break;
                    }
                    body.push(self.parse_stmt()?);
                }
                cases.push((test, body));
            }
            return Ok(Stmt::Switch(disc, cases));
        }
        if self.eat_kw("class") {
            return Err(String::from("ES6 classes are not supported"));
        }
        if self.eat_kw("debugger") {
            self.eat_semi();
            return Ok(Stmt::Empty);
        }
        if self.eat_kw("async") {
            if self.is_kw("function") {
                return self.parse_stmt_inner();
            }
            // Treat a lone `async` as an identifier expression.
            self.p -= 1;
        }
        let e = self.parse_expr()?;
        self.eat_semi();
        Ok(Stmt::Expr(e))
    }

    fn parse_block_body(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect_p("{")?;
        let mut out = Vec::new();
        while !self.eat_p("}") {
            if matches!(self.peek(), Tok::Eof) {
                return Err(String::from("unterminated block"));
            }
            out.push(self.parse_stmt()?);
            if out.len() > 20000 {
                return Err(String::from("block too long"));
            }
        }
        Ok(out)
    }

    fn parse_var_list(&mut self) -> Result<Vec<(String, Option<Expr>)>, String> {
        let mut decls = Vec::new();
        loop {
            let name = self.ident_name()?;
            let init = if self.eat_p("=") {
                Some(self.parse_assignment()?)
            } else {
                None
            };
            decls.push((name, init));
            if !self.eat_p(",") {
                break;
            }
        }
        Ok(decls)
    }

    fn parse_params(&mut self) -> Result<Vec<String>, String> {
        self.expect_p("(")?;
        let mut params = Vec::new();
        while !self.eat_p(")") {
            let name = self.ident_name()?;
            params.push(name);
            if self.is_p("=") {
                // Default parameter: consume and skip its initializer expression.
                self.p += 1;
                let _ = self.parse_assignment()?;
            }
            if !self.eat_p(",") {
                self.expect_p(")")?;
                break;
            }
            if params.len() > 64 {
                return Err(String::from("too many parameters"));
            }
        }
        Ok(params)
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.expect_p("(")?;
        let mut init: Option<Stmt> = None;
        let mut for_in_var: Option<String> = None;
        let mut is_for_in = false;
        let mut is_of = false;
        if self.is_p(";") {
            self.p += 1;
        } else if self.is_kw("var") || self.is_kw("let") || self.is_kw("const") {
            self.p += 1;
            let decls = self.parse_var_list()?;
            if decls.len() == 1 && decls[0].1.is_none() && (self.is_kw("in") || self.is_kw("of")) {
                is_for_in = true;
                is_of = self.is_kw("of");
                self.p += 1;
                for_in_var = Some(decls[0].0.clone());
            } else {
                init = Some(Stmt::VarDecl(decls));
                self.expect_p(";")?;
            }
        } else {
            let e = self.parse_expr()?;
            if (self.is_kw("in") || self.is_kw("of")) && matches!(e, Expr::Ident(_)) {
                is_for_in = true;
                is_of = self.is_kw("of");
                self.p += 1;
                if let Expr::Ident(n) = e {
                    for_in_var = Some(n);
                }
            } else {
                init = Some(Stmt::Expr(e));
                self.expect_p(";")?;
            }
        }
        if is_for_in {
            let iter = self.parse_expr()?;
            self.expect_p(")")?;
            let body = self.parse_stmt()?;
            return Ok(Stmt::ForIn {
                var: for_in_var.unwrap_or_default(),
                iter,
                body: Box::new(body),
                of: is_of,
            });
        }
        let test = if self.is_p(";") {
            None
        } else {
            Some(self.parse_expr()?)
        };
        self.expect_p(";")?;
        let update = if self.is_p(")") {
            None
        } else {
            Some(self.parse_expr()?)
        };
        self.expect_p(")")?;
        let body = self.parse_stmt()?;
        Ok(Stmt::For {
            init: init.map(Box::new),
            test,
            update,
            body: Box::new(body),
        })
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        let first = self.parse_assignment()?;
        if !self.is_p(",") {
            return Ok(first);
        }
        let mut list = vec![first];
        while self.eat_p(",") {
            list.push(self.parse_assignment()?);
        }
        Ok(Expr::Seq(list))
    }

    fn parse_assignment(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let r = self.parse_assignment_inner();
        self.leave();
        r
    }

    fn parse_assignment_inner(&mut self) -> Result<Expr, String> {
        if let Some(arrow) = self.try_arrow()? {
            return Ok(arrow);
        }
        let left = self.parse_conditional()?;
        // (op, logical kind: 0 = plain, 1 = &&=, 2 = ||=, 3 = ??=)
        let op: Option<Option<(BinOp, u8)>> = if self.is_p("=") {
            Some(None)
        } else if self.is_p("+=") {
            Some(Some((BinOp::Add, 0)))
        } else if self.is_p("-=") {
            Some(Some((BinOp::Sub, 0)))
        } else if self.is_p("*=") {
            Some(Some((BinOp::Mul, 0)))
        } else if self.is_p("/=") {
            Some(Some((BinOp::Div, 0)))
        } else if self.is_p("%=") {
            Some(Some((BinOp::Mod, 0)))
        } else if self.is_p("**=") {
            Some(Some((BinOp::Pow, 0)))
        } else if self.is_p("&=") {
            Some(Some((BinOp::BitAnd, 0)))
        } else if self.is_p("|=") {
            Some(Some((BinOp::BitOr, 0)))
        } else if self.is_p("^=") {
            Some(Some((BinOp::BitXor, 0)))
        } else if self.is_p("<<=") {
            Some(Some((BinOp::Shl, 0)))
        } else if self.is_p(">>=") {
            Some(Some((BinOp::Shr, 0)))
        } else if self.is_p(">>>=") {
            Some(Some((BinOp::UShr, 0)))
        } else if self.is_p("&&=") {
            Some(Some((BinOp::Add, 1)))
        } else if self.is_p("||=") {
            Some(Some((BinOp::Add, 2)))
        } else if self.is_p("??=") {
            Some(Some((BinOp::Add, 3)))
        } else {
            None
        };
        if let Some(op) = op {
            self.p += 1;
            let right = self.parse_assignment()?;
            if !matches!(left, Expr::Ident(_) | Expr::Member(_, _)) {
                return Err(String::from("invalid assignment target"));
            }
            return Ok(Expr::Assign(op, Box::new(left), Box::new(right)));
        }
        Ok(left)
    }

    fn try_arrow(&mut self) -> Result<Option<Expr>, String> {
        let save = self.p;
        if let Tok::Ident(name) = self.peek().clone() {
            if matches!(self.peek_at(1), Tok::P("=>")) {
                self.p += 2;
                let body = self.parse_arrow_body()?;
                let def = Rc::new(FuncDef {
                    name: String::new(),
                    params: vec![name],
                    body,
                    is_arrow: true,
                });
                return Ok(Some(Expr::Func(def)));
            }
        }
        if self.is_p("(") {
            self.p += 1;
            let mut params = Vec::new();
            let mut ok = true;
            loop {
                if self.eat_p(")") {
                    break;
                }
                if let Tok::Ident(n) = self.peek().clone() {
                    self.p += 1;
                    params.push(n);
                } else {
                    ok = false;
                    break;
                }
                if self.eat_p(",") {
                    continue;
                }
                if self.eat_p(")") {
                    break;
                }
                ok = false;
                break;
            }
            if ok && self.is_p("=>") {
                self.p += 1;
                let body = self.parse_arrow_body()?;
                let def = Rc::new(FuncDef {
                    name: String::new(),
                    params,
                    body,
                    is_arrow: true,
                });
                return Ok(Some(Expr::Func(def)));
            }
            self.p = save;
        }
        Ok(None)
    }

    fn parse_arrow_body(&mut self) -> Result<Vec<Stmt>, String> {
        if self.is_p("{") {
            self.parse_block_body()
        } else {
            let e = self.parse_assignment()?;
            Ok(vec![Stmt::Return(Some(e))])
        }
    }

    fn parse_conditional(&mut self) -> Result<Expr, String> {
        let cond = self.parse_binary(0)?;
        if self.eat_p("?") {
            let then = self.parse_assignment()?;
            self.expect_p(":")?;
            let els = self.parse_assignment()?;
            return Ok(Expr::Cond(Box::new(cond), Box::new(then), Box::new(els)));
        }
        Ok(cond)
    }

    fn binop_of(&self) -> Option<(BinOp, u8, bool, bool)> {
        // returns (op, precedence, right_assoc, is_logical)
        match self.peek() {
            Tok::P("??") => Some((BinOp::Add, 1, false, true)),
            Tok::P("||") => Some((BinOp::Add, 2, false, true)),
            Tok::P("&&") => Some((BinOp::Add, 3, false, true)),
            Tok::P("|") => Some((BinOp::BitOr, 4, false, false)),
            Tok::P("^") => Some((BinOp::BitXor, 5, false, false)),
            Tok::P("&") => Some((BinOp::BitAnd, 6, false, false)),
            Tok::P("==") => Some((BinOp::Eq, 7, false, false)),
            Tok::P("!=") => Some((BinOp::Ne, 7, false, false)),
            Tok::P("===") => Some((BinOp::StrictEq, 7, false, false)),
            Tok::P("!==") => Some((BinOp::StrictNe, 7, false, false)),
            Tok::P("<") => Some((BinOp::Lt, 8, false, false)),
            Tok::P("<=") => Some((BinOp::Le, 8, false, false)),
            Tok::P(">") => Some((BinOp::Gt, 8, false, false)),
            Tok::P(">=") => Some((BinOp::Ge, 8, false, false)),
            Tok::Kw("in") => Some((BinOp::In, 8, false, false)),
            Tok::Kw("instanceof") => Some((BinOp::InstanceOf, 8, false, false)),
            Tok::P("<<") => Some((BinOp::Shl, 9, false, false)),
            Tok::P(">>") => Some((BinOp::Shr, 9, false, false)),
            Tok::P(">>>") => Some((BinOp::UShr, 9, false, false)),
            Tok::P("+") => Some((BinOp::Add, 10, false, false)),
            Tok::P("-") => Some((BinOp::Sub, 10, false, false)),
            Tok::P("*") => Some((BinOp::Mul, 11, false, false)),
            Tok::P("/") => Some((BinOp::Div, 11, false, false)),
            Tok::P("%") => Some((BinOp::Mod, 11, false, false)),
            Tok::P("**") => Some((BinOp::Pow, 12, true, false)),
            _ => None,
        }
    }

    fn parse_binary(&mut self, min_prec: u8) -> Result<Expr, String> {
        self.enter()?;
        let r = self.parse_binary_inner(min_prec);
        self.leave();
        r
    }

    fn parse_binary_inner(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        loop {
            let Some((op, prec, right_assoc, is_logical)) = self.binop_of() else {
                break;
            };
            if prec < min_prec {
                break;
            }
            let log_op = match self.peek() {
                Tok::P("&&") => Some(LogOp::And),
                Tok::P("||") => Some(LogOp::Or),
                Tok::P("??") => Some(LogOp::Nullish),
                _ => None,
            };
            self.p += 1;
            let next_min = if right_assoc { prec } else { prec + 1 };
            let right = self.parse_binary(next_min)?;
            left = if is_logical {
                Expr::Logical(log_op.unwrap(), Box::new(left), Box::new(right))
            } else {
                Expr::Binary(op, Box::new(left), Box::new(right))
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let r = self.parse_unary_inner();
        self.leave();
        r
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, String> {
        if self.eat_kw("typeof") {
            let e = self.parse_unary()?;
            return Ok(Expr::Unary(UnOp::Typeof, Box::new(e)));
        }
        if self.eat_kw("void") {
            let e = self.parse_unary()?;
            return Ok(Expr::Unary(UnOp::Void, Box::new(e)));
        }
        if self.eat_kw("delete") {
            let e = self.parse_unary()?;
            return Ok(Expr::Unary(UnOp::Void, Box::new(e)));
        }
        if self.eat_kw("await") {
            return self.parse_unary();
        }
        if self.eat_p("!") {
            let e = self.parse_unary()?;
            return Ok(Expr::Unary(UnOp::Not, Box::new(e)));
        }
        if self.eat_p("~") {
            let e = self.parse_unary()?;
            return Ok(Expr::Unary(UnOp::BitNot, Box::new(e)));
        }
        if self.eat_p("+") {
            let e = self.parse_unary()?;
            return Ok(Expr::Unary(UnOp::Pos, Box::new(e)));
        }
        if self.eat_p("-") {
            let e = self.parse_unary()?;
            return Ok(Expr::Unary(UnOp::Neg, Box::new(e)));
        }
        if self.eat_p("++") {
            let e = self.parse_unary()?;
            return Ok(Expr::Update {
                inc: true,
                prefix: true,
                target: Box::new(e),
            });
        }
        if self.eat_p("--") {
            let e = self.parse_unary()?;
            return Ok(Expr::Update {
                inc: false,
                prefix: true,
                target: Box::new(e),
            });
        }
        let mut e = self.parse_lhs()?;
        if let Tok::P(op) = self.peek().clone() {
            if op == "++" || op == "--" {
                self.p += 1;
                e = Expr::Update {
                    inc: op == "++",
                    prefix: false,
                    target: Box::new(e),
                };
            }
        }
        Ok(e)
    }

    fn parse_args(&mut self) -> Result<Vec<Expr>, String> {
        self.expect_p("(")?;
        let mut args = Vec::new();
        while !self.eat_p(")") {
            args.push(self.parse_assignment()?);
            if !self.eat_p(",") {
                self.expect_p(")")?;
                break;
            }
            if args.len() > 64 {
                return Err(String::from("too many arguments"));
            }
        }
        Ok(args)
    }

    fn parse_lhs(&mut self) -> Result<Expr, String> {
        let mut e = if self.eat_kw("new") {
            let mut callee = if self.eat_kw("new") {
                let inner = self.parse_lhs()?;
                inner
            } else {
                self.parse_primary()?
            };
            loop {
                if self.eat_p(".") {
                    let name = self.ident_name()?;
                    callee = Expr::Member(Box::new(callee), Box::new(Expr::Str(name)));
                } else if self.eat_p("[") {
                    let idx = self.parse_expr()?;
                    self.expect_p("]")?;
                    callee = Expr::Member(Box::new(callee), Box::new(idx));
                } else {
                    break;
                }
            }
            let args = if self.is_p("(") {
                self.parse_args()?
            } else {
                Vec::new()
            };
            Expr::New(Box::new(callee), args)
        } else {
            self.parse_primary()?
        };
        loop {
            if self.eat_p(".") {
                let name = self.ident_name()?;
                e = Expr::Member(Box::new(e), Box::new(Expr::Str(name)));
            } else if self.eat_p("?.") {
                if self.is_p("(") {
                    let args = self.parse_args()?;
                    e = Expr::Call(Box::new(e), args);
                } else if self.eat_p("[") {
                    let idx = self.parse_expr()?;
                    self.expect_p("]")?;
                    e = Expr::Member(Box::new(e), Box::new(idx));
                } else {
                    let name = self.ident_name()?;
                    e = Expr::Member(Box::new(e), Box::new(Expr::Str(name)));
                }
            } else if self.eat_p("[") {
                let idx = self.parse_expr()?;
                self.expect_p("]")?;
                e = Expr::Member(Box::new(e), Box::new(idx));
            } else if self.is_p("(") {
                let args = self.parse_args()?;
                e = Expr::Call(Box::new(e), args);
            } else {
                break;
            }
        }
        Ok(e)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let r = self.parse_primary_inner();
        self.leave();
        r
    }

    fn parse_primary_inner(&mut self) -> Result<Expr, String> {
        match self.peek().clone() {
            Tok::Num(n) => {
                self.p += 1;
                Ok(Expr::Num(n))
            }
            Tok::Str(s) => {
                self.p += 1;
                Ok(Expr::Str(s))
            }
            Tok::Tpl(parts) => {
                self.p += 1;
                let mut out = Vec::new();
                for part in parts {
                    match part {
                        TplPart::Lit(l) => out.push(Expr::Str(l)),
                        TplPart::Code(code) => {
                            let toks = lex(&code)?;
                            let mut sub = Parser::new(toks);
                            let e = sub.parse_expr()?;
                            out.push(e);
                        }
                    }
                }
                Ok(Expr::Template(out))
            }
            Tok::Regex(src, flags) => {
                self.p += 1;
                Ok(Expr::Regex(src, flags))
            }
            Tok::Kw("true") => {
                self.p += 1;
                Ok(Expr::Bool(true))
            }
            Tok::Kw("false") => {
                self.p += 1;
                Ok(Expr::Bool(false))
            }
            Tok::Kw("null") => {
                self.p += 1;
                Ok(Expr::Null)
            }
            Tok::Kw("undefined") => {
                self.p += 1;
                Ok(Expr::Undef)
            }
            Tok::Kw("this") => {
                self.p += 1;
                Ok(Expr::This)
            }
            Tok::Kw("function") => {
                self.p += 1;
                let name = if matches!(self.peek(), Tok::Ident(_)) {
                    self.ident_name()?
                } else {
                    String::new()
                };
                let params = self.parse_params()?;
                let body = self.parse_block_body()?;
                Ok(Expr::Func(Rc::new(FuncDef {
                    name,
                    params,
                    body,
                    is_arrow: false,
                })))
            }
            Tok::Kw("async") => {
                self.p += 1;
                if self.is_kw("function") {
                    return self.parse_primary_inner();
                }
                Ok(Expr::Ident(String::from("async")))
            }
            Tok::Ident(name) => {
                self.p += 1;
                Ok(Expr::Ident(name))
            }
            Tok::Kw(k) if matches!(self.peek_at(1), Tok::P("=>")) => {
                // reserved-word arrow parameter
                self.p += 1;
                let _ = k;
                self.parse_primary()
            }
            Tok::P("(") => {
                self.p += 1;
                let e = self.parse_expr()?;
                self.expect_p(")")?;
                Ok(e)
            }
            Tok::P("[") => {
                self.p += 1;
                let mut items = Vec::new();
                while !self.eat_p("]") {
                    if self.is_p(",") {
                        self.p += 1;
                        items.push(Expr::Undef);
                        continue;
                    }
                    if self.eat_p("...") {
                        items.push(self.parse_assignment()?);
                    } else {
                        items.push(self.parse_assignment()?);
                    }
                    if !self.eat_p(",") {
                        self.expect_p("]")?;
                        break;
                    }
                    if items.len() > 4096 {
                        return Err(String::from("array literal too large"));
                    }
                }
                Ok(Expr::Array(items))
            }
            Tok::P("{") => {
                self.p += 1;
                let mut props = Vec::new();
                while !self.eat_p("}") {
                    let key = match self.peek().clone() {
                        Tok::Ident(n) => {
                            self.p += 1;
                            n
                        }
                        Tok::Str(s) => {
                            self.p += 1;
                            s
                        }
                        Tok::Num(n) => {
                            self.p += 1;
                            num_key(n)
                        }
                        Tok::Kw(k) => {
                            self.p += 1;
                            String::from(k)
                        }
                        other => return Err(format!("bad object key {:?}", other)),
                    };
                    let val = if self.eat_p(":") {
                        self.parse_assignment()?
                    } else if self.is_p("(") {
                        let params = self.parse_params()?;
                        let body = self.parse_block_body()?;
                        Expr::Func(Rc::new(FuncDef {
                            name: key.clone(),
                            params,
                            body,
                            is_arrow: false,
                        }))
                    } else {
                        Expr::Ident(key.clone())
                    };
                    props.push((key, val));
                    if !self.eat_p(",") {
                        self.expect_p("}")?;
                        break;
                    }
                    if props.len() > 512 {
                        return Err(String::from("object literal too large"));
                    }
                }
                Ok(Expr::Object(props))
            }
            Tok::P("...") => {
                self.p += 1;
                self.parse_assignment()
            }
            other => Err(format!("unexpected token {:?}", other)),
        }
    }
}

fn num_key(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{}", n)
    }
}

// ===========================================================================
// Runtime values
// ===========================================================================

pub type EnvRef = Rc<RefCell<Env>>;

pub struct Env {
    vars: Vec<(String, Value)>,
    parent: Option<EnvRef>,
}

impl Env {
    fn root() -> EnvRef {
        Rc::new(RefCell::new(Env { vars: Vec::new(), parent: None }))
    }

    fn child(parent: &EnvRef) -> EnvRef {
        Rc::new(RefCell::new(Env { vars: Vec::new(), parent: Some(parent.clone()) }))
    }

    fn get_local(&self, name: &str) -> Option<Value> {
        for (k, v) in self.vars.iter().rev() {
            if k == name {
                return Some(v.clone());
            }
        }
        None
    }

    fn define(&mut self, name: &str, val: Value) {
        for (k, v) in self.vars.iter_mut() {
            if k == name {
                *v = val;
                return;
            }
        }
        self.vars.push((String::from(name), val));
    }

    fn assign_local(&mut self, name: &str, val: &Value) -> bool {
        for (k, v) in self.vars.iter_mut() {
            if k == name {
                *v = val.clone();
                return true;
            }
        }
        false
    }
}

fn env_get(env: &EnvRef, name: &str) -> Option<Value> {
    let mut cur = Some(env.clone());
    while let Some(e) = cur {
        let b = e.borrow();
        if let Some(v) = b.get_local(name) {
            return Some(v);
        }
        cur = b.parent.clone();
    }
    None
}

fn env_define(env: &EnvRef, name: &str, val: Value) {
    env.borrow_mut().define(name, val);
}

/// Assigns to an existing binding anywhere up the chain; returns false when the
/// name is not declared (the caller then creates a global in sloppy mode).
fn env_assign(env: &EnvRef, name: &str, val: &Value) -> bool {
    let mut cur = Some(env.clone());
    while let Some(e) = cur {
        let mut b = e.borrow_mut();
        if b.assign_local(name, val) {
            return true;
        }
        cur = b.parent.clone();
    }
    false
}

#[derive(Clone)]
pub enum Value {
    Undef,
    Null,
    Bool(bool),
    Num(f64),
    Str(Rc<str>),
    Array(Rc<RefCell<Vec<Value>>>),
    Obj(Rc<RefCell<Vec<(String, Value)>>>),
    Func(Rc<FuncDef>, EnvRef),
    Native(&'static str),
    Ns(&'static str),
    Elem(usize),
    Doc,
    Style(usize),
    ClassList(usize),
    Regex(Rc<(String, String)>),
    Loc,
    Win,
}

fn vstr(s: &str) -> Value {
    Value::Str(Rc::from(s))
}

fn vstring(s: String) -> Value {
    Value::Str(Rc::from(s.as_str()))
}

fn new_obj() -> Rc<RefCell<Vec<(String, Value)>>> {
    Rc::new(RefCell::new(Vec::new()))
}

fn new_array(items: Vec<Value>) -> Value {
    Value::Array(Rc::new(RefCell::new(items)))
}

pub fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Undef | Value::Null => false,
        Value::Bool(b) => *b,
        Value::Num(n) => *n != 0.0 && !n.is_nan(),
        Value::Str(s) => !s.is_empty(),
        _ => true,
    }
}

pub fn num_to_str(n: f64) -> String {
    if n.is_nan() {
        return String::from("NaN");
    }
    if n.is_infinite() {
        return String::from(if n > 0.0 { "Infinity" } else { "-Infinity" });
    }
    if n == 0.0 {
        return String::from("0");
    }
    if n.fract() == 0.0 {
        if n.abs() < 9.0e15 {
            return format!("{}", n as i64);
        }
        return format!("{:.0}", n);
    }
    format!("{}", n)
}

pub fn to_string_val(v: &Value) -> String {
    match v {
        Value::Undef => String::from("undefined"),
        Value::Null => String::from("null"),
        Value::Bool(b) => String::from(if *b { "true" } else { "false" }),
        Value::Num(n) => num_to_str(*n),
        Value::Str(s) => String::from(&**s),
        Value::Array(a) => {
            let items = a.borrow();
            let mut out = String::new();
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                match x {
                    Value::Undef | Value::Null => {}
                    other => out.push_str(&to_string_val(other)),
                }
            }
            out
        }
        Value::Obj(_) => String::from("[object Object]"),
        Value::Func(def, _) => {
            if def.name.is_empty() {
                String::from("function () { [code] }")
            } else {
                format!("function {}() {{ [code] }}", def.name)
            }
        }
        Value::Native(_) => String::from("function () { [native code] }"),
        Value::Ns(_) => String::from("[object Object]"),
        Value::Elem(id) => format!("[object HTMLElement#{}]", id),
        Value::Doc => String::from("[object Document]"),
        Value::Style(_) => String::from("[object CSSStyleDeclaration]"),
        Value::ClassList(_) => String::from("[object DOMTokenList]"),
        Value::Regex(r) => format!("/{}/{}", r.0, r.1),
        Value::Loc => String::from("[object Location]"),
        Value::Win => String::from("[object Window]"),
    }
}

fn str_to_num(s: &str) -> f64 {
    let t = s.trim();
    if t.is_empty() {
        return 0.0;
    }
    if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(rest, 16).map(|v| v as f64).unwrap_or(f64::NAN);
    }
    if let Some(rest) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        return u64::from_str_radix(rest, 2).map(|v| v as f64).unwrap_or(f64::NAN);
    }
    if let Some(rest) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        return u64::from_str_radix(rest, 8).map(|v| v as f64).unwrap_or(f64::NAN);
    }
    if t == "Infinity" || t == "+Infinity" {
        return f64::INFINITY;
    }
    if t == "-Infinity" {
        return f64::NEG_INFINITY;
    }
    if t.eq_ignore_ascii_case("nan") {
        return f64::NAN;
    }
    // Reject Rust-only spellings like "inf" that JavaScript would not accept.
    let bytes = t.as_bytes();
    let mut i = 0;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    if i >= bytes.len() {
        return f64::NAN;
    }
    let body = &t[i..];
    if !body
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b'e' || b == b'E' || b == b'+' || b == b'-')
    {
        return f64::NAN;
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

pub fn to_number(v: &Value) -> f64 {
    match v {
        Value::Undef => f64::NAN,
        Value::Null => 0.0,
        Value::Bool(b) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Value::Num(n) => *n,
        Value::Str(s) => str_to_num(s),
        Value::Array(_) => str_to_num(&to_string_val(v)),
        _ => f64::NAN,
    }
}

fn to_i32(v: &Value) -> i32 {
    let n = to_number(v);
    if !n.is_finite() || n == 0.0 {
        return 0;
    }
    let m = n.trunc() % 4294967296.0;
    let u = if m < 0.0 { m + 4294967296.0 } else { m };
    (u as u32) as i32
}

fn to_usize(v: &Value) -> usize {
    let n = to_number(v);
    if !n.is_finite() || n <= 0.0 {
        0
    } else {
        n.trunc() as usize
    }
}

fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Undef => "undefined",
        Value::Null => "object",
        Value::Bool(_) => "boolean",
        Value::Num(_) => "number",
        Value::Str(_) => "string",
        Value::Func(..) | Value::Native(_) => "function",
        _ => "object",
    }
}

fn strict_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Undef, Value::Undef) | (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Num(x), Value::Num(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Elem(x), Value::Elem(y)) => x == y,
        (Value::Style(x), Value::Style(y)) => x == y,
        (Value::ClassList(x), Value::ClassList(y)) => x == y,
        (Value::Regex(x), Value::Regex(y)) => Rc::ptr_eq(x, y),
        (Value::Func(x, _), Value::Func(y, _)) => Rc::ptr_eq(x, y),
        (Value::Array(x), Value::Array(y)) => Rc::ptr_eq(x, y),
        (Value::Obj(x), Value::Obj(y)) => Rc::ptr_eq(x, y),
        (Value::Native(x), Value::Native(y)) => x == y,
        (Value::Ns(x), Value::Ns(y)) => x == y,
        (Value::Doc, Value::Doc) | (Value::Loc, Value::Loc) | (Value::Win, Value::Win) => true,
        _ => false,
    }
}

fn loose_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Undef | Value::Null, Value::Undef | Value::Null) => true,
        (Value::Num(_), Value::Num(_)) | (Value::Str(_), Value::Str(_)) | (Value::Bool(_), Value::Bool(_)) => {
            strict_eq(a, b)
        }
        (Value::Num(_), Value::Str(_)) | (Value::Str(_), Value::Num(_)) => to_number(a) == to_number(b),
        (Value::Bool(_), _) => loose_eq(&Value::Num(if is_truthy(a) { 1.0 } else { 0.0 }), b),
        (_, Value::Bool(_)) => loose_eq(a, &Value::Num(if is_truthy(b) { 1.0 } else { 0.0 })),
        (Value::Str(_), Value::Array(_)) | (Value::Array(_), Value::Str(_)) => to_string_val(a) == to_string_val(b),
        (_, Value::Array(_)) => {
            if matches!(a, Value::Array(_)) {
                strict_eq(a, b)
            } else {
                loose_eq(a, &vstring(to_string_val(b)))
            }
        }
        (Value::Array(_), _) => {
            if matches!(b, Value::Obj(_)) {
                false
            } else {
                loose_eq(&vstring(to_string_val(a)), b)
            }
        }
        _ => strict_eq(a, b),
    }
}

// ===========================================================================
// Errors
// ===========================================================================

enum JsErr {
    Throw(Value),
    Fatal(String),
}

type JsResult<T> = Result<T, JsErr>;

fn err_value(name: &str, msg: &str) -> Value {
    let o = new_obj();
    o.borrow_mut().push((String::from("name"), vstr(name)));
    o.borrow_mut().push((String::from("message"), vstr(msg)));
    Value::Obj(o)
}

fn throw_error<T>(name: &str, msg: impl AsRef<str>) -> JsResult<T> {
    Err(JsErr::Throw(err_value(name, msg.as_ref())))
}

fn throw_type<T>(msg: impl AsRef<str>) -> JsResult<T> {
    throw_error("TypeError", msg)
}

fn throw_range<T>(msg: impl AsRef<str>) -> JsResult<T> {
    throw_error("RangeError", msg)
}

fn fatal_err<T>(msg: impl AsRef<str>) -> JsResult<T> {
    Err(JsErr::Fatal(String::from(msg.as_ref())))
}

fn describe_err(e: &JsErr) -> String {
    match e {
        JsErr::Fatal(m) => m.clone(),
        JsErr::Throw(v) => match v {
            Value::Obj(o) => {
                let b = o.borrow();
                let name = b
                    .iter()
                    .find(|(k, _)| k == "name")
                    .map(|(_, v)| to_string_val(v))
                    .unwrap_or_default();
                let msg = b
                    .iter()
                    .find(|(k, _)| k == "message")
                    .map(|(_, v)| to_string_val(v))
                    .unwrap_or_default();
                if name.is_empty() {
                    if msg.is_empty() {
                        String::from("[object Object]")
                    } else {
                        msg
                    }
                } else if msg.is_empty() {
                    name
                } else {
                    format!("{}: {}", name, msg)
                }
            }
            other => to_string_val(other),
        },
    }
}

// ===========================================================================
// Interpreter state
// ===========================================================================

#[derive(Clone)]
struct Timer {
    id: i32,
    func: Option<Value>,
    code: Option<String>,
    due: f64,
    interval: Option<f64>,
}

#[derive(Clone)]
struct Listener {
    target: usize,
    event: String,
    func: Value,
    /// True when installed through an on<event> property (replaced on reassignment).
    from_prop: bool,
}

enum Flow {
    Normal,
    Break,
    Continue,
    Return(Value),
}

pub struct Interp {
    dom: DomRef,
    globals: EnvRef,
    steps: u64,
    max_steps: u64,
    depth: usize,
    this_stack: Vec<Value>,
    pub output: String,
    timers: Vec<Timer>,
    next_timer_id: i32,
    listeners: Vec<Listener>,
    href: String,
    write_buf: String,
    mutated: bool,
    pub errors: Vec<String>,
    pub last_alert: Option<String>,
    rng: u32,
    prevented: bool,
    stopped: bool,
    protos: Vec<(usize, Value)>,
    instances: Vec<(usize, usize)>,
    now: f64,
    pending_nav: Option<String>,
}

const MAX_DEPTH: usize = 96;

impl Interp {
    pub fn new(dom: DomRef, href: &str) -> Self {
        let globals = Env::root();
        let mut it = Self {
            dom,
            globals: globals.clone(),
            steps: 0,
            max_steps: 4_000_000,
            depth: 0,
            this_stack: Vec::new(),
            output: String::new(),
            timers: Vec::new(),
            next_timer_id: 1,
            listeners: Vec::new(),
            href: String::from(href),
            write_buf: String::new(),
            mutated: false,
            errors: Vec::new(),
            last_alert: None,
            rng: 0x9E37_79B9,
            prevented: false,
            stopped: false,
            protos: Vec::new(),
            instances: Vec::new(),
            now: 0.0,
            pending_nav: None,
        };
        it.install_globals();
        it
    }

    fn install_globals(&mut self) {
        let g = self.globals.clone();
        env_define(&g, "undefined", Value::Undef);
        env_define(&g, "NaN", Value::Num(f64::NAN));
        env_define(&g, "Infinity", Value::Num(f64::INFINITY));
        env_define(&g, "window", Value::Win);
        env_define(&g, "self", Value::Win);
        env_define(&g, "globalThis", Value::Win);
        env_define(&g, "document", Value::Doc);
        env_define(&g, "location", Value::Loc);
        env_define(&g, "console", Value::Ns("console"));
        env_define(&g, "Math", Value::Ns("Math"));
        env_define(&g, "JSON", Value::Ns("JSON"));
        env_define(&g, "navigator", Value::Ns("navigator"));
        env_define(&g, "history", Value::Ns("history"));
        env_define(&g, "localStorage", Value::Ns("storage"));
        env_define(&g, "sessionStorage", Value::Ns("storage"));
        env_define(&g, "String", Value::Native("String"));
        env_define(&g, "Number", Value::Native("Number"));
        env_define(&g, "Boolean", Value::Native("Boolean"));
        env_define(&g, "Array", Value::Native("Array"));
        env_define(&g, "Object", Value::Native("Object"));
        env_define(&g, "RegExp", Value::Native("RegExp"));
        env_define(&g, "Date", Value::Native("Date"));
        env_define(&g, "Image", Value::Native("Image"));
        env_define(&g, "Error", Value::Native("Error"));
        env_define(&g, "TypeError", Value::Native("TypeError"));
        env_define(&g, "RangeError", Value::Native("RangeError"));
        env_define(&g, "SyntaxError", Value::Native("SyntaxError"));
        env_define(&g, "parseInt", Value::Native("parseInt"));
        env_define(&g, "parseFloat", Value::Native("parseFloat"));
        env_define(&g, "isNaN", Value::Native("isNaN"));
        env_define(&g, "isFinite", Value::Native("isFinite"));
        env_define(&g, "encodeURIComponent", Value::Native("encodeURIComponent"));
        env_define(&g, "decodeURIComponent", Value::Native("decodeURIComponent"));
        env_define(&g, "setTimeout", Value::Native("setTimeout"));
        env_define(&g, "setInterval", Value::Native("setInterval"));
        env_define(&g, "clearTimeout", Value::Native("clearTimeout"));
        env_define(&g, "clearInterval", Value::Native("clearTimeout"));
        env_define(&g, "requestAnimationFrame", Value::Native("requestAnimationFrame"));
        env_define(&g, "alert", Value::Native("alert"));
        env_define(&g, "confirm", Value::Native("confirm"));
        env_define(&g, "prompt", Value::Native("prompt"));
    }

    pub fn dom(&self) -> &DomRef {
        &self.dom
    }

    pub fn mutated(&self) -> bool {
        self.mutated
    }

    pub fn clear_mutated(&mut self) {
        self.mutated = false;
    }

    pub fn set_location(&mut self, href: &str) {
        self.href = String::from(href);
    }

    pub fn has_pending_timers(&self) -> bool {
        !self.timers.is_empty()
    }

    pub fn next_timer_due(&self) -> Option<f64> {
        let mut best: Option<f64> = None;
        for t in &self.timers {
            best = Some(match best {
                Some(b) if b <= t.due => b,
                _ => t.due,
            });
        }
        best
    }

    fn tick(&mut self) -> JsResult<()> {
        self.steps += 1;
        if self.steps > self.max_steps {
            return fatal_err("script exceeded its step budget (possible infinite loop)");
        }
        Ok(())
    }

    fn flush_write(&mut self) {
        if self.write_buf.is_empty() {
            return;
        }
        let html_text = core::mem::take(&mut self.write_buf);
        let body = self.dom.borrow().body();
        self.dom.borrow_mut().append_html_fragment(body, &html_text);
        self.mutated = true;
    }

    pub fn take_write_buf(&mut self) -> String {
        core::mem::take(&mut self.write_buf)
    }

    /// Compiles and runs one script. Returns true on success; errors are collected in
    /// `self.errors` and never abort the page.
    pub fn run_script(&mut self, src: &str) -> bool {
        self.steps = 0;
        self.max_steps = 4_000_000;
        self.depth = 0;
        let ast = match compile(src) {
            Ok(a) => a,
            Err(msg) => {
                self.errors.push(format!("SyntaxError: {}", msg));
                return false;
            }
        };
        let g = self.globals.clone();
        let r = self.exec_stmts(&ast, &g);
        self.flush_write();
        match r {
            Ok(_) => true,
            Err(e) => {
                self.errors.push(describe_err(&e));
                false
            }
        }
    }

    // -----------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------

    fn hoist(&mut self, stmts: &[Stmt], env: &EnvRef) {
        for s in stmts {
            if let Stmt::FuncDecl(name, def) = s {
                env_define(env, name, Value::Func(def.clone(), env.clone()));
            }
        }
    }

    fn exec_stmts(&mut self, stmts: &[Stmt], env: &EnvRef) -> JsResult<Flow> {
        self.hoist(stmts, env);
        for s in stmts {
            let f = self.exec_stmt(s, env)?;
            if !matches!(f, Flow::Normal) {
                return Ok(f);
            }
        }
        Ok(Flow::Normal)
    }

    fn exec_stmt(&mut self, stmt: &Stmt, env: &EnvRef) -> JsResult<Flow> {
        self.tick()?;
        match stmt {
            Stmt::Empty => Ok(Flow::Normal),
            Stmt::Expr(e) => {
                self.eval(e, env)?;
                Ok(Flow::Normal)
            }
            Stmt::VarDecl(decls) => {
                for (name, init) in decls {
                    let v = match init {
                        Some(e) => self.eval(e, env)?,
                        None => Value::Undef,
                    };
                    if init.is_some() || env.borrow().get_local(name).is_none() {
                        env.borrow_mut().define(name, v);
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::FuncDecl(_, _) => Ok(Flow::Normal), // hoisted by exec_stmts
            Stmt::Block(body) => {
                let benv = Env::child(env);
                self.exec_stmts(body, &benv)
            }
            Stmt::If(cond, then, els) => {
                if is_truthy(&self.eval(cond, env)?) {
                    self.exec_stmt(then, env)
                } else if let Some(el) = els {
                    self.exec_stmt(el, env)
                } else {
                    Ok(Flow::Normal)
                }
            }
            Stmt::While(cond, body) => {
                loop {
                    self.tick()?;
                    if !is_truthy(&self.eval(cond, env)?) {
                        break;
                    }
                    match self.exec_stmt(body, env)? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::DoWhile(body, cond) => {
                loop {
                    self.tick()?;
                    match self.exec_stmt(body, env)? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                    }
                    if !is_truthy(&self.eval(cond, env)?) {
                        break;
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::For { init, test, update, body } => {
                let fenv = Env::child(env);
                if let Some(i) = init {
                    self.exec_stmt(i, &fenv)?;
                }
                loop {
                    self.tick()?;
                    if let Some(t) = test {
                        if !is_truthy(&self.eval(t, &fenv)?) {
                            break;
                        }
                    }
                    match self.exec_stmt(body, &fenv)? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                    }
                    if let Some(u) = update {
                        self.eval(u, &fenv)?;
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::ForIn { var, iter, body, of } => {
                let target = self.eval(iter, env)?;
                let mut items: Vec<Value> = Vec::new();
                match (&target, of) {
                    (Value::Array(a), true) => items = a.borrow().clone(),
                    (Value::Str(s), true) => {
                        for ch in s.chars() {
                            let mut buf = [0u8; 4];
                            items.push(vstr(ch.encode_utf8(&mut buf)));
                        }
                    }
                    (Value::Array(a), false) => {
                        for i in 0..a.borrow().len() {
                            items.push(vstring(format!("{}", i)));
                        }
                    }
                    (Value::Obj(o), _) => {
                        for (k, _) in o.borrow().iter() {
                            items.push(vstr(k));
                        }
                    }
                    (Value::Str(s), false) => {
                        for i in 0..s.chars().count() {
                            items.push(vstring(format!("{}", i)));
                        }
                    }
                    (Value::Elem(id), true) => {
                        let d = self.dom.borrow();
                        for c in d.element_children(*id) {
                            items.push(Value::Elem(c));
                        }
                    }
                    _ => {}
                }
                for item in items {
                    self.tick()?;
                    let ienv = Env::child(env);
                    env_define(&ienv, var, item);
                    match self.exec_stmt(body, &ienv)? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::Switch(disc, cases) => {
                let d = self.eval(disc, env)?;
                let mut start: Option<usize> = None;
                let mut default_idx: Option<usize> = None;
                for (i, (test, _)) in cases.iter().enumerate() {
                    match test {
                        Some(t) => {
                            let v = self.eval(t, env)?;
                            if strict_eq(&d, &v) {
                                start = Some(i);
                                break;
                            }
                        }
                        None => default_idx = Some(i),
                    }
                }
                let idx = match start.or(default_idx) {
                    Some(i) => i,
                    None => return Ok(Flow::Normal),
                };
                for (_, body) in cases.iter().skip(idx) {
                    match self.exec_stmts(body, env)? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::Return(e) => {
                let v = match e {
                    Some(expr) => self.eval(expr, env)?,
                    None => Value::Undef,
                };
                Ok(Flow::Return(v))
            }
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Throw(e) => {
                let v = self.eval(e, env)?;
                Err(JsErr::Throw(v))
            }
            Stmt::Try { body, catch, finally } => {
                let mut result = self.exec_stmts(body, env);
                if let Err(JsErr::Throw(v)) = &result {
                    if let Some((name, cbody)) = catch {
                        let cenv = Env::child(env);
                        env_define(&cenv, name, v.clone());
                        result = self.exec_stmts(cbody, &cenv);
                    }
                }
                if let Some(fbody) = finally {
                    match self.exec_stmts(fbody, env) {
                        Ok(Flow::Normal) => {}
                        Ok(other) => return Ok(other),
                        Err(e) => return Err(e),
                    }
                }
                result
            }
        }
    }

    // -----------------------------------------------------------------------
    // Expressions
    // -----------------------------------------------------------------------

    fn lookup(&mut self, name: &str, env: &EnvRef) -> JsResult<Value> {
        if let Some(v) = env_get(env, name) {
            return Ok(v);
        }
        match name {
            "undefined" => Ok(Value::Undef),
            "NaN" => Ok(Value::Num(f64::NAN)),
            "Infinity" => Ok(Value::Num(f64::INFINITY)),
            _ => throw_error("ReferenceError", format!("{} is not defined", name)),
        }
    }

    fn assign_ident(&mut self, name: &str, val: Value, env: &EnvRef) {
        if !env_assign(env, name, &val) {
            env_define(&self.globals.clone(), name, val);
        }
    }

    fn eval(&mut self, expr: &Expr, env: &EnvRef) -> JsResult<Value> {
        match expr {
            Expr::Num(n) => Ok(Value::Num(*n)),
            Expr::Str(s) => Ok(vstr(s)),
            Expr::Bool(b) => Ok(Value::Bool(*b)),
            Expr::Null => Ok(Value::Null),
            Expr::Undef => Ok(Value::Undef),
            Expr::This => Ok(self.this_stack.last().cloned().unwrap_or(Value::Win)),
            Expr::Ident(name) => self.lookup(name, env),
            Expr::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for e in items {
                    self.tick()?;
                    out.push(self.eval(e, env)?);
                }
                Ok(new_array(out))
            }
            Expr::Object(props) => {
                let o = new_obj();
                for (k, ve) in props {
                    let v = self.eval(ve, env)?;
                    let mut b = o.borrow_mut();
                    if let Some(slot) = b.iter_mut().find(|(name, _)| name == k) {
                        slot.1 = v;
                    } else {
                        b.push((k.clone(), v));
                    }
                }
                Ok(Value::Obj(o))
            }
            Expr::Regex(src, flags) => Ok(Value::Regex(Rc::new((src.clone(), flags.clone())))),
            Expr::Func(def) => Ok(Value::Func(def.clone(), env.clone())),
            Expr::Seq(list) => {
                let mut last = Value::Undef;
                for e in list {
                    last = self.eval(e, env)?;
                }
                Ok(last)
            }
            Expr::Template(parts) => {
                let mut out = String::new();
                for p in parts {
                    out.push_str(&to_string_val(&self.eval(p, env)?));
                }
                Ok(vstring(out))
            }
            Expr::Member(obj, key) => {
                let o = self.eval(obj, env)?;
                let k = self.eval(key, env)?;
                self.get_prop_val(&o, &k)
            }
            Expr::Call(callee, args) => {
                // Direct method calls keep their receiver as `this`.
                let (func, this) = match callee.as_ref() {
                    Expr::Member(obj, key) => {
                        let o = self.eval(obj, env)?;
                        let k = self.eval(key, env)?;
                        let f = self.get_prop_val(&o, &k)?;
                        (f, o)
                    }
                    other => (self.eval(other, env)?, Value::Undef),
                };
                let mut evaled = Vec::with_capacity(args.len());
                for a in args {
                    evaled.push(self.eval(a, env)?);
                }
                self.call_value(func, this, evaled)
            }
            Expr::New(callee, args) => {
                let func = self.eval(callee, env)?;
                let mut evaled = Vec::with_capacity(args.len());
                for a in args {
                    evaled.push(self.eval(a, env)?);
                }
                self.construct(func, evaled)
            }
            Expr::Unary(op, inner) => {
                // `typeof undeclared` must not throw.
                if let UnOp::Typeof = op {
                    if let Expr::Ident(name) = inner.as_ref() {
                        return Ok(vstr(match env_get(env, name) {
                            Some(v) => type_of(&v),
                            None => "undefined",
                        }));
                    }
                }
                let v = self.eval(inner, env)?;
                Ok(match op {
                    UnOp::Not => Value::Bool(!is_truthy(&v)),
                    UnOp::Neg => Value::Num(-to_number(&v)),
                    UnOp::Pos => Value::Num(to_number(&v)),
                    UnOp::BitNot => Value::Num(!to_i32(&v) as f64),
                    UnOp::Typeof => vstr(type_of(&v)),
                    UnOp::Void => Value::Undef,
                })
            }
            Expr::Update { inc, prefix, target } => {
                let old = self.eval(target, env)?;
                let oldn = to_number(&old);
                let newn = if *inc { oldn + 1.0 } else { oldn - 1.0 };
                self.store(target, Value::Num(newn), env)?;
                Ok(Value::Num(if *prefix { newn } else { oldn }))
            }
            Expr::Logical(op, l, r) => {
                let lv = self.eval(l, env)?;
                match op {
                    LogOp::And => {
                        if is_truthy(&lv) {
                            self.eval(r, env)
                        } else {
                            Ok(lv)
                        }
                    }
                    LogOp::Or => {
                        if is_truthy(&lv) {
                            Ok(lv)
                        } else {
                            self.eval(r, env)
                        }
                    }
                    LogOp::Nullish => {
                        if matches!(lv, Value::Undef | Value::Null) {
                            self.eval(r, env)
                        } else {
                            Ok(lv)
                        }
                    }
                }
            }
            Expr::Cond(c, t, f) => {
                if is_truthy(&self.eval(c, env)?) {
                    self.eval(t, env)
                } else {
                    self.eval(f, env)
                }
            }
            Expr::Binary(op, l, r) => {
                let a = self.eval(l, env)?;
                let b = self.eval(r, env)?;
                self.binary(*op, a, b)
            }
            Expr::Assign(op, target, rhs) => match op {
                None => {
                    let v = self.eval(rhs, env)?;
                    self.store(target, v.clone(), env)?;
                    Ok(v)
                }
                Some((bop, kind)) => {
                    let cur = self.eval(target, env)?;
                    let skip = match kind {
                        1 => !is_truthy(&cur),
                        2 => is_truthy(&cur),
                        3 => !matches!(cur, Value::Undef | Value::Null),
                        _ => false,
                    };
                    if skip {
                        return Ok(cur);
                    }
                    let v = self.eval(rhs, env)?;
                    let newv = if *kind == 0 {
                        self.binary(*bop, cur, v)?
                    } else {
                        v
                    };
                    self.store(target, newv.clone(), env)?;
                    Ok(newv)
                }
            },
        }
    }

    fn store(&mut self, target: &Expr, val: Value, env: &EnvRef) -> JsResult<()> {
        match target {
            Expr::Ident(name) => {
                self.assign_ident(name, val, env);
                Ok(())
            }
            Expr::Member(obj, key) => {
                let o = self.eval(obj, env)?;
                let k = self.eval(key, env)?;
                self.set_prop_val(&o, &k, val)
            }
            _ => throw_error("ReferenceError", "invalid assignment target"),
        }
    }

    fn binary(&mut self, op: BinOp, a: Value, b: Value) -> JsResult<Value> {
        let out = match op {
            BinOp::Add => {
                if matches!(a, Value::Str(_)) || matches!(b, Value::Str(_)) {
                    vstring(format!("{}{}", to_string_val(&a), to_string_val(&b)))
                } else if matches!(a, Value::Array(_)) || matches!(b, Value::Array(_)) {
                    vstring(format!("{}{}", to_string_val(&a), to_string_val(&b)))
                } else {
                    Value::Num(to_number(&a) + to_number(&b))
                }
            }
            BinOp::Sub => Value::Num(to_number(&a) - to_number(&b)),
            BinOp::Mul => Value::Num(to_number(&a) * to_number(&b)),
            BinOp::Div => Value::Num(to_number(&a) / to_number(&b)),
            BinOp::Mod => Value::Num(to_number(&a) % to_number(&b)),
            BinOp::Pow => Value::Num(to_number(&a).powf(to_number(&b))),
            BinOp::Lt => Value::Bool(cmp_lt(&a, &b)),
            BinOp::Le => Value::Bool(cmp_lt(&a, &b) || loose_eq(&a, &b)),
            BinOp::Gt => Value::Bool(cmp_lt(&b, &a)),
            BinOp::Ge => Value::Bool(cmp_lt(&b, &a) || loose_eq(&a, &b)),
            BinOp::Eq => Value::Bool(loose_eq(&a, &b)),
            BinOp::Ne => Value::Bool(!loose_eq(&a, &b)),
            BinOp::StrictEq => Value::Bool(strict_eq(&a, &b)),
            BinOp::StrictNe => Value::Bool(!strict_eq(&a, &b)),
            BinOp::BitAnd => Value::Num((to_i32(&a) & to_i32(&b)) as f64),
            BinOp::BitOr => Value::Num((to_i32(&a) | to_i32(&b)) as f64),
            BinOp::BitXor => Value::Num((to_i32(&a) ^ to_i32(&b)) as f64),
            BinOp::Shl => Value::Num((to_i32(&a).wrapping_shl(to_i32(&b) as u32 & 31)) as f64),
            BinOp::Shr => Value::Num((to_i32(&a).wrapping_shr(to_i32(&b) as u32 & 31)) as f64),
            BinOp::UShr => Value::Num(((to_i32(&a) as u32).wrapping_shr(to_i32(&b) as u32 & 31)) as f64),
            BinOp::In => match &b {
                Value::Obj(o) => {
                    let k = to_string_val(&a);
                    Value::Bool(o.borrow().iter().any(|(name, _)| *name == k))
                }
                Value::Array(arr) => {
                    let n = to_number(&a);
                    let len = arr.borrow().len() as f64;
                    Value::Bool(n.is_finite() && n >= 0.0 && n < len && n.fract() == 0.0)
                }
                _ => return throw_type("right-hand side of 'in' is not an object"),
            },
            BinOp::InstanceOf => {
                let r = match &b {
                    Value::Native("Array") => matches!(a, Value::Array(_)),
                    Value::Native("Object") => {
                        matches!(a, Value::Obj(_) | Value::Array(_) | Value::Func(..) | Value::Elem(_) | Value::Doc)
                    }
                    Value::Native("Function") => matches!(a, Value::Func(..) | Value::Native(_)),
                    Value::Native("RegExp") => matches!(a, Value::Regex(_)),
                    Value::Native("Error") | Value::Native("TypeError") | Value::Native("RangeError")
                    | Value::Native("SyntaxError") => matches!(a, Value::Obj(_)),
                    Value::Native("String") => matches!(a, Value::Str(_)),
                    Value::Native("Number") => matches!(a, Value::Num(_)),
                    Value::Native("Boolean") => matches!(a, Value::Bool(_)),
                    Value::Func(def, _) => match &a {
                        Value::Obj(o) => {
                            let key = Rc::as_ptr(o) as usize;
                            let want = Rc::as_ptr(def) as usize;
                            self.instances.iter().any(|(o, c)| *o == key && *c == want)
                        }
                        _ => false,
                    },
                    _ => false,
                };
                Value::Bool(r)
            }
        };
        Ok(out)
    }
}

fn cmp_lt(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => x < y,
        _ => to_number(a) < to_number(b),
    }
}

fn compile(src: &str) -> Result<Vec<Stmt>, String> {
    let toks = lex(src)?;
    let mut p = Parser::new(toks);
    p.parse_program()
}

impl Interp {
    // -----------------------------------------------------------------------
    // Calls
    // -----------------------------------------------------------------------

    fn call_value(&mut self, callee: Value, this: Value, args: Vec<Value>) -> JsResult<Value> {
        match callee {
            Value::Func(def, closure) => self.call_function(&def, &closure, this, args),
            Value::Native(name) => self.call_native(name, this, args),
            other => throw_type(format!("{} is not a function", to_string_val(&other))),
        }
    }

    fn call_function(&mut self, def: &Rc<FuncDef>, closure: &EnvRef, this: Value, args: Vec<Value>) -> JsResult<Value> {
        if self.depth >= MAX_DEPTH {
            return fatal_err("too much recursion");
        }
        self.depth += 1;
        let fenv = Env::child(closure);
        if !def.name.is_empty() && !def.is_arrow {
            env_define(&fenv, &def.name, Value::Func(def.clone(), closure.clone()));
        }
        for (i, p) in def.params.iter().enumerate() {
            env_define(&fenv, p, args.get(i).cloned().unwrap_or(Value::Undef));
        }
        env_define(&fenv, "arguments", new_array(args.clone()));
        let prev_this = if def.is_arrow {
            None
        } else {
            self.this_stack.push(this);
            Some(())
        };
        let r = self.exec_stmts(&def.body, &fenv);
        if prev_this.is_some() {
            self.this_stack.pop();
        }
        self.depth -= 1;
        match r? {
            Flow::Return(v) => Ok(v),
            _ => Ok(Value::Undef),
        }
    }

    fn construct(&mut self, callee: Value, args: Vec<Value>) -> JsResult<Value> {
        match callee {
            Value::Func(def, closure) => {
                let proto = self.func_proto(&def);
                let this = new_obj();
                if let Some(Value::Obj(p)) = proto {
                    this.borrow_mut().extend(p.borrow().iter().cloned());
                }
                let inst_key = Rc::as_ptr(&this) as usize;
                let ctor_key = Rc::as_ptr(&def) as usize;
                if !self.instances.iter().any(|(o, c)| *o == inst_key && *c == ctor_key) {
                    self.instances.push((inst_key, ctor_key));
                }
                let res = self.call_function(&def, &closure, Value::Obj(this.clone()), args)?;
                match res {
                    Value::Obj(_) | Value::Array(_) | Value::Func(..) | Value::Elem(_) | Value::Regex(_) => Ok(res),
                    _ => Ok(Value::Obj(this)),
                }
            }
            Value::Native(name) => self.call_native(name, Value::Undef, args),
            other => throw_type(format!("{} is not a constructor", to_string_val(&other))),
        }
    }

    fn func_proto(&mut self, def: &Rc<FuncDef>) -> Option<Value> {
        let key = Rc::as_ptr(def) as usize;
        self.protos.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone())
    }

    fn ensure_proto(&mut self, def: &Rc<FuncDef>) -> Value {
        if let Some(v) = self.func_proto(def) {
            return v;
        }
        let o = Value::Obj(new_obj());
        self.protos.push((Rc::as_ptr(def) as usize, o.clone()));
        o
    }

    // -----------------------------------------------------------------------
    // DOM helpers exposed to native methods
    // -----------------------------------------------------------------------

    fn dom_text(&self, n: usize) -> String {
        let d = self.dom.borrow();
        d.text_content(n)
    }

    fn elem_token(&mut self, target: &Value, key: &str) -> JsResult<usize> {
        match target {
            Value::Elem(id) => Ok(*id),
            _ => throw_type(format!("'{}' called on a non-element receiver", key)),
        }
    }

    /// Adds every class token in `class` to the inline style of node `id`.
    fn style_set(&mut self, id: usize, prop: &str, value: &str) {
        let cleared = value.trim().is_empty() || value.trim() == "null" || value.trim() == "undefined";
        let cur = self.dom.borrow().get_attr(id, "style").unwrap_or_default();
        let mut parts: Vec<String> = Vec::new();
        for decl in cur.split(';') {
            let d = decl.trim();
            if d.is_empty() {
                continue;
            }
            let name = d.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
            if name == prop {
                continue;
            }
            parts.push(String::from(d));
        }
        if !cleared {
            parts.push(format!("{}: {}", prop, value.trim()));
        }
        let joined = parts.join("; ");
        if joined.is_empty() {
            self.dom.borrow_mut().remove_attr(id, "style");
        } else {
            self.dom.borrow_mut().set_attr(id, "style", &joined);
        }
        self.mutated = true;
    }

    fn style_get(&self, id: usize, prop: &str) -> String {
        let cur = self.dom.borrow().get_attr(id, "style").unwrap_or_default();
        for decl in cur.split(';') {
            let mut it = decl.splitn(2, ':');
            let name = it.next().unwrap_or("").trim().to_ascii_lowercase();
            let val = it.next().unwrap_or("").trim();
            if name == prop {
                return String::from(val);
            }
        }
        String::new()
    }

    fn class_add(&mut self, id: usize, names: &[Value]) {
        let mut cur: Vec<String> = self.dom.borrow().class_list(id);
        for n in names {
            for tok in to_string_val(n).split_whitespace() {
                if !cur.iter().any(|c| c == tok) {
                    cur.push(String::from(tok));
                }
            }
        }
        self.dom.borrow_mut().set_attr(id, "class", &cur.join(" "));
        self.mutated = true;
    }

    fn class_remove(&mut self, id: usize, names: &[Value]) {
        let mut cur: Vec<String> = self.dom.borrow().class_list(id);
        for n in names {
            for tok in to_string_val(n).split_whitespace() {
                cur.retain(|c| c != tok);
            }
        }
        let joined = cur.join(" ");
        if joined.is_empty() {
            self.dom.borrow_mut().remove_attr(id, "class");
        } else {
            self.dom.borrow_mut().set_attr(id, "class", &joined);
        }
        self.mutated = true;
    }

    fn class_toggle(&mut self, id: usize, name: &str, force: Option<bool>) -> bool {
        let has = self.dom.borrow().class_list_has(id, name);
        let want = force.unwrap_or(!has);
        if want && !has {
            self.class_add(id, &[vstr(name)]);
        } else if !want && has {
            self.class_remove(id, &[vstr(name)]);
        }
        want
    }

    fn append_child_node(&mut self, parent: usize, child: usize) {
        // Appending a node that is already elsewhere in the tree moves it.
        let already = self.dom.borrow().nodes.get(parent).map(|n| n.children.contains(&child)).unwrap_or(false);
        if !already {
            self.dom.borrow_mut().append_child(parent, child);
        }
        self.mutated = true;
    }

    fn append_value(&mut self, parent: usize, v: &Value) {
        match v {
            Value::Elem(id) => {
                if self.elem_ok(*id) && *id != parent {
                    self.append_child_node(parent, *id);
                }
            }
            Value::Array(items) => {
                let list = items.borrow().clone();
                for it in &list {
                    self.append_value(parent, it);
                }
            }
            other => {
                let text = to_string_val(other);
                let id = self.dom.borrow_mut().create_text(&text);
                self.dom.borrow_mut().append_child(parent, id);
                self.mutated = true;
            }
        }
    }

    fn elem_ok(&self, id: usize) -> bool {
        id < self.dom.borrow().nodes.len()
    }

    fn set_elem_prop(&mut self, id: usize, key: &str, val: &Value) -> bool {
        if !self.elem_ok(id) {
            return true;
        }
        if key == "style" {
            if let Value::Str(s) = val {
                self.dom.borrow_mut().set_attr(id, "style", s);
            }
            self.mutated = true;
            return true;
        }
        if let Some(ev) = key.strip_prefix("on") {
            if !ev.is_empty() && ev.chars().all(|c| c.is_ascii_lowercase()) {
                self.listeners.retain(|l| !(l.target == id && l.event == ev && l.from_prop));
                match val {
                    Value::Func(..) | Value::Native(_) => self.listeners.push(Listener {
                        target: id,
                        event: String::from(ev),
                        func: val.clone(),
                        from_prop: true,
                    }),
                    _ => {}
                }
                return true;
            }
        }
        let text = to_string_val(val);
        match key {
            "innerHTML" => {
                self.dom.borrow_mut().set_html(id, &text);
                self.mutated = true;
            }
            "outerHTML" => {}
            "textContent" | "innerText" => {
                self.dom.borrow_mut().set_text_content(id, &text);
                self.mutated = true;
            }
            "className" => {
                self.dom.borrow_mut().set_attr(id, "class", &text);
                self.mutated = true;
            }
            "checked" | "disabled" | "selected" | "hidden" | "readOnly" | "required" | "multiple" => {
                if is_truthy(val) {
                    self.dom.borrow_mut().set_attr(id, key, "");
                } else {
                    self.dom.borrow_mut().remove_attr(id, key);
                }
                self.mutated = true;
            }
            "value" => {
                let tag = self.dom.borrow().tag(id).to_string();
                if tag == "input" || tag == "textarea" || tag == "select" || tag == "option" || tag == "button" {
                    self.dom.borrow_mut().set_attr(id, "value", &text);
                    if tag == "textarea" {
                        self.dom.borrow_mut().set_text_content(id, &text);
                    }
                    self.mutated = true;
                } else {
                    self.dom.borrow_mut().set_attr(id, "value", &text);
                }
            }
            "id" => {
                self.dom.borrow_mut().set_attr(id, "id", &text);
                self.mutated = true;
            }
            "href" | "src" | "title" | "type" | "name" | "placeholder" | "alt" | "action" | "target" | "rel"
            | "width" | "height" | "colSpan" | "rowSpan" | "tabIndex" | "role" | "lang" | "dir" => {
                let attr = attr_name_of_prop(key);
                self.dom.borrow_mut().set_attr(id, attr, &text);
                self.mutated = true;
            }
            "htmlFor" => {
                self.dom.borrow_mut().set_attr(id, "for", &text);
            }
            "dataset" => {}
            k if k.starts_with("data") => {}
            other => {
                self.dom.borrow_mut().set_attr(id, other, &text);
            }
        }
        true
    }

    fn get_elem_prop(&mut self, id: usize, key: &str) -> Value {
        if !self.elem_ok(id) {
            return Value::Undef;
        }
        match key {
            "tagName" | "nodeName" => {
                let t = self.dom.borrow().tag(id).to_ascii_uppercase();
                vstring(t)
            }
            "nodeType" => Value::Num(1.0),
            "id" | "className" | "type" | "name" | "href" | "src" | "title" | "placeholder" | "alt" | "action"
            | "target" | "rel" | "width" | "height" | "lang" | "role" => {
                let attr = attr_name_of_prop(key);
                let v = self.dom.borrow().get_attr(id, attr);
                match v {
                    Some(s) => vstring(s),
                    None => vstr(""),
                }
            }
            "htmlFor" => match self.dom.borrow().get_attr(id, "for") {
                Some(s) => vstring(s),
                None => vstr(""),
            },
            "value" => {
                if let Some(v) = self.dom.borrow().get_attr(id, "value") {
                    return vstring(v);
                }
                let tag = self.dom.borrow().tag(id).to_string();
                if tag == "textarea" {
                    return vstring(self.dom_text(id));
                }
                vstr("")
            }
            "checked" | "disabled" | "selected" | "hidden" | "readOnly" | "required" | "multiple" => {
                Value::Bool(self.dom.borrow().has_attr(id, key))
            }
            "innerHTML" => vstring(self.dom.borrow().inner_html(id)),
            "outerHTML" => vstring(self.dom.borrow().outer_html(id)),
            "textContent" | "innerText" => vstring(self.dom_text(id)),
            "style" => Value::Style(id),
            "classList" => Value::ClassList(id),
            "children" | "childNodes" => {
                let kids = self.dom.borrow().element_children(id);
                new_array(kids.into_iter().map(Value::Elem).collect())
            }
            "childElementCount" | "childrenCount" => {
                Value::Num(self.dom.borrow().element_children(id).len() as f64)
            }
            "parentNode" | "parentElement" => match self.dom.borrow().nodes[id].parent {
                Some(p) => Value::Elem(p),
                None => Value::Null,
            },
            "firstChild" | "firstElementChild" => match self.dom.borrow().element_children(id).first() {
                Some(c) => Value::Elem(*c),
                None => Value::Null,
            },
            "lastChild" | "lastElementChild" => match self.dom.borrow().element_children(id).last() {
                Some(c) => Value::Elem(*c),
                None => Value::Null,
            },
            "nextSibling" | "nextElementSibling" => {
                let d = self.dom.borrow();
                match d.nodes[id].parent {
                    Some(p) => {
                        let sibs = d.element_children(p);
                        match sibs.iter().position(|c| *c == id) {
                            Some(i) if i + 1 < sibs.len() => Value::Elem(sibs[i + 1]),
                            _ => Value::Null,
                        }
                    }
                    None => Value::Null,
                }
            }
            "previousSibling" | "previousElementSibling" => {
                let d = self.dom.borrow();
                match d.nodes[id].parent {
                    Some(p) => {
                        let sibs = d.element_children(p);
                        match sibs.iter().position(|c| *c == id) {
                            Some(i) if i > 0 => Value::Elem(sibs[i - 1]),
                            _ => Value::Null,
                        }
                    }
                    None => Value::Null,
                }
            }
            "offsetWidth" | "offsetHeight" | "clientWidth" | "clientHeight" | "scrollTop" | "scrollHeight"
            | "scrollWidth" | "offsetTop" | "offsetLeft" | "clientTop" | "clientLeft" | "scrollLeft" => Value::Num(0.0),
            "dataset" => {
                let o = new_obj();
                let attrs = self.dom.borrow().nodes[id].attrs.clone();
                let mut b = o.borrow_mut();
                for (k, v) in attrs {
                    if let Some(rest) = k.strip_prefix("data-") {
                        let mut camel = String::new();
                        let mut up = false;
                        for ch in rest.chars() {
                            if ch == '-' {
                                up = true;
                            } else if up {
                                camel.push(ch.to_ascii_uppercase());
                                up = false;
                            } else {
                                camel.push(ch);
                            }
                        }
                        b.push((camel, vstring(v)));
                    }
                }
                drop(b);
                Value::Obj(o)
            }
            "getAttribute" => Value::Native("el:getAttribute"),
            "setAttribute" => Value::Native("el:setAttribute"),
            "removeAttribute" => Value::Native("el:removeAttribute"),
            "hasAttribute" => Value::Native("el:hasAttribute"),
            "addEventListener" => Value::Native("el:addEventListener"),
            "removeEventListener" => Value::Native("el:removeEventListener"),
            "dispatchEvent" => Value::Native("el:dispatchEvent"),
            "querySelector" => Value::Native("el:querySelector"),
            "querySelectorAll" => Value::Native("el:querySelectorAll"),
            "getElementsByTagName" => Value::Native("el:getElementsByTagName"),
            "getElementsByClassName" => Value::Native("el:getElementsByClassName"),
            "matches" => Value::Native("el:matches"),
            "closest" => Value::Native("el:closest"),
            "appendChild" => Value::Native("el:appendChild"),
            "removeChild" => Value::Native("el:removeChild"),
            "insertBefore" => Value::Native("el:insertBefore"),
            "replaceChild" => Value::Native("el:replaceChild"),
            "append" | "prepend" => Value::Native("el:append"),
            "remove" => Value::Native("el:remove"),
            "contains" => Value::Native("el:contains"),
            "focus" | "blur" | "select" => Value::Native("el:noop"),
            "click" => Value::Native("el:click"),
            "getBoundingClientRect" => Value::Native("el:getBoundingClientRect"),
            "cloneNode" => Value::Native("el:cloneNode"),
            "insertAdjacentHTML" => Value::Native("el:insertAdjacentHTML"),
            "scrollIntoView" => Value::Native("el:noop"),
            other => {
                if let Some(ev) = other.strip_prefix("on") {
                    if let Some(l) = self.listeners.iter().find(|l| l.target == id && l.event == ev) {
                        return l.func.clone();
                    }
                    if let Some(code) = self.dom.borrow().get_attr(id, other) {
                        return vstring(code);
                    }
                    return Value::Null;
                }
                // Custom expando properties stored as data-* style attributes are not
                // supported; unknown keys simply read as undefined.
                Value::Undef
            }
        }
    }
}

fn attr_name_of_prop(key: &str) -> &str {
    match key {
        "className" => "class",
        "htmlFor" => "for",
        "colSpan" => "colspan",
        "rowSpan" => "rowspan",
        "tabIndex" => "tabindex",
        other => other,
    }
}

impl Interp {
    // -----------------------------------------------------------------------
    // Property access
    // -----------------------------------------------------------------------

    fn get_prop_val(&mut self, obj: &Value, key: &Value) -> JsResult<Value> {
        let k = prop_key(key);
        self.get_prop(obj, &k)
    }

    fn set_prop_val(&mut self, obj: &Value, key: &Value, val: Value) -> JsResult<()> {
        let k = prop_key(key);
        self.set_prop(obj, &k, val)
    }

    fn get_prop(&mut self, obj: &Value, key: &str) -> JsResult<Value> {
        match obj {
            Value::Undef | Value::Null => {
                throw_type(format!("cannot read properties of {} (reading '{}')", to_string_val(obj), key))
            }
            Value::Bool(_) => match key {
                "toString" => Ok(Value::Native("bool:toString")),
                "valueOf" => Ok(Value::Native("bool:valueOf")),
                _ => Ok(Value::Undef),
            },
            Value::Num(_) => match key {
                "toString" => Ok(Value::Native("num:toString")),
                "toFixed" => Ok(Value::Native("num:toFixed")),
                "toPrecision" | "toExponential" => Ok(Value::Native("num:toString")),
                "valueOf" => Ok(Value::Native("num:valueOf")),
                "constructor" => Ok(Value::Native("Number")),
                _ => Ok(Value::Undef),
            },
            Value::Str(s) => {
                if key == "length" {
                    return Ok(Value::Num(s.chars().count() as f64));
                }
                if let Some(i) = array_index(key) {
                    if let Some(ch) = s.chars().nth(i) {
                        let mut buf = [0u8; 4];
                        return Ok(vstr(ch.encode_utf8(&mut buf)));
                    }
                    return Ok(Value::Undef);
                }
                let native = match key {
                    "charAt" => "str:charAt",
                    "charCodeAt" => "str:charCodeAt",
                    "codePointAt" => "str:codePointAt",
                    "indexOf" => "str:indexOf",
                    "lastIndexOf" => "str:lastIndexOf",
                    "includes" => "str:includes",
                    "startsWith" => "str:startsWith",
                    "endsWith" => "str:endsWith",
                    "slice" => "str:slice",
                    "substring" => "str:substring",
                    "substr" => "str:substr",
                    "toUpperCase" | "toLocaleUpperCase" => "str:toUpperCase",
                    "toLowerCase" | "toLocaleLowerCase" => "str:toLowerCase",
                    "trim" => "str:trim",
                    "trimStart" | "trimLeft" => "str:trimStart",
                    "trimEnd" | "trimRight" => "str:trimEnd",
                    "split" => "str:split",
                    "replace" => "str:replace",
                    "replaceAll" => "str:replaceAll",
                    "repeat" => "str:repeat",
                    "concat" => "str:concat",
                    "padStart" => "str:padStart",
                    "padEnd" => "str:padEnd",
                    "at" => "str:at",
                    "match" => "str:match",
                    "search" => "str:search",
                    "toString" | "valueOf" => "str:valueOf",
                    "localeCompare" => "str:localeCompare",
                    "normalize" => "str:valueOf",
                    _ => "",
                };
                Ok(if native.is_empty() { Value::Undef } else { Value::Native(native) })
            }
            Value::Array(a) => {
                if key == "length" {
                    return Ok(Value::Num(a.borrow().len() as f64));
                }
                if let Some(i) = array_index(key) {
                    return Ok(a.borrow().get(i).cloned().unwrap_or(Value::Undef));
                }
                let native = match key {
                    "push" => "arr:push",
                    "pop" => "arr:pop",
                    "shift" => "arr:shift",
                    "unshift" => "arr:unshift",
                    "slice" => "arr:slice",
                    "splice" => "arr:splice",
                    "concat" => "arr:concat",
                    "join" => "arr:join",
                    "indexOf" => "arr:indexOf",
                    "lastIndexOf" => "arr:lastIndexOf",
                    "includes" => "arr:includes",
                    "forEach" => "arr:forEach",
                    "map" => "arr:map",
                    "filter" => "arr:filter",
                    "reduce" => "arr:reduce",
                    "reduceRight" => "arr:reduceRight",
                    "some" => "arr:some",
                    "every" => "arr:every",
                    "find" => "arr:find",
                    "findIndex" => "arr:findIndex",
                    "findLast" => "arr:findLast",
                    "findLastIndex" => "arr:findLastIndex",
                    "reverse" => "arr:reverse",
                    "sort" => "arr:sort",
                    "fill" => "arr:fill",
                    "flat" => "arr:flat",
                    "flatMap" => "arr:flatMap",
                    "at" => "arr:at",
                    "toString" => "arr:toString",
                    "hasOwnProperty" => "obj:hasOwnProperty",
                    _ => "",
                };
                Ok(if native.is_empty() { Value::Undef } else { Value::Native(native) })
            }
            Value::Obj(o) => {
                if let Some(v) = o.borrow().iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()) {
                    return Ok(v);
                }
                let native = match key {
                    "hasOwnProperty" => "obj:hasOwnProperty",
                    "toString" => "obj:toString",
                    "valueOf" => "obj:valueOf",
                    "constructor" => "obj:toString",
                    _ => "",
                };
                Ok(if native.is_empty() { Value::Undef } else { Value::Native(native) })
            }
            Value::Func(def, _) => match key {
                "prototype" => Ok(self.ensure_proto(def)),
                "call" => Ok(Value::Native("fn:call")),
                "apply" => Ok(Value::Native("fn:apply")),
                "bind" => Ok(Value::Native("fn:bind")),
                "name" => Ok(vstring(def.name.clone())),
                "length" => Ok(Value::Num(def.params.len() as f64)),
                "toString" => Ok(Value::Native("fn:toString")),
                _ => Ok(Value::Undef),
            },
            Value::Native(ns) => {
                let native = match (*ns, key) {
                    ("Number", "isNaN") => "Number.isNaN",
                    ("Number", "isFinite") => "Number.isFinite",
                    ("Number", "isInteger") => "Number.isInteger",
                    ("Number", "isSafeInteger") => "Number.isInteger",
                    ("Number", "parseInt") => "parseInt",
                    ("Number", "parseFloat") => "parseFloat",
                    ("Number", "prototype") => return Ok(Value::Ns("Number.prototype")),
                    ("String", "fromCharCode") => "String.fromCharCode",
                    ("String", "fromCodePoint") => "String.fromCodePoint",
                    ("String", "prototype") => return Ok(Value::Ns("String.prototype")),
                    ("Array", "isArray") => "Array.isArray",
                    ("Array", "from") => "Array.from",
                    ("Array", "of") => "Array.of",
                    ("Array", "prototype") => return Ok(Value::Ns("Array.prototype")),
                    ("Object", "keys") => "Object.keys",
                    ("Object", "values") => "Object.values",
                    ("Object", "entries") => "Object.entries",
                    ("Object", "assign") => "Object.assign",
                    ("Object", "fromEntries") => "Object.fromEntries",
                    ("Object", "create") => "Object.create",
                    ("Object", "freeze") | ("Object", "seal") | ("Object", "preventExtensions") => "Object.identity",
                    ("Object", "isFrozen") | ("Object", "isSealed") => "Object.true",
                    ("Object", "defineProperty") => "Object.defineProperty",
                    ("Object", "getOwnPropertyNames") => "Object.keys",
                    ("Object", "prototype") => return Ok(Value::Ns("Object.prototype")),
                    ("Date", "now") => "Date.now",
                    ("Date", "parse") => "Date.parse",
                    ("Date", "UTC") => "Date.UTC",
                    ("Boolean", "prototype") => return Ok(Value::Ns("Boolean.prototype")),
                    ("Function", "prototype") => return Ok(Value::Ns("Object.prototype")),
                    ("RegExp", "prototype") => return Ok(Value::Ns("Object.prototype")),
                    (_, "prototype") => return Ok(Value::Ns("Object.prototype")),
                    _ => "",
                };
                match (*ns, key) {
                    ("Number", "MAX_SAFE_INTEGER") => Ok(Value::Num(9007199254740991.0)),
                    ("Number", "MIN_SAFE_INTEGER") => Ok(Value::Num(-9007199254740991.0)),
                    ("Number", "MAX_VALUE") => Ok(Value::Num(f64::MAX)),
                    ("Number", "MIN_VALUE") => Ok(Value::Num(5e-324)),
                    ("Number", "EPSILON") => Ok(Value::Num(f64::EPSILON)),
                    ("Number", "NaN") => Ok(Value::Num(f64::NAN)),
                    ("Number", "POSITIVE_INFINITY") => Ok(Value::Num(f64::INFINITY)),
                    ("Number", "NEGATIVE_INFINITY") => Ok(Value::Num(f64::NEG_INFINITY)),
                    ("Function", "prototype") => Ok(Value::Ns("Object.prototype")),
                    _ => Ok(if native.is_empty() { Value::Undef } else { Value::Native(native) }),
                }
            }
            Value::Ns(ns) => self.get_ns_prop(ns, key),
            Value::Regex(r) => match key {
                "source" => Ok(vstr(&r.0)),
                "flags" => Ok(vstr(&r.1)),
                "global" => Ok(Value::Bool(r.1.contains('g'))),
                "ignoreCase" => Ok(Value::Bool(r.1.contains('i'))),
                "multiline" => Ok(Value::Bool(r.1.contains('m'))),
                "lastIndex" => Ok(Value::Num(0.0)),
                "test" => Ok(Value::Native("re:test")),
                "exec" => Ok(Value::Native("re:exec")),
                "toString" => Ok(Value::Native("re:toString")),
                _ => Ok(Value::Undef),
            },
            Value::Elem(id) => Ok(self.get_elem_prop(*id, key)),
            Value::Style(id) => match key {
                "cssText" => Ok(vstring(self.dom.borrow().get_attr(*id, "style").unwrap_or_default())),
                "setProperty" => Ok(Value::Native("style:setProperty")),
                "removeProperty" => Ok(Value::Native("style:removeProperty")),
                "getPropertyValue" => Ok(Value::Native("style:getPropertyValue")),
                other => Ok(vstring(self.style_get(*id, &camel_to_kebab(other)))),
            },
            Value::ClassList(id) => match key {
                "length" => Ok(Value::Num(self.dom.borrow().class_list(*id).len() as f64)),
                "add" => Ok(Value::Native("cl:add")),
                "remove" => Ok(Value::Native("cl:remove")),
                "toggle" => Ok(Value::Native("cl:toggle")),
                "contains" => Ok(Value::Native("cl:contains")),
                "replace" => Ok(Value::Native("cl:replace")),
                "item" => Ok(Value::Native("cl:item")),
                "toString" => Ok(Value::Native("cl:toString")),
                _ => Ok(Value::Undef),
            },
            Value::Loc => match key {
                "href" => Ok(vstring(self.href.clone())),
                "protocol" => Ok(vstr(url_part(&self.href, UrlPart::Protocol))),
                "host" => Ok(vstr(url_part(&self.href, UrlPart::Host))),
                "hostname" => Ok(vstr(url_part(&self.href, UrlPart::Hostname))),
                "pathname" => Ok(vstr(url_part(&self.href, UrlPart::Pathname))),
                "search" => Ok(vstr(url_part(&self.href, UrlPart::Search))),
                "hash" => Ok(vstr(url_part(&self.href, UrlPart::Hash))),
                "origin" => Ok(vstr(url_part(&self.href, UrlPart::Origin))),
                "toString" => Ok(Value::Native("loc:toString")),
                "assign" | "replace" => Ok(Value::Native("loc:assign")),
                "reload" => Ok(Value::Native("noop")),
                _ => Ok(Value::Undef),
            },
            Value::Win => match key {
                "document" => Ok(Value::Doc),
                "location" => Ok(Value::Loc),
                "window" | "self" | "globalThis" | "top" | "parent" | "frames" => Ok(Value::Win),
                "console" => Ok(Value::Ns("console")),
                "navigator" => Ok(Value::Ns("navigator")),
                "history" => Ok(Value::Ns("history")),
                "localStorage" | "sessionStorage" => Ok(Value::Ns("storage")),
                "innerWidth" | "outerWidth" => Ok(Value::Num(1280.0)),
                "innerHeight" | "outerHeight" => Ok(Value::Num(720.0)),
                "devicePixelRatio" => Ok(Value::Num(1.0)),
                "scrollX" | "scrollY" | "pageXOffset" | "pageYOffset" => Ok(Value::Num(0.0)),
                "addEventListener" => Ok(Value::Native("win:addEventListener")),
                "removeEventListener" => Ok(Value::Native("win:removeEventListener")),
                "setTimeout" => Ok(Value::Native("setTimeout")),
                "setInterval" => Ok(Value::Native("setInterval")),
                "clearTimeout" => Ok(Value::Native("clearTimeout")),
                "clearInterval" => Ok(Value::Native("clearTimeout")),
                "requestAnimationFrame" => Ok(Value::Native("requestAnimationFrame")),
                "alert" => Ok(Value::Native("alert")),
                "confirm" => Ok(Value::Native("confirm")),
                "prompt" => Ok(Value::Native("prompt")),
                "scrollTo" | "scrollBy" | "scroll" | "focus" | "blur" | "print" | "stop" | "close" => {
                    Ok(Value::Native("noop"))
                }
                "getComputedStyle" => Ok(Value::Native("win:getComputedStyle")),
                "matchMedia" => Ok(Value::Native("win:matchMedia")),
                "encodeURIComponent" => Ok(Value::Native("encodeURIComponent")),
                "decodeURIComponent" => Ok(Value::Native("decodeURIComponent")),
                "parseInt" => Ok(Value::Native("parseInt")),
                "parseFloat" => Ok(Value::Native("parseFloat")),
                other => Ok(env_get(&self.globals.clone(), other).unwrap_or(Value::Undef)),
            },
            Value::Doc => self.get_doc_prop(key),
        }
    }

    fn get_ns_prop(&mut self, ns: &str, key: &str) -> JsResult<Value> {
        match ns {
            "Math" => {
                let num = match key {
                    "PI" => Some(core::f64::consts::PI),
                    "E" => Some(core::f64::consts::E),
                    "LN2" => Some(core::f64::consts::LN_2),
                    "LN10" => Some(core::f64::consts::LN_10),
                    "LOG2E" => Some(core::f64::consts::LOG2_E),
                    "LOG10E" => Some(core::f64::consts::LOG10_E),
                    "SQRT2" => Some(core::f64::consts::SQRT_2),
                    "SQRT1_2" => Some(core::f64::consts::FRAC_1_SQRT_2),
                    _ => None,
                };
                if let Some(n) = num {
                    return Ok(Value::Num(n));
                }
                let method = match key {
                    "abs" | "floor" | "ceil" | "round" | "trunc" | "sqrt" | "cbrt" | "pow" | "max" | "min"
                    | "sin" | "cos" | "tan" | "asin" | "acos" | "atan" | "atan2" | "exp" | "log" | "log2"
                    | "log10" | "sign" | "fround" | "log1p" | "expm1" | "sinh" | "cosh" | "tanh" | "hypot" => key,
                    "random" => "random",
                    _ => "",
                };
                Ok(if method.is_empty() { Value::Undef } else { Value::Native(math_native(method)) })
            }
            "JSON" => match key {
                "stringify" => Ok(Value::Native("JSON.stringify")),
                "parse" => Ok(Value::Native("JSON.parse")),
                _ => Ok(Value::Undef),
            },
            "console" => match key {
                "log" | "info" | "debug" | "warn" | "error" | "dir" | "table" | "trace" | "group" | "groupEnd" => {
                    Ok(Value::Native("console.log"))
                }
                "time" | "timeEnd" | "assert" | "count" | "clear" => Ok(Value::Native("noop")),
                _ => Ok(Value::Undef),
            },
            "navigator" => match key {
                "userAgent" => Ok(vstr("Mozilla/5.0 (AllinOS; x86_64) AllinBrowser/1.0")),
                "appName" => Ok(vstr("Netscape")),
                "appVersion" => Ok(vstr("5.0 (AllinOS)")),
                "language" | "userLanguage" => Ok(vstr("en-US")),
                "languages" => Ok(new_array(vec![vstr("en-US"), vstr("en")])),
                "platform" => Ok(vstr("AllinOS")),
                "vendor" => Ok(vstr("")),
                "onLine" => Ok(Value::Bool(true)),
                "cookieEnabled" => Ok(Value::Bool(false)),
                "hardwareConcurrency" => Ok(Value::Num(1.0)),
                "maxTouchPoints" => Ok(Value::Num(0.0)),
                "webdriver" => Ok(Value::Bool(false)),
                _ => Ok(Value::Undef),
            },
            "history" => match key {
                "length" => Ok(Value::Num(1.0)),
                "pushState" | "replaceState" => Ok(Value::Native("noop")),
                "back" | "forward" | "go" => Ok(Value::Native("noop")),
                _ => Ok(Value::Undef),
            },
            "storage" => Ok(Value::Native("storage:noop")),
            "Array.prototype" => Ok(Value::Native(arr_proto_native(key))),
            "String.prototype" => Ok(Value::Native(str_proto_native(key))),
            "Number.prototype" => Ok(Value::Native("num:toString")),
            "Boolean.prototype" => Ok(Value::Native("bool:toString")),
            "Object.prototype" => match key {
                "hasOwnProperty" => Ok(Value::Native("obj:hasOwnProperty")),
                "toString" => Ok(Value::Native("obj:toString")),
                _ => Ok(Value::Native("obj:valueOf")),
            },
            _ => Ok(Value::Undef),
        }
    }

    fn get_doc_prop(&mut self, key: &str) -> JsResult<Value> {
        let native = match key {
            "getElementById" => "doc:getElementById",
            "getElementsByTagName" => "doc:getElementsByTagName",
            "getElementsByClassName" => "doc:getElementsByClassName",
            "getElementsByName" => "doc:getElementsByName",
            "querySelector" => "doc:querySelector",
            "querySelectorAll" => "doc:querySelectorAll",
            "createElement" => "doc:createElement",
            "createTextNode" => "doc:createTextNode",
            "createDocumentFragment" => "doc:createElement",
            "addEventListener" => "doc:addEventListener",
            "removeEventListener" => "doc:removeEventListener",
            "write" | "writeln" => "doc:write",
            "hasFocus" => "doc:hasFocus",
            _ => "",
        };
        if !native.is_empty() {
            return Ok(Value::Native(native));
        }
        match key {
            "body" => Ok(Value::Elem(self.dom.borrow().body())),
            "head" => {
                let d = self.dom.borrow();
                let head = d.elements_in(d.root).into_iter().find(|id| d.nodes[*id].tag == "head");
                Ok(Value::Elem(head.unwrap_or(d.root)))
            }
            "documentElement" => {
                let d = self.dom.borrow();
                let html_el = d.elements_in(d.root).into_iter().find(|id| d.nodes[*id].tag == "html");
                Ok(Value::Elem(html_el.unwrap_or(d.root)))
            }
            "title" => Ok(vstring(self.dom.borrow().document_title())),
            "URL" | "documentURI" => Ok(vstring(self.href.clone())),
            "domain" => Ok(vstr(url_part(&self.href, UrlPart::Hostname))),
            "cookie" => Ok(vstr("")),
            "readyState" => Ok(vstr("complete")),
            "hidden" => Ok(Value::Bool(false)),
            "visibilityState" => Ok(vstr("visible")),
            "characterSet" | "charset" => Ok(vstr("UTF-8")),
            "compatMode" => Ok(vstr("CSS1Compat")),
            "location" => Ok(Value::Loc),
            "defaultView" => Ok(Value::Win),
            "activeElement" => Ok(Value::Elem(self.dom.borrow().body())),
            "scripts" => {
                let d = self.dom.borrow();
                let ids = d.by_tag(d.root, "script");
                Ok(new_array(ids.into_iter().map(Value::Elem).collect()))
            }
            "forms" => {
                let d = self.dom.borrow();
                let ids = d.by_tag(d.root, "form");
                Ok(new_array(ids.into_iter().map(Value::Elem).collect()))
            }
            "images" => {
                let d = self.dom.borrow();
                let ids = d.by_tag(d.root, "img");
                Ok(new_array(ids.into_iter().map(Value::Elem).collect()))
            }
            "links" => {
                let d = self.dom.borrow();
                let ids = d.by_tag(d.root, "a");
                Ok(new_array(ids.into_iter().map(Value::Elem).collect()))
            }
            _ => Ok(Value::Undef),
        }
    }

    fn set_prop(&mut self, obj: &Value, key: &str, val: Value) -> JsResult<()> {
        match obj {
            Value::Obj(o) => {
                let mut b = o.borrow_mut();
                if let Some(slot) = b.iter_mut().find(|(k, _)| k == key) {
                    slot.1 = val;
                } else {
                    b.push((String::from(key), val));
                }
                Ok(())
            }
            Value::Array(a) => {
                if key == "length" {
                    let n = to_number(&val);
                    let n = if n.is_finite() && n > 0.0 { n as usize } else { 0 };
                    let n = n.min(100_000);
                    let mut b = a.borrow_mut();
                    if n < b.len() {
                        b.truncate(n);
                    } else {
                        while b.len() < n {
                            b.push(Value::Undef);
                        }
                    }
                    return Ok(());
                }
                if let Some(i) = array_index(key) {
                    if i > 100_000 {
                        return Ok(());
                    }
                    let mut b = a.borrow_mut();
                    while b.len() <= i {
                        b.push(Value::Undef);
                    }
                    b[i] = val;
                }
                Ok(())
            }
            Value::Elem(id) => {
                self.set_elem_prop(*id, key, &val);
                Ok(())
            }
            Value::Style(id) => {
                let text = to_string_val(&val);
                self.style_set(*id, &camel_to_kebab(key), &text);
                Ok(())
            }
            Value::Loc => {
                if matches!(key, "href" | "pathname" | "search" | "hash" | "host" | "hostname" | "protocol") {
                    let target = to_string_val(&val);
                    if target.starts_with('#') {
                        return Ok(());
                    }
                    let resolved = super::resolve_url(&self.href, &target);
                    if !resolved.is_empty() {
                        self.pending_nav = Some(resolved);
                    }
                }
                Ok(())
            }
            Value::Win => {
                env_define(&self.globals.clone(), key, val);
                Ok(())
            }
            Value::Func(def, _) => {
                if key == "prototype" {
                    match val {
                        Value::Obj(_) => {
                            let k = Rc::as_ptr(def) as usize;
                            self.protos.retain(|(p, _)| *p != k);
                            self.protos.push((k, val));
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
            Value::Doc => {
                if key == "title" {
                    self.dom.borrow_mut().set_document_title(&to_string_val(&val));
                    self.mutated = true;
                } else if key == "cookie" {
                    // Cookies are not persisted; ignore silently.
                }
                Ok(())
            }
            Value::ClassList(id) => {
                if key == "className" {
                    self.dom.borrow_mut().set_attr(*id, "class", &to_string_val(&val));
                    self.mutated = true;
                }
                Ok(())
            }
            // Primitives, regex lastIndex, native functions etc.: silently ignored in sloppy mode.
            _ => Ok(()),
        }
    }
}

fn prop_key(k: &Value) -> String {
    match k {
        Value::Num(n) => num_to_str(*n),
        other => to_string_val(other),
    }
}

fn array_index(key: &str) -> Option<usize> {
    if key.is_empty() || key.len() > 8 {
        return None;
    }
    let b = key.as_bytes();
    if !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    key.parse::<usize>().ok()
}

fn camel_to_kebab(key: &str) -> String {
    if key == "cssFloat" {
        return String::from("float");
    }
    if key.starts_with("--") {
        return String::from(key);
    }
    let mut out = String::new();
    for ch in key.chars() {
        if ch.is_ascii_uppercase() {
            out.push('-');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

enum UrlPart {
    Protocol,
    Host,
    Hostname,
    Pathname,
    Search,
    Hash,
    Origin,
}

fn url_part<'a>(url: &'a str, part: UrlPart) -> &'a str {
    let scheme_end = url.find("://").map(|i| i + 3);
    let after = scheme_end.unwrap_or(0);
    let host_end = url[after..].find(['/', '?', '#']).map(|i| after + i).unwrap_or(url.len());
    let host = &url[after..host_end];
    match part {
        UrlPart::Protocol => match url.find("://") {
            Some(i) => &url[..i + 1],
            None => match url.find(':') {
                Some(i) => &url[..i + 1],
                None => "",
            },
        },
        UrlPart::Host | UrlPart::Hostname => host,
        UrlPart::Origin => &url[..host_end],
        UrlPart::Pathname => {
            let rest = &url[host_end..];
            let end = rest.find(['?', '#']).map(|i| host_end + i).unwrap_or(url.len());
            let p = &url[host_end..end];
            if p.is_empty() {
                "/"
            } else {
                p
            }
        }
        UrlPart::Search => match url.find('?') {
            Some(i) => {
                let rest = &url[i..];
                let end = rest.find('#').unwrap_or(rest.len());
                &rest[..end]
            }
            None => "",
        },
        UrlPart::Hash => match url.find('#') {
            Some(i) => &url[i..],
            None => "",
        },
    }
}

impl Interp {
    fn call_native(&mut self, name: &'static str, this: Value, args: Vec<Value>) -> JsResult<Value> {
        let arg0 = args.first().cloned().unwrap_or(Value::Undef);
        if let Some(m) = name.strip_prefix("str:") {
            return self.str_method(m, &this, &args);
        }
        if let Some(m) = name.strip_prefix("arr:") {
            return self.arr_method(m, &this, &args);
        }
        if let Some(m) = name.strip_prefix("doc:") {
            return self.doc_method(m, &args);
        }
        if let Some(m) = name.strip_prefix("el:") {
            return self.elem_method(m, &this, &args);
        }
        if let Some(m) = name.strip_prefix("cl:") {
            return self.classlist_method(m, &this, &args);
        }
        if let Some(m) = name.strip_prefix("style:") {
            return self.style_method(m, &this, &args);
        }
        if let Some(m) = name.strip_prefix("re:") {
            return self.regex_method(m, &this, &args);
        }
        match name {
            "console.log" => {
                let line: Vec<String> = args.iter().map(to_string_val).collect();
                if self.output.len() < 32 * 1024 {
                    self.output.push_str(&line.join(" "));
                    self.output.push('\n');
                }
                Ok(Value::Undef)
            }
            "noop" | "storage:noop" => Ok(Value::Undef),
            "Date.now" => Ok(Value::Num(self.now)),
            "Date.parse" | "Date.UTC" => Ok(Value::Num(f64::NAN)),
            "Date" => {
                let o = new_obj();
                {
                    let mut b = o.borrow_mut();
                    for k in [
                        "getTime", "valueOf", "getFullYear", "getMonth", "getDate", "getDay", "getHours",
                        "getMinutes", "getSeconds", "getMilliseconds", "getUTCFullYear", "getUTCMonth",
                        "getUTCDate", "getUTCDay", "getUTCHours", "getUTCMinutes", "getUTCSeconds",
                    ] {
                        b.push((String::from(k), Value::Native(date_native(k))));
                    }
                    b.push((String::from("toString"), Value::Native("date:toString")));
                    b.push((String::from("toISOString"), Value::Native("date:toISOString")));
                }
                Ok(Value::Obj(o))
            }
            "date:getTime" => Ok(Value::Num(self.now)),
            "date:year" => Ok(Value::Num(1970.0)),
            "date:month" => Ok(Value::Num(0.0)),
            "date:date" => Ok(Value::Num(1.0)),
            "date:day" => Ok(Value::Num(4.0)),
            "date:zero" => Ok(Value::Num(0.0)),
            "date:toString" => Ok(vstr("Thu Jan 01 1970 00:00:00 GMT+0000")),
            "date:toISOString" => Ok(vstr("1970-01-01T00:00:00.000Z")),
            "Image" => {
                let id = self.dom.borrow_mut().create_element("img");
                Ok(Value::Elem(id))
            }
            "alert" => {
                let msg: Vec<String> = args.iter().map(to_string_val).collect();
                self.last_alert = Some(msg.join(" "));
                Ok(Value::Undef)
            }
            "confirm" => Ok(Value::Bool(false)),
            "prompt" => Ok(Value::Null),
            "parseInt" => {
                let radix = match args.get(1) {
                    Some(r) => to_i32(r),
                    None => 0,
                };
                Ok(Value::Num(js_parse_int(&to_string_val(&arg0), radix)))
            }
            "parseFloat" => Ok(Value::Num(js_parse_float(&to_string_val(&arg0)))),
            "isNaN" => Ok(Value::Bool(to_number(&arg0).is_nan())),
            "isFinite" => Ok(Value::Bool(to_number(&arg0).is_finite())),
            "encodeURIComponent" => Ok(vstring(uri_encode(&to_string_val(&arg0), false))),
            "encodeURI" => Ok(vstring(uri_encode(&to_string_val(&arg0), true))),
            "decodeURIComponent" | "decodeURI" => Ok(vstring(uri_decode(&to_string_val(&arg0)))),
            "String" => Ok(vstring(if args.is_empty() { String::new() } else { to_string_val(&arg0) })),
            "Number" => Ok(Value::Num(if args.is_empty() { 0.0 } else { to_number(&arg0) })),
            "Boolean" => Ok(Value::Bool(is_truthy(&arg0))),
            "Array" => {
                if args.len() == 1 {
                    if let Value::Num(n) = arg0 {
                        if !n.is_finite() || n < 0.0 || n.fract() != 0.0 || n > 100_000.0 {
                            return throw_range("invalid array length");
                        }
                        return Ok(new_array(vec![Value::Undef; n as usize]));
                    }
                }
                Ok(new_array(args))
            }
            "Object" => Ok(Value::Obj(new_obj())),
            "RegExp" => {
                let (src, flags) = match &arg0 {
                    Value::Regex(r) => (r.0.clone(), r.1.clone()),
                    other => (to_string_val(other), args.get(1).map(to_string_val).unwrap_or_default()),
                };
                if let Err(e) = re_compile(&src) {
                    return throw_error("SyntaxError", format!("invalid regular expression: {}", e));
                }
                Ok(Value::Regex(Rc::new((src, flags))))
            }
            "Error" | "TypeError" | "RangeError" | "SyntaxError" => {
                let msg = match args.first() {
                    Some(v) if !matches!(v, Value::Undef) => to_string_val(v),
                    _ => String::new(),
                };
                Ok(err_value(name, &msg))
            }
            "setTimeout" | "setInterval" | "requestAnimationFrame" => {
                let delay = if name == "requestAnimationFrame" {
                    16.0
                } else {
                    let d = args.get(1).map(to_number).unwrap_or(0.0);
                    if d.is_finite() && d > 0.0 { d.min(3_600_000.0) } else { 0.0 }
                };
                let id = self.next_timer_id;
                self.next_timer_id = self.next_timer_id.wrapping_add(1).max(1);
                let (func, code) = match &arg0 {
                    Value::Func(..) | Value::Native(_) => (Some(arg0.clone()), None),
                    other => (None, Some(to_string_val(other))),
                };
                if func.is_none() && code.as_deref().map(|c| c.trim().is_empty()).unwrap_or(true) {
                    return Ok(Value::Num(id as f64));
                }
                self.timers.push(Timer {
                    id,
                    func,
                    code,
                    due: self.now + delay,
                    interval: if name == "setInterval" { Some(delay.max(10.0)) } else { None },
                });
                if self.timers.len() > 128 {
                    self.timers.remove(0);
                }
                Ok(Value::Num(id as f64))
            }
            "clearTimeout" => {
                let id = to_number(&arg0) as i32;
                self.timers.retain(|t| t.id != id);
                Ok(Value::Undef)
            }
            "Math" => Ok(Value::Num(f64::NAN)),
            "Math.random" => {
                // xorshift32
                let mut x = self.rng;
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                self.rng = x;
                Ok(Value::Num((x as f64) / 4294967296.0))
            }
            n if n.starts_with("Math.") => {
                let method = &n[5..];
                let nums: Vec<f64> = args.iter().map(to_number).collect();
                let a = nums.first().copied().unwrap_or(f64::NAN);
                let b = nums.get(1).copied().unwrap_or(f64::NAN);
                let r = match method {
                    "abs" => a.abs(),
                    "floor" => a.floor(),
                    "ceil" => a.ceil(),
                    "round" => (a + 0.5).floor(),
                    "trunc" => a.trunc(),
                    "sqrt" => a.sqrt(),
                    "cbrt" => a.cbrt(),
                    "pow" => a.powf(b),
                    "max" => nums.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                    "min" => nums.iter().copied().fold(f64::INFINITY, f64::min),
                    "sin" => a.sin(),
                    "cos" => a.cos(),
                    "tan" => a.tan(),
                    "asin" => a.asin(),
                    "acos" => a.acos(),
                    "atan" => a.atan(),
                    "atan2" => a.atan2(b),
                    "exp" => a.exp(),
                    "expm1" => a.exp_m1(),
                    "log" => a.ln(),
                    "log2" => a.log2(),
                    "log10" => a.log10(),
                    "log1p" => a.ln_1p(),
                    "sign" => {
                        if a.is_nan() {
                            f64::NAN
                        } else if a > 0.0 {
                            1.0
                        } else if a < 0.0 {
                            -1.0
                        } else {
                            a
                        }
                    }
                    "fround" => a as f32 as f64,
                    "sinh" => a.sinh(),
                    "cosh" => a.cosh(),
                    "tanh" => a.tanh(),
                    "hypot" => nums.iter().map(|x| x * x).sum::<f64>().sqrt(),
                    _ => f64::NAN,
                };
                Ok(Value::Num(r))
            }
            n if n.starts_with("Number.") => {
                let a = to_number(&arg0);
                match &n[7..] {
                    "isNaN" => Ok(Value::Bool(matches!(arg0, Value::Num(x) if x.is_nan()))),
                    "isFinite" => Ok(Value::Bool(!matches!(arg0, Value::Str(_) | Value::Bool(_) | Value::Undef | Value::Null) && a.is_finite())),
                    "isInteger" => Ok(Value::Bool(matches!(arg0, Value::Num(x) if x.is_finite() && x.fract() == 0.0))),
                    _ => Ok(Value::Num(a)),
                }
            }
            "String.fromCharCode" | "String.fromCodePoint" => {
                let mut out = String::new();
                for a in &args {
                    let n = to_number(a);
                    let cp = if n.is_finite() && n >= 0.0 { n as u32 } else { 0xFFFD };
                    match char::from_u32(cp) {
                        Some(c) => out.push(c),
                        None => out.push('\u{FFFD}'),
                    }
                }
                Ok(vstring(out))
            }
            "Array.isArray" => Ok(Value::Bool(matches!(arg0, Value::Array(_)))),
            "Array.of" => Ok(new_array(args)),
            "Array.from" => {
                let items = self.iterable_to_vec(&arg0)?;
                let mut out = Vec::with_capacity(items.len());
                for (i, it) in items.into_iter().enumerate() {
                    match args.get(1) {
                        Some(f) if matches!(f, Value::Func(..) | Value::Native(_)) => {
                            out.push(self.call_value(f.clone(), Value::Undef, vec![it, Value::Num(i as f64)])?);
                        }
                        _ => out.push(it),
                    }
                }
                Ok(new_array(out))
            }
            n if n.starts_with("Object.") => self.object_static(&n[7..], &args),
            "JSON.stringify" => self.json_stringify_call(&args),
            "JSON.parse" => self.json_parse_call(&arg0),
            "num:toString" => {
                let n = to_number(&this);
                let radix = args.first().map(to_i32).unwrap_or(10);
                if radix == 10 || radix == 0 {
                    Ok(vstring(num_to_str(n)))
                } else if n.is_finite() && n.fract() == 0.0 {
                    Ok(vstring(int_to_radix(n as i64, radix)))
                } else {
                    Ok(vstring(num_to_str(n)))
                }
            }
            "num:toFixed" => {
                let n = to_number(&this);
                let d = args.first().map(to_number).unwrap_or(0.0);
                let d = if d.is_finite() && d > 0.0 { (d as usize).min(20) } else { 0 };
                if !n.is_finite() {
                    return Ok(vstring(num_to_str(n)));
                }
                Ok(vstring(format!("{:.*}", d, n)))
            }
            "num:valueOf" => Ok(Value::Num(to_number(&this))),
            "bool:toString" => Ok(vstr(if is_truthy(&this) { "true" } else { "false" })),
            "bool:valueOf" => Ok(Value::Bool(is_truthy(&this))),
            "fn:call" => {
                let new_this = args.first().cloned().unwrap_or(Value::Undef);
                let rest = if args.len() > 1 { args[1..].to_vec() } else { Vec::new() };
                self.call_value(this, new_this, rest)
            }
            "fn:apply" => {
                let new_this = args.first().cloned().unwrap_or(Value::Undef);
                let rest = match args.get(1) {
                    Some(Value::Array(a)) => a.borrow().clone(),
                    _ => Vec::new(),
                };
                self.call_value(this, new_this, rest)
            }
            "fn:bind" => Ok(this),
            "fn:toString" => Ok(vstring(to_string_val(&this))),
            "obj:hasOwnProperty" => {
                let k = to_string_val(&arg0);
                let r = match &this {
                    Value::Obj(o) => o.borrow().iter().any(|(name, _)| *name == k),
                    Value::Array(a) => array_index(&k).map(|i| i < a.borrow().len()).unwrap_or(false),
                    Value::Str(s) => array_index(&k).map(|i| i < s.chars().count()).unwrap_or(false || k == "length"),
                    _ => false,
                };
                Ok(Value::Bool(r))
            }
            "obj:toString" => Ok(vstring(to_string_val(&this))),
            "obj:valueOf" => Ok(this),
            "loc:toString" => Ok(vstring(self.href.clone())),
            "loc:assign" => {
                let target = to_string_val(&arg0);
                let resolved = super::resolve_url(&self.href, &target);
                if !resolved.is_empty() {
                    self.pending_nav = Some(resolved);
                }
                Ok(Value::Undef)
            }
            "win:getComputedStyle" => {
                let id = match &arg0 {
                    Value::Elem(id) => *id,
                    _ => self.dom.borrow().body(),
                };
                Ok(Value::Style(id))
            }
            "win:matchMedia" => {
                let o = new_obj();
                o.borrow_mut().push((String::from("matches"), Value::Bool(false)));
                o.borrow_mut().push((String::from("addListener"), Value::Native("noop")));
                o.borrow_mut().push((String::from("removeListener"), Value::Native("noop")));
                o.borrow_mut().push((String::from("addEventListener"), Value::Native("noop")));
                o.borrow_mut().push((String::from("removeEventListener"), Value::Native("noop")));
                Ok(Value::Obj(o))
            }
            "win:addEventListener" => {
                let ev = to_string_val(&arg0);
                let func = args.get(1).cloned().unwrap_or(Value::Undef);
                let target = self.dom.borrow().body();
                self.add_listener(target, &ev, func, false);
                Ok(Value::Undef)
            }
            "win:removeEventListener" => {
                let ev = to_string_val(&arg0);
                let func = args.get(1).cloned().unwrap_or(Value::Undef);
                self.listeners.retain(|l| !(l.event == ev && same_func(&l.func, &func)));
                Ok(Value::Undef)
            }
            "ev:preventDefault" => {
                self.prevented = true;
                Ok(Value::Undef)
            }
            "ev:stopPropagation" | "ev:stopImmediatePropagation" => {
                self.stopped = true;
                Ok(Value::Undef)
            }
            _ => throw_type(format!("'{}' is not a function", name)),
        }
    }

    fn add_listener(&mut self, target: usize, event: &str, func: Value, from_prop: bool) {
        if !matches!(func, Value::Func(..) | Value::Native(_)) {
            return;
        }
        if from_prop {
            self.listeners.retain(|l| !(l.target == target && l.event == event && l.from_prop));
        } else if self.listeners.iter().any(|l| l.target == target && l.event == event && !l.from_prop && same_func(&l.func, &func)) {
            return;
        }
        if self.listeners.len() >= 1024 {
            self.listeners.remove(0);
        }
        self.listeners.push(Listener {
            target,
            event: String::from(event),
            func,
            from_prop,
        });
    }

    fn iterable_to_vec(&mut self, v: &Value) -> JsResult<Vec<Value>> {
        match v {
            Value::Array(a) => Ok(a.borrow().clone()),
            Value::Str(s) => {
                let mut out = Vec::new();
                for ch in s.chars() {
                    let mut buf = [0u8; 4];
                    out.push(vstr(ch.encode_utf8(&mut buf)));
                }
                Ok(out)
            }
            Value::Elem(id) => {
                let d = self.dom.borrow();
                Ok(d.element_children(*id).into_iter().map(Value::Elem).collect())
            }
            Value::Obj(o) => {
                // array-like: { length: n }
                let len = o
                    .borrow()
                    .iter()
                    .find(|(k, _)| k == "length")
                    .map(|(_, v)| to_usize(v))
                    .unwrap_or(0)
                    .min(10_000);
                let mut out = Vec::new();
                for i in 0..len {
                    let key = format!("{}", i);
                    let val = o.borrow().iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone()).unwrap_or(Value::Undef);
                    out.push(val);
                }
                Ok(out)
            }
            _ => Ok(Vec::new()),
        }
    }

    // -----------------------------------------------------------------------
    // JSON
    // -----------------------------------------------------------------------

    fn json_stringify_call(&mut self, args: &[Value]) -> JsResult<Value> {
        let value = args.first().cloned().unwrap_or(Value::Undef);
        let indent: String = match args.get(2) {
            Some(Value::Num(n)) => {
                let n = *n;
                let n = if n.is_finite() && n > 0.0 { (n as usize).min(10) } else { 0 };
                core::iter::repeat(' ').take(n).collect()
            }
            Some(Value::Str(s)) => {
                let t: String = s.chars().take(10).collect();
                t
            }
            _ => String::new(),
        };
        let mut out = String::new();
        let mut visiting: Vec<usize> = Vec::new();
        self.json_write(&value, &indent, 0, &mut out, &mut visiting, false)?;
        Ok(vstring(out))
    }

    fn json_write(
        &mut self,
        v: &Value,
        indent: &str,
        depth: usize,
        out: &mut String,
        visiting: &mut Vec<usize>,
        in_array: bool,
    ) -> JsResult<bool> {
        // Returns false when the value is omitted (undefined/function).
        if depth > 64 {
            return throw_type("JSON.stringify: structure is too deep or circular");
        }
        match v {
            Value::Undef | Value::Native(_) | Value::Ns(_) | Value::Win | Value::Loc | Value::Doc => {
                if in_array {
                    out.push_str("null");
                    return Ok(true);
                }
                return Ok(false);
            }
            Value::Null => {
                out.push_str("null");
                Ok(true)
            }
            Value::Bool(b) => {
                out.push_str(if *b { "true" } else { "false" });
                Ok(true)
            }
            Value::Num(n) => {
                if n.is_finite() {
                    out.push_str(&num_to_str(*n));
                } else {
                    out.push_str("null");
                }
                Ok(true)
            }
            Value::Str(s) => {
                json_escape(s, out);
                Ok(true)
            }
            Value::Func(def, _) => {
                if def.name == "toJSON" {
                    return Ok(false);
                }
                let _ = depth;
                if in_array {
                    out.push_str("null");
                    return Ok(true);
                }
                Ok(false)
            }
            Value::Regex(r) => {
                out.push_str("{}");
                let _ = r;
                Ok(true)
            }
            Value::Elem(id) => {
                let id = *id;
                if visiting.contains(&id) {
                    return throw_type("JSON.stringify: circular structure");
                }
                visiting.push(id);
                json_escape(&self.dom.borrow().outer_html(id), out);
                visiting.pop();
                Ok(true)
            }
            Value::Style(_) | Value::ClassList(_) => {
                out.push_str("{}");
                Ok(true)
            }
            Value::Array(a) => {
                let key = Rc::as_ptr(a) as *const u8 as usize;
                if visiting.contains(&key) {
                    return throw_type("JSON.stringify: circular structure");
                }
                visiting.push(key);
                let items = a.borrow().clone();
                let mut wrote_any = false;
                let mut body = String::new();
                for it in &items {
                    let mut part = String::new();
                    self.json_write(it, indent, depth + 1, &mut part, visiting, true)?;
                    if wrote_any {
                        body.push(',');
                    }
                    body.push_str(&part);
                    wrote_any = true;
                }
                visiting.pop();
                if indent.is_empty() || body.is_empty() {
                    out.push('[');
                    out.push_str(&body);
                    out.push(']');
                } else {
                    out.push_str("[\n");
                    let pad = indent.repeat(depth + 1);
                    let parts: Vec<&str> = body.split(',').collect();
                    let _ = parts;
                    out.push_str(&pad);
                    out.push_str(&body.replace(",", &format!(",\n{}", pad)));
                    out.push('\n');
                    out.push_str(&indent.repeat(depth));
                    out.push(']');
                }
                Ok(true)
            }
            Value::Obj(o) => {
                let key = Rc::as_ptr(o) as *const u8 as usize;
                if visiting.contains(&key) {
                    return throw_type("JSON.stringify: circular structure");
                }
                visiting.push(key);
                let props = o.borrow().clone();
                let mut entries: Vec<String> = Vec::new();
                for (k, val) in &props {
                    let mut part = String::new();
                    if self.json_write(val, indent, depth + 1, &mut part, visiting, false)? {
                        let mut kb = String::new();
                        json_escape(k, &mut kb);
                        kb.push(':');
                        if !indent.is_empty() {
                            kb.push(' ');
                        }
                        kb.push_str(&part);
                        entries.push(kb);
                    }
                }
                visiting.pop();
                if entries.is_empty() {
                    out.push_str("{}");
                } else if indent.is_empty() {
                    out.push('{');
                    out.push_str(&entries.join(","));
                    out.push('}');
                } else {
                    let pad = indent.repeat(depth + 1);
                    out.push_str("{\n");
                    out.push_str(&pad);
                    out.push_str(&entries.join(&format!(",\n{}", pad)));
                    out.push('\n');
                    out.push_str(&indent.repeat(depth));
                    out.push('}');
                }
                Ok(true)
            }
            Value::Native(_) => Ok(false),
        }
    }

    fn json_parse_call(&mut self, arg: &Value) -> JsResult<Value> {
        let text = to_string_val(arg);
        let chars: Vec<char> = text.chars().collect();
        let mut pos = 0usize;
        let v = json_parse_value(&chars, &mut pos, 0)?;
        json_skip_ws(&chars, &mut pos);
        if pos != chars.len() {
            return throw_error("SyntaxError", "unexpected data after JSON value");
        }
        Ok(v)
    }

    fn object_static(&mut self, method: &str, args: &[Value]) -> JsResult<Value> {
        let arg0 = args.first().cloned().unwrap_or(Value::Undef);
        match method {
            "keys" | "values" | "entries" => {
                let mut pairs: Vec<(String, Value)> = Vec::new();
                match &arg0 {
                    Value::Obj(o) => pairs = o.borrow().clone(),
                    Value::Array(a) => {
                        for (i, v) in a.borrow().iter().enumerate() {
                            pairs.push((format!("{}", i), v.clone()));
                        }
                    }
                    Value::Str(s) => {
                        for (i, ch) in s.chars().enumerate() {
                            let mut buf = [0u8; 4];
                            pairs.push((format!("{}", i), vstr(ch.encode_utf8(&mut buf))));
                        }
                    }
                    Value::Elem(id) => {
                        let d = self.dom.borrow();
                        for (k, v) in d.nodes[*id].attrs.clone() {
                            pairs.push((k, vstring(v)));
                        }
                    }
                    _ => {}
                }
                let mut out = Vec::new();
                for (k, v) in pairs {
                    match method {
                        "keys" => out.push(vstring(k)),
                        "values" => out.push(v),
                        _ => out.push(new_array(vec![vstring(k), v])),
                    }
                }
                Ok(new_array(out))
            }
            "assign" => {
                let target = arg0.clone();
                for src in args.iter().skip(1) {
                    match (src, &target) {
                        (Value::Obj(s), Value::Obj(t)) => {
                            let items = s.borrow().clone();
                            for (k, v) in items {
                                self.set_prop(&Value::Obj(t.clone()), &k, v)?;
                            }
                        }
                        (Value::Array(s), Value::Obj(t)) => {
                            for (i, v) in s.borrow().iter().enumerate() {
                                t.borrow_mut().push((format!("{}", i), v.clone()));
                                let _ = i;
                            }
                        }
                        _ => {}
                    }
                }
                Ok(target)
            }
            "fromEntries" => {
                let o = new_obj();
                if let Value::Array(a) = &arg0 {
                    for pair in a.borrow().iter() {
                        if let Value::Array(p) = pair {
                            let p = p.borrow();
                            let k = p.first().map(to_string_val).unwrap_or_default();
                            let v = p.get(1).cloned().unwrap_or(Value::Undef);
                            o.borrow_mut().push((k, v));
                        }
                    }
                }
                Ok(Value::Obj(o))
            }
            "create" => Ok(Value::Obj(new_obj())),
            "defineProperty" => {
                let key = args.get(1).map(to_string_val).unwrap_or_default();
                if let Some(Value::Obj(desc)) = args.get(2) {
                    let d = desc.borrow();
                    if let Some((_, v)) = d.iter().find(|(k, _)| k == "value") {
                        self.set_prop(&arg0, &key, v.clone())?;
                    } else if let Some((_, Value::Func(..))) = d.iter().find(|(k, _)| k == "get") {
                        // Getter-only properties are not evaluated eagerly.
                    }
                }
                Ok(arg0)
            }
            "identity" => Ok(arg0),
            "true" => Ok(Value::Bool(true)),
            _ => Ok(Value::Undef),
        }
    }
}

fn same_func(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Func(x, _), Value::Func(y, _)) => Rc::ptr_eq(x, y),
        (Value::Native(x), Value::Native(y)) => x == y,
        _ => false,
    }
}

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn uri_encode(s: &str, keep_reserved: bool) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')');
        if safe {
            out.push(b as char);
        } else if keep_reserved
            && matches!(b, b';' | b',' | b'/' | b'?' | b':' | b'@' | b'&' | b'=' | b'+' | b'$' | b'#')
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn uri_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn js_parse_int(s: &str, radix: i32) -> f64 {
    let t = s.trim_start();
    let mut chars = t.chars().peekable();
    let mut neg = false;
    if let Some(c) = chars.peek() {
        if *c == '-' || *c == '+' {
            neg = *c == '-';
            chars.next();
        }
    }
    let rest: String = chars.collect();
    let mut radix = radix;
    if radix == 0 {
        if rest.starts_with("0x") || rest.starts_with("0X") {
            radix = 16;
        } else {
            radix = 10;
        }
    }
    if !(2..=36).contains(&radix) {
        return f64::NAN;
    }
    let body = if radix == 16 {
        rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")).unwrap_or(&rest)
    } else {
        &rest
    };
    let mut val: f64 = 0.0;
    let mut any = false;
    for ch in body.chars() {
        match ch.to_digit(radix as u32) {
            Some(d) => {
                val = val * radix as f64 + d as f64;
                any = true;
                if val > 1e21 {
                    break;
                }
            }
            None => break,
        }
    }
    if !any {
        return f64::NAN;
    }
    if neg {
        -val
    } else {
        val
    }
}

fn js_parse_float(s: &str) -> f64 {
    let t = s.trim_start();
    let b = t.as_bytes();
    let mut i = 0usize;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut end = i;
    if i < b.len() && b[i] == b'.' {
        let dot = i;
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i > dot + 1 || int_start < dot {
            end = i;
        }
    }
    if end == int_start {
        return f64::NAN;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
            j += 1;
        }
        let ds = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > ds {
            end = j;
        }
    }
    let mut num: String = String::from(&t[..end]);
    if num.starts_with('.') {
        num.insert(0, '0');
    } else if num.starts_with("-.") || num.starts_with("+.") {
        num.insert(1, '0');
    }
    let num = num.trim_end_matches('.');
    num.parse::<f64>().unwrap_or(f64::NAN)
}

fn int_to_radix(mut n: i64, radix: i32) -> String {
    if radix < 2 || radix > 36 {
        return num_to_str(n as f64);
    }
    if n == 0 {
        return String::from("0");
    }
    let neg = n < 0;
    let mut digits: Vec<char> = Vec::new();
    let mut mag: u64 = if neg { (n as i128).unsigned_abs() as u64 } else { n as u64 };
    let _ = &mut n;
    while mag > 0 {
        let d = (mag % radix as u64) as u32;
        digits.push(char::from_digit(d, radix as u32).unwrap_or('0'));
        mag /= radix as u64;
    }
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    for d in digits.iter().rev() {
        out.push(*d);
    }
    out
}

fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_skip_ws(chars: &[char], pos: &mut usize) {
    while *pos < chars.len() && matches!(chars[*pos], ' ' | '\t' | '\n' | '\r') {
        *pos += 1;
    }
}

fn json_parse_value(chars: &[char], pos: &mut usize, depth: usize) -> JsResult<Value> {
    if depth > 64 {
        return throw_error("SyntaxError", "JSON is too deeply nested");
    }
    json_skip_ws(chars, pos);
    let Some(&c) = chars.get(*pos) else {
        return throw_error("SyntaxError", "unexpected end of JSON");
    };
    match c {
        '{' => {
            *pos += 1;
            let o = new_obj();
            json_skip_ws(chars, pos);
            if chars.get(*pos) == Some(&'}') {
                *pos += 1;
                return Ok(Value::Obj(o));
            }
            loop {
                json_skip_ws(chars, pos);
                if chars.get(*pos) != Some(&'"') {
                    return throw_error("SyntaxError", "expected string key in JSON object");
                }
                let key = json_parse_string(chars, pos)?;
                json_skip_ws(chars, pos);
                if chars.get(*pos) != Some(&':') {
                    return throw_error("SyntaxError", "expected ':' in JSON object");
                }
                *pos += 1;
                let val = json_parse_value(chars, pos, depth + 1)?;
                o.borrow_mut().push((key, val));
                json_skip_ws(chars, pos);
                match chars.get(*pos) {
                    Some(',') => *pos += 1,
                    Some('}') => {
                        *pos += 1;
                        return Ok(Value::Obj(o));
                    }
                    _ => return throw_error("SyntaxError", "expected ',' or '}' in JSON object"),
                }
            }
        }
        '[' => {
            *pos += 1;
            let mut items = Vec::new();
            json_skip_ws(chars, pos);
            if chars.get(*pos) == Some(&']') {
                *pos += 1;
                return Ok(new_array(items));
            }
            loop {
                items.push(json_parse_value(chars, pos, depth + 1)?);
                json_skip_ws(chars, pos);
                match chars.get(*pos) {
                    Some(',') => *pos += 1,
                    Some(']') => {
                        *pos += 1;
                        return Ok(new_array(items));
                    }
                    _ => return throw_error("SyntaxError", "expected ',' or ']' in JSON array"),
                }
            }
        }
        '"' => Ok(vstring(json_parse_string(chars, pos)?)),
        't' => {
            if chars[*pos..].starts_with(&['t', 'r', 'u', 'e']) {
                *pos += 4;
                Ok(Value::Bool(true))
            } else {
                throw_error("SyntaxError", "invalid token in JSON")
            }
        }
        'f' => {
            if chars[*pos..].starts_with(&['f', 'a', 'l', 's', 'e']) {
                *pos += 5;
                Ok(Value::Bool(false))
            } else {
                throw_error("SyntaxError", "invalid token in JSON")
            }
        }
        'n' => {
            if chars[*pos..].starts_with(&['n', 'u', 'l', 'l']) {
                *pos += 4;
                Ok(Value::Null)
            } else {
                throw_error("SyntaxError", "invalid token in JSON")
            }
        }
        '-' | '0'..='9' => {
            let start = *pos;
            if chars[*pos] == '-' {
                *pos += 1;
            }
            while *pos < chars.len() && chars[*pos].is_ascii_digit() {
                *pos += 1;
            }
            if *pos < chars.len() && chars[*pos] == '.' {
                *pos += 1;
                while *pos < chars.len() && chars[*pos].is_ascii_digit() {
                    *pos += 1;
                }
            }
            if *pos < chars.len() && (chars[*pos] == 'e' || chars[*pos] == 'E') {
                *pos += 1;
                if *pos < chars.len() && (chars[*pos] == '+' || chars[*pos] == '-') {
                    *pos += 1;
                }
                while *pos < chars.len() && chars[*pos].is_ascii_digit() {
                    *pos += 1;
                }
            }
            let raw: String = chars[start..*pos].iter().collect();
            raw.parse::<f64>()
                .map(Value::Num)
                .map_err(|_| JsErr::Throw(err_value("SyntaxError", &format!("invalid number '{}' in JSON", raw))))
        }
        _ => throw_error("SyntaxError", "unexpected token in JSON"),
    }
}

fn json_parse_string(chars: &[char], pos: &mut usize) -> JsResult<String> {
    // Assumes chars[*pos] == '"'
    *pos += 1;
    let mut out = String::new();
    while let Some(&c) = chars.get(*pos) {
        *pos += 1;
        match c {
            '"' => return Ok(out),
            '\\' => {
                let Some(&e) = chars.get(*pos) else {
                    break;
                };
                *pos += 1;
                match e {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut cp = 0u32;
                        let mut any = false;
                        for _ in 0..4 {
                            if let Some(&h) = chars.get(*pos) {
                                if let Some(d) = h.to_digit(16) {
                                    cp = cp * 16 + d;
                                    *pos += 1;
                                    any = true;
                                }
                            }
                        }
                        if any {
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                    }
                    other => out.push(other),
                }
            }
            c if (c as u32) < 0x20 => {
                return throw_error("SyntaxError", "control character in JSON string");
            }
            c => out.push(c),
        }
    }
    throw_error("SyntaxError", "unterminated JSON string")
}

impl Interp {
    // -----------------------------------------------------------------------
    // String methods
    // -----------------------------------------------------------------------

    fn str_method(&mut self, m: &str, this: &Value, args: &[Value]) -> JsResult<Value> {
        let s: String = match this {
            Value::Str(x) => String::from(&**x),
            other => to_string_val(other),
        };
        let chars: Vec<char> = s.chars().collect();
        let len = chars.len();
        let a_str = |i: usize| -> String { args.get(i).map(to_string_val).unwrap_or_default() };
        let rel = |v: Option<&Value>, default: usize| -> usize {
            match v {
                None => default,
                Some(Value::Undef) => default,
                Some(x) => {
                    let n = to_number(x);
                    if n.is_nan() {
                        0
                    } else {
                        let t = n.trunc();
                        if t < 0.0 {
                            let r = len as f64 + t;
                            if r < 0.0 { 0 } else { r as usize }
                        } else if t > len as f64 {
                            len
                        } else {
                            t as usize
                        }
                    }
                }
            }
        };
        match m {
            "charAt" | "at" => {
                let n = args.first().map(to_number).unwrap_or(0.0);
                let n = if n.is_nan() { 0.0 } else { n.trunc() };
                let idx = if n < 0.0 { len as f64 + n } else { n };
                if idx < 0.0 || idx >= len as f64 {
                    return Ok(if m == "at" { Value::Undef } else { vstr("") });
                }
                Ok(vstring(chars[idx as usize].to_string()))
            }
            "charCodeAt" | "codePointAt" => {
                let n = args.first().map(to_number).unwrap_or(0.0);
                let n = if n.is_nan() { 0.0 } else { n.trunc() };
                if n < 0.0 || n >= len as f64 {
                    return Ok(Value::Num(f64::NAN));
                }
                Ok(Value::Num(chars[n as usize] as u32 as f64))
            }
            "indexOf" | "includes" | "startsWith" | "endsWith" => {
                let needle: Vec<char> = a_str(0).chars().collect();
                let r = match m {
                    "indexOf" | "includes" => {
                        let from = rel(args.get(1), 0);
                        find_chars(&chars, &needle, from)
                    }
                    "startsWith" => {
                        let from = rel(args.get(1), 0);
                        if from + needle.len() <= len && chars[from..from + needle.len()] == needle[..] {
                            Some(from)
                        } else {
                            None
                        }
                    }
                    _ => {
                        let end = rel(args.get(1), len);
                        if needle.len() <= end && chars[end - needle.len()..end] == needle[..] {
                            Some(end - needle.len())
                        } else {
                            None
                        }
                    }
                };
                Ok(match m {
                    "indexOf" => Value::Num(r.map(|i| i as f64).unwrap_or(-1.0)),
                    _ => Value::Bool(r.is_some()),
                })
            }
            "lastIndexOf" => {
                let needle: Vec<char> = a_str(0).chars().collect();
                let from = match args.get(1) {
                    Some(v) if !matches!(v, Value::Undef) => {
                        let n = to_number(v);
                        if n.is_nan() { len } else { n.trunc().clamp(0.0, len as f64) as usize }
                    }
                    _ => len,
                };
                let mut best: Option<usize> = None;
                if needle.len() <= len {
                    let mut i = 0;
                    while i + needle.len() <= len && i <= from {
                        if chars[i..i + needle.len()] == needle[..] {
                            best = Some(i);
                        }
                        i += 1;
                    }
                }
                Ok(Value::Num(best.map(|i| i as f64).unwrap_or(-1.0)))
            }
            "slice" => {
                let a = rel(args.first(), 0);
                let b = rel(args.get(1), len);
                Ok(vstring(if a >= b { String::new() } else { chars[a..b].iter().collect() }))
            }
            "substring" => {
                let clamp = |v: Option<&Value>, default: usize| -> usize {
                    match v {
                        None => default,
                        Some(Value::Undef) => default,
                        Some(x) => {
                            let n = to_number(x);
                            if !n.is_finite() || n < 0.0 { 0 } else if n > len as f64 { len } else { n.trunc() as usize }
                        }
                    }
                };
                let mut a = clamp(args.first(), 0);
                let mut b = clamp(args.get(1), len);
                if a > b {
                    core::mem::swap(&mut a, &mut b);
                }
                Ok(vstring(chars[a..b].iter().collect()))
            }
            "substr" => {
                let a = rel(args.first(), 0);
                let count = match args.get(1) {
                    None | Some(Value::Undef) => len - a,
                    Some(v) => {
                        let n = to_number(v);
                        if !n.is_finite() || n <= 0.0 { 0 } else { (n.trunc() as usize).min(len) }
                    }
                };
                let end = (a + count).min(len);
                Ok(vstring(if a >= end { String::new() } else { chars[a..end].iter().collect() }))
            }
            "toUpperCase" => Ok(vstring(s.to_uppercase())),
            "toLowerCase" => Ok(vstring(s.to_lowercase())),
            "trim" => Ok(vstring(s.trim().to_string())),
            "trimStart" => Ok(vstring(s.trim_start().to_string())),
            "trimEnd" => Ok(vstring(s.trim_end().to_string())),
            "split" => {
                let lim = args.get(1).map(to_usize).unwrap_or(usize::MAX).min(100_000);
                let pat = args.first();
                if pat.is_none() || matches!(pat, Some(Value::Undef)) {
                    return Ok(new_array(vec![vstring(s)]));
                }
                if let Some(Value::Regex(r)) = pat {
                    let parts = re_split(&r.0, &r.1, &chars).map_err(|e| JsErr::Throw(err_value("SyntaxError", &e)))?;
                    return Ok(new_array(parts.into_iter().take(lim).map(vstring).collect()));
                }
                let sep = a_str(0);
                if sep.is_empty() {
                    return Ok(new_array(
                        chars.iter().take(lim).map(|c| vstring(c.to_string())).collect(),
                    ));
                }
                Ok(new_array(
                    s.split(sep.as_str()).take(lim).map(|p| vstring(String::from(p))).collect(),
                ))
            }
            "replace" => self.do_replace(&s, args.first(), args.get(1), false),
            "replaceAll" => self.do_replace(&s, args.first(), args.get(1), true),
            "repeat" => {
                let n = args.first().map(to_number).unwrap_or(0.0);
                if !n.is_finite() || n < 0.0 {
                    return throw_range("repeat count must be a non-negative number");
                }
                let n = (n.trunc() as usize).min(100_000);
                if len.saturating_mul(n) > 1_000_000 {
                    return throw_range("repeated string is too large");
                }
                Ok(vstring(s.repeat(n)))
            }
            "concat" => {
                let mut out = s;
                for a in args {
                    out.push_str(&to_string_val(a));
                }
                Ok(vstring(out))
            }
            "padStart" | "padEnd" => {
                let target = args.first().map(to_usize).unwrap_or(0).min(100_000);
                if target <= len {
                    return Ok(vstring(s));
                }
                let fill: Vec<char> = match args.get(1) {
                    Some(v) if !matches!(v, Value::Undef) => to_string_val(v).chars().collect(),
                    _ => vec![' '],
                };
                if fill.is_empty() {
                    return Ok(vstring(s));
                }
                let need = target - len;
                let mut pad = String::new();
                for i in 0..need {
                    pad.push(fill[i % fill.len()]);
                }
                Ok(vstring(if m == "padStart" { format!("{}{}", pad, s) } else { format!("{}{}", s, pad) }))
            }
            "match" => {
                let (src, flags) = match args.first() {
                    Some(Value::Regex(r)) => (r.0.clone(), r.1.clone()),
                    None | Some(Value::Undef) => (String::new(), String::new()),
                    Some(other) => (regex_escape(&to_string_val(other)), String::new()),
                };
                let prog = re_compile(&src).map_err(|e| JsErr::Throw(err_value("SyntaxError", &e)))?;
                let ic = flags.contains('i');
                let ml = flags.contains('m');
                let da = flags.contains('s');
                if flags.contains('g') {
                    let mut out = Vec::new();
                    let mut pos = 0usize;
                    while pos <= len {
                        match re_find_in(&prog, &chars, pos, ic, ml, da) {
                            Some(m) => {
                                out.push(vstring(chars[m.start..m.end].iter().collect()));
                                if m.end == m.start {
                                    pos = m.end + 1;
                                } else {
                                    pos = m.end;
                                }
                                if out.len() > 10_000 {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    if out.is_empty() {
                        Ok(Value::Null)
                    } else {
                        Ok(new_array(out))
                    }
                } else {
                    Ok(match re_find_in(&prog, &chars, 0, ic, ml, da) {
                        Some(m) => match_array(&chars, &m),
                        None => Value::Null,
                    })
                }
            }
            "search" => {
                let (src, flags) = match args.first() {
                    Some(Value::Regex(r)) => (r.0.clone(), r.1.clone()),
                    None | Some(Value::Undef) => (String::new(), String::new()),
                    Some(other) => (regex_escape(&to_string_val(other)), String::new()),
                };
                let prog = re_compile(&src).map_err(|e| JsErr::Throw(err_value("SyntaxError", &e)))?;
                let r = re_find_in(&prog, &chars, 0, flags.contains('i'), flags.contains('m'), flags.contains('s'));
                Ok(Value::Num(r.map(|m| m.start as f64).unwrap_or(-1.0)))
            }
            "localeCompare" => {
                let other = a_str(0);
                let o = if s < other {
                    -1.0
                } else if s > other {
                    1.0
                } else {
                    0.0
                };
                Ok(Value::Num(o))
            }
            "valueOf" | "toString" => Ok(vstring(s)),
            _ => throw_type(format!("'{}' is not a string method", m)),
        }
    }

    fn do_replace(&mut self, s: &str, pat: Option<&Value>, repl: Option<&Value>, all: bool) -> JsResult<Value> {
        let repl_v = repl.cloned().unwrap_or(Value::Undef);
        let chars: Vec<char> = s.chars().collect();
        match pat {
            Some(Value::Regex(r)) => {
                let global = all || r.1.contains('g');
                Ok(vstring(self.re_replace(&r.0, &r.1, &chars, &repl_v, global)?))
            }
            Some(Value::Undef) | None => {
                let literal = String::from("undefined");
                let out = self.replace_literal(&chars, &literal, &repl_v, all)?;
                Ok(vstring(out))
            }
            Some(other) => {
                let literal = to_string_val(other);
                let out = self.replace_literal(&chars, &literal, &repl_v, all)?;
                Ok(vstring(out))
            }
        }
    }

    fn replace_literal(&mut self, chars: &[char], needle: &str, repl: &Value, all: bool) -> JsResult<String> {
        let nd: Vec<char> = needle.chars().collect();
        if nd.is_empty() {
            // Empty search string inserts the replacement at every position (or the start).
            let rep = self.eval_replacement(repl, "", &[], 0, 0)?;
            if !all {
                return Ok(format!("{}{}", rep, chars.iter().collect::<String>()));
            }
            let mut out = String::new();
            out.push_str(&rep);
            for ch in chars {
                out.push(*ch);
                out.push_str(&rep);
            }
            return Ok(out);
        }
        let mut out = String::new();
        let mut i = 0usize;
        let mut replaced = false;
        while i < chars.len() {
            if (!replaced || all) && i + nd.len() <= chars.len() && chars[i..i + nd.len()] == nd[..] {
                let rep = self.eval_replacement(repl, needle, &[], 0, 0)?;
                out.push_str(&rep);
                i += nd.len();
                replaced = true;
            } else {
                out.push(chars[i]);
                i += 1;
            }
        }
        Ok(out)
    }

    fn re_replace(&mut self, src: &str, flags: &str, chars: &[char], repl: &Value, global: bool) -> JsResult<String> {
        let prog = re_compile(src).map_err(|e| JsErr::Throw(err_value("SyntaxError", &e)))?;
        let ic = flags.contains('i');
        let ml = flags.contains('m');
        let da = flags.contains('s');
        let mut out = String::new();
        let mut pos = 0usize;
        let mut last = 0usize;
        let mut count = 0usize;
        while pos <= chars.len() {
            let Some(m) = re_find_in(&prog, chars, pos, ic, ml, da) else {
                break;
            };
            if m.start > last {
                out.extend(chars[last..m.start].iter());
            }
            let matched: String = chars[m.start..m.end].iter().collect();
            let groups: Vec<Option<String>> = m
                .caps
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    if i == 0 {
                        Some(matched.clone())
                    } else {
                        c.map(|(a, b)| chars[a..b].iter().collect::<String>())
                    }
                })
                .collect();
            let rep = self.eval_replacement(repl, &matched, &groups, m.start, m.end)?;
            out.push_str(&rep);
            last = m.end;
            count += 1;
            if !global || count > 10_000 {
                break;
            }
            if m.end == m.start {
                if m.end >= chars.len() {
                    break;
                }
                out.push(chars[m.end]);
                pos = m.end + 1;
                last = pos;
            } else {
                pos = m.end;
            }
        }
        if last < chars.len() {
            out.extend(chars[last..].iter());
        }
        Ok(out)
    }

    /// `groups[0]` is the whole match, `groups[1..]` are capture groups.
    fn eval_replacement(&mut self, repl: &Value, matched: &str, groups: &[Option<String>], _start: usize, _end: usize) -> JsResult<String> {
        match repl {
            Value::Func(..) | Value::Native(_) => {
                let mut call_args: Vec<Value> = Vec::new();
                if groups.is_empty() {
                    call_args.push(vstr(matched));
                } else {
                    for g in groups {
                        call_args.push(match g {
                            Some(t) => vstr(t),
                            None => Value::Undef,
                        });
                    }
                }
                let r = self.call_value(repl.clone(), Value::Undef, call_args)?;
                Ok(to_string_val(&r))
            }
            other => {
                let rep = to_string_val(other);
                let rc: Vec<char> = rep.chars().collect();
                let mut out = String::new();
                let mut i = 0usize;
                while i < rc.len() {
                    if rc[i] == '$' && i + 1 < rc.len() {
                        let n = rc[i + 1];
                        match n {
                            '$' => {
                                out.push('$');
                                i += 2;
                                continue;
                            }
                            '&' => {
                                out.push_str(matched);
                                i += 2;
                                continue;
                            }
                            '`' => {
                                i += 2;
                                continue;
                            }
                            '\'' => {
                                i += 2;
                                continue;
                            }
                            d if d.is_ascii_digit() => {
                                let mut num = d.to_digit(10).unwrap_or(0) as usize;
                                let mut adv = 2;
                                if i + 2 < rc.len() && rc[i + 2].is_ascii_digit() {
                                    let two = num * 10 + rc[i + 2].to_digit(10).unwrap_or(0) as usize;
                                    if two < groups.len() {
                                        num = two;
                                        adv = 3;
                                    }
                                }
                                if num >= 1 && num < groups.len() {
                                    if let Some(g) = &groups[num] {
                                        out.push_str(g);
                                    }
                                    i += adv;
                                    continue;
                                }
                            }
                            _ => {}
                        }
                    }
                    out.push(rc[i]);
                    i += 1;
                }
                Ok(out)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Array methods
    // -----------------------------------------------------------------------

    fn arr_method(&mut self, m: &str, this: &Value, args: &[Value]) -> JsResult<Value> {
        let arr = match this {
            Value::Array(a) => a.clone(),
            _ => return throw_type(format!("Array.prototype.{} called on a non-array", m)),
        };
        let len = arr.borrow().len();
        let rel = |v: Option<&Value>, default: usize| -> usize {
            match v {
                None => default,
                Some(Value::Undef) => default,
                Some(x) => {
                    let n = to_number(x);
                    if n.is_nan() {
                        0
                    } else {
                        let t = n.trunc();
                        if t < 0.0 {
                            let r = len as f64 + t;
                            if r < 0.0 { 0 } else { r as usize }
                        } else if t > len as f64 {
                            len
                        } else {
                            t as usize
                        }
                    }
                }
            }
        };
        match m {
            "push" => {
                let mut b = arr.borrow_mut();
                if b.len() + args.len() > 1_000_000 {
                    return throw_range("array is too large");
                }
                b.extend(args.iter().cloned());
                Ok(Value::Num(b.len() as f64))
            }
            "pop" => Ok(arr.borrow_mut().pop().unwrap_or(Value::Undef)),
            "shift" => {
                let mut b = arr.borrow_mut();
                Ok(if b.is_empty() { Value::Undef } else { b.remove(0) })
            }
            "unshift" => {
                let mut b = arr.borrow_mut();
                if b.len() + args.len() > 1_000_000 {
                    return throw_range("array is too large");
                }
                let mut next = args.to_vec();
                next.extend(b.iter().cloned());
                *b = next;
                Ok(Value::Num(b.len() as f64))
            }
            "slice" => {
                let a = rel(args.first(), 0);
                let b = rel(args.get(1), len);
                let items = arr.borrow();
                Ok(new_array(if a >= b { Vec::new() } else { items[a..b].to_vec() }))
            }
            "splice" => {
                let start = rel(args.first(), 0);
                let del = match args.get(1) {
                    None => len - start,
                    Some(v) => {
                        let n = to_number(v);
                        if !n.is_finite() || n < 0.0 { 0 } else { (n.trunc() as usize).min(len - start) }
                    }
                };
                let mut b = arr.borrow_mut();
                let removed: Vec<Value> = b.splice(start..start + del, args.iter().skip(2).cloned()).collect();
                Ok(new_array(removed))
            }
            "concat" => {
                let mut out = arr.borrow().clone();
                for a in args {
                    match a {
                        Value::Array(other) => out.extend(other.borrow().iter().cloned()),
                        other => out.push(other.clone()),
                    }
                    if out.len() > 1_000_000 {
                        break;
                    }
                }
                Ok(new_array(out))
            }
            "join" | "toString" => {
                let sep = match args.first() {
                    Some(Value::Undef) | None => String::from(","),
                    Some(v) => to_string_val(v),
                };
                let items = arr.borrow();
                let mut out = String::new();
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(&sep);
                    }
                    if !matches!(it, Value::Undef | Value::Null) {
                        out.push_str(&to_string_val(it));
                    }
                }
                Ok(vstring(out))
            }
            "indexOf" | "lastIndexOf" | "includes" => {
                let needle = args.first().cloned().unwrap_or(Value::Undef);
                let items = arr.borrow();
                let found = |i: usize| -> bool {
                    strict_eq(&items[i], &needle) || (matches!(&items[i], Value::Num(n) if n.is_nan()) && matches!(&needle, Value::Num(n) if n.is_nan()))
                };
                if m == "lastIndexOf" {
                    let mut i = items.len();
                    while i > 0 {
                        i -= 1;
                        if found(i) {
                            return Ok(Value::Num(i as f64));
                        }
                    }
                    return Ok(Value::Num(-1.0));
                }
                let from = args
                    .get(1)
                    .map(|v| {
                        let n = to_number(v);
                        if n.is_nan() || n < 0.0 { 0 } else { (n.trunc() as usize).min(items.len()) }
                    })
                    .unwrap_or(0);
                for i in from..items.len() {
                    if found(i) {
                        return Ok(if m == "includes" { Value::Bool(true) } else { Value::Num(i as f64) });
                    }
                }
                Ok(if m == "includes" { Value::Bool(false) } else { Value::Num(-1.0) })
            }
            "forEach" | "map" | "filter" | "some" | "every" | "find" | "findIndex" | "findLast" | "findLastIndex"
            | "flatMap" => {
                let f = args.first().cloned().unwrap_or(Value::Undef);
                if !matches!(f, Value::Func(..) | Value::Native(_)) {
                    return throw_type(format!("Array.prototype.{}: callback is not a function", m));
                }
                let this_arg = args.get(1).cloned().unwrap_or(Value::Undef);
                let items = arr.borrow().clone();
                let n = items.len();
                let backward = matches!(m, "findLast" | "findLastIndex");
                let mut out: Vec<Value> = Vec::new();
                for step in 0..n {
                    let i = if backward { n - 1 - step } else { step };
                    self.tick()?;
                    let r = self.call_value(f.clone(), this_arg.clone(), vec![items[i].clone(), Value::Num(i as f64), Value::Array(arr.clone())])?;
                    match m {
                        "forEach" => {}
                        "map" => out.push(r),
                        "flatMap" => match r {
                            Value::Array(inner) => out.extend(inner.borrow().iter().cloned()),
                            other => out.push(other),
                        },
                        "filter" => {
                            if is_truthy(&r) {
                                out.push(items[i].clone());
                            }
                        }
                        "some" => {
                            if is_truthy(&r) {
                                return Ok(Value::Bool(true));
                            }
                        }
                        "every" => {
                            if !is_truthy(&r) {
                                return Ok(Value::Bool(false));
                            }
                        }
                        "find" | "findLast" => {
                            if is_truthy(&r) {
                                return Ok(items[i].clone());
                            }
                        }
                        "findIndex" | "findLastIndex" => {
                            if is_truthy(&r) {
                                return Ok(Value::Num(i as f64));
                            }
                        }
                        _ => {}
                    }
                }
                Ok(match m {
                    "forEach" => Value::Undef,
                    "map" | "filter" | "flatMap" => new_array(out),
                    "some" => Value::Bool(false),
                    "every" => Value::Bool(true),
                    "find" | "findLast" => Value::Undef,
                    "findIndex" | "findLastIndex" => Value::Num(-1.0),
                    _ => Value::Undef,
                })
            }
            "reduce" | "reduceRight" => {
                let f = args.first().cloned().unwrap_or(Value::Undef);
                if !matches!(f, Value::Func(..) | Value::Native(_)) {
                    return throw_type("reduce callback is not a function");
                }
                let items = arr.borrow().clone();
                let n = items.len();
                let right = m == "reduceRight";
                let order: Vec<usize> = if right { (0..n).rev().collect() } else { (0..n).collect() };
                let mut acc: Value;
                let mut begin = 0usize;
                if args.len() > 1 {
                    acc = args[1].clone();
                } else {
                    if n == 0 {
                        return throw_type("reduce of empty array with no initial value");
                    }
                    acc = items[order[0]].clone();
                    begin = 1;
                }
                for &i in order.iter().skip(begin) {
                    self.tick()?;
                    acc = self.call_value(f.clone(), Value::Undef, vec![acc, items[i].clone(), Value::Num(i as f64), Value::Array(arr.clone())])?;
                }
                Ok(acc)
            }
            "reverse" => {
                arr.borrow_mut().reverse();
                Ok(Value::Array(arr))
            }
            "sort" => {
                let mut items = arr.borrow().clone();
                let cmp = args.first().cloned();
                let mut err: Option<JsErr> = None;
                if let Some(c) = cmp {
                    if matches!(c, Value::Func(..) | Value::Native(_)) {
                        items.sort_by(|a, b| {
                            if err.is_some() {
                                return core::cmp::Ordering::Equal;
                            }
                            match self.call_value(c.clone(), Value::Undef, vec![a.clone(), b.clone()]) {
                                Ok(v) => {
                                    let n = to_number(&v);
                                    if n < 0.0 {
                                        core::cmp::Ordering::Less
                                    } else if n > 0.0 {
                                        core::cmp::Ordering::Greater
                                    } else {
                                        core::cmp::Ordering::Equal
                                    }
                                }
                                Err(e) => {
                                    err = Some(e);
                                    core::cmp::Ordering::Equal
                                }
                            }
                        });
                    } else {
                        self.default_sort(&mut items);
                    }
                } else {
                    self.default_sort(&mut items);
                }
                if let Some(e) = err {
                    return Err(e);
                }
                *arr.borrow_mut() = items;
                Ok(Value::Array(arr))
            }
            "fill" => {
                let val = args.first().cloned().unwrap_or(Value::Undef);
                let a = rel(args.get(1), 0);
                let b = rel(args.get(2), len);
                let mut items = arr.borrow_mut();
                for i in a..b.min(items.len()) {
                    items[i] = val.clone();
                }
                drop(items);
                Ok(Value::Array(arr))
            }
            "flat" => {
                let depth = args.first().map(to_usize).unwrap_or(1).min(16);
                let items = arr.borrow().clone();
                let mut out = Vec::new();
                flatten_into(&items, depth, &mut out);
                Ok(new_array(out))
            }
            "at" => {
                let n = args.first().map(to_number).unwrap_or(0.0);
                let n = if n.is_nan() { 0.0 } else { n.trunc() };
                let idx = if n < 0.0 { len as f64 + n } else { n };
                if idx < 0.0 || idx >= len as f64 {
                    return Ok(Value::Undef);
                }
                Ok(arr.borrow()[idx as usize].clone())
            }
            "hasOwnProperty" | "toLocaleString" => {
                if m == "toLocaleString" {
                    return self.arr_method("join", this, &[]);
                }
                let k = args.first().map(to_string_val).unwrap_or_default();
                Ok(Value::Bool(array_index(&k).map(|i| i < len).unwrap_or(false)))
            }
            _ => throw_type(format!("Array.prototype.{} is not supported", m)),
        }
    }

    fn default_sort(&mut self, items: &mut Vec<Value>) {
        items.sort_by(|a, b| {
            let x = to_string_val(a);
            let y = to_string_val(b);
            x.cmp(&y)
        });
    }

    // -----------------------------------------------------------------------
    // DOM methods
    // -----------------------------------------------------------------------

    fn doc_method(&mut self, m: &str, args: &[Value]) -> JsResult<Value> {
        let arg0 = args.first().cloned().unwrap_or(Value::Undef);
        match m {
            "getElementById" => {
                let id = to_string_val(&arg0);
                Ok(match self.dom.borrow().find_by_id(&id) {
                    Some(n) => Value::Elem(n),
                    None => Value::Null,
                })
            }
            "getElementsByTagName" | "getElementsByClassName" | "getElementsByName" => {
                let root = self.dom.borrow().root;
                self.collect_query(root, m, &arg0)
            }
            "querySelector" => {
                let sel = to_string_val(&arg0);
                let d = self.dom.borrow();
                let root = d.root;
                Ok(match d.query_selector(root, &sel) {
                    Some(n) => Value::Elem(n),
                    None => Value::Null,
                })
            }
            "querySelectorAll" => {
                let sel = to_string_val(&arg0);
                let d = self.dom.borrow();
                let root = d.root;
                let ids = d.query_selector_all(root, &sel);
                Ok(new_array(ids.into_iter().map(Value::Elem).collect()))
            }
            "createElement" => {
                let tag = to_string_val(&arg0);
                let tag = tag.trim();
                if tag.is_empty() || !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                    return throw_error("InvalidCharacterError", format!("invalid tag name '{}'", tag));
                }
                let id = self.dom.borrow_mut().create_element(tag);
                Ok(Value::Elem(id))
            }
            "createTextNode" => {
                let text = to_string_val(&arg0);
                let id = self.dom.borrow_mut().create_text(&text);
                Ok(Value::Elem(id))
            }
            "addEventListener" => {
                let ev = to_string_val(&arg0);
                let func = args.get(1).cloned().unwrap_or(Value::Undef);
                let target = self.dom.borrow().root;
                let once = match args.get(2) {
                    Some(Value::Obj(o)) => o.borrow().iter().any(|(k, v)| k == "once" && is_truthy(v)),
                    _ => false,
                };
                let _ = once;
                self.add_listener(target, &ev, func, false);
                Ok(Value::Undef)
            }
            "removeEventListener" => {
                let ev = to_string_val(&arg0);
                let func = args.get(1).cloned().unwrap_or(Value::Undef);
                let target = self.dom.borrow().root;
                self.listeners
                    .retain(|l| !(l.target == target && l.event == ev && same_func(&l.func, &func)));
                Ok(Value::Undef)
            }
            "write" | "writeln" => {
                for a in args {
                    self.write_buf.push_str(&to_string_val(a));
                }
                if m == "writeln" {
                    self.write_buf.push('\n');
                }
                Ok(Value::Undef)
            }
            "hasFocus" => Ok(Value::Bool(true)),
            _ => Ok(Value::Undef),
        }
    }

    fn collect_query(&mut self, root: usize, m: &str, arg: &Value) -> JsResult<Value> {
        let s = to_string_val(arg);
        let d = self.dom.borrow();
        let ids: Vec<usize> = match m {
            "getElementsByTagName" => {
                if s == "*" {
                    d.elements_in(root)
                } else {
                    d.by_tag(root, &s.to_ascii_lowercase())
                }
            }
            "getElementsByClassName" => {
                let toks: Vec<&str> = s.split_whitespace().collect();
                d.elements_in(root)
                    .into_iter()
                    .filter(|id| !toks.is_empty() && toks.iter().all(|t| d.class_list_has(*id, t)))
                    .collect()
            }
            _ => d
                .elements_in(root)
                .into_iter()
                .filter(|id| d.get_attr(*id, "name").map(|v| v == s).unwrap_or(false))
                .collect(),
        };
        Ok(new_array(ids.into_iter().map(Value::Elem).collect()))
    }

    fn elem_method(&mut self, m: &str, this: &Value, args: &[Value]) -> JsResult<Value> {
        let id = match this {
            Value::Elem(id) => *id,
            _ => return throw_type(format!("'{}' called on a non-element receiver", m)),
        };
        if !self.elem_ok(id) {
            return Ok(Value::Undef);
        }
        let arg0 = args.first().cloned().unwrap_or(Value::Undef);
        match m {
            "noop" => Ok(Value::Undef),
            "getAttribute" => {
                let name = to_string_val(&arg0).to_ascii_lowercase();
                match self.dom.borrow().get_attr(id, &name) {
                    Some(v) => Ok(vstring(v)),
                    None => Ok(Value::Null),
                }
            }
            "setAttribute" => {
                let name = to_string_val(&arg0).to_ascii_lowercase();
                let val = args.get(1).map(to_string_val).unwrap_or_default();
                if name.is_empty() {
                    return throw_error("InvalidCharacterError", "attribute name must not be empty");
                }
                self.dom.borrow_mut().set_attr(id, &name, &val);
                self.mutated = true;
                Ok(Value::Undef)
            }
            "removeAttribute" => {
                let name = to_string_val(&arg0).to_ascii_lowercase();
                self.dom.borrow_mut().remove_attr(id, &name);
                self.mutated = true;
                Ok(Value::Undef)
            }
            "hasAttribute" => {
                let name = to_string_val(&arg0).to_ascii_lowercase();
                Ok(Value::Bool(self.dom.borrow().has_attr(id, &name)))
            }
            "addEventListener" => {
                let ev = to_string_val(&arg0);
                let func = args.get(1).cloned().unwrap_or(Value::Undef);
                self.add_listener(id, &ev, func, false);
                Ok(Value::Undef)
            }
            "removeEventListener" => {
                let ev = to_string_val(&arg0);
                let func = args.get(1).cloned().unwrap_or(Value::Undef);
                self.listeners
                    .retain(|l| !(l.target == id && l.event == ev && same_func(&l.func, &func)));
                Ok(Value::Undef)
            }
            "dispatchEvent" => {
                let ev = match &arg0 {
                    Value::Obj(o) => o
                        .borrow()
                        .iter()
                        .find(|(k, _)| k == "type")
                        .map(|(_, v)| to_string_val(v))
                        .unwrap_or_default(),
                    other => to_string_val(other),
                };
                if ev.is_empty() {
                    return Ok(Value::Bool(true));
                }
                self.fire_event(id, &ev, true, &arg0)?;
                Ok(Value::Bool(!self.prevented))
            }
            "querySelector" => {
                let sel = to_string_val(&arg0);
                let d = self.dom.borrow();
                Ok(match d.query_selector(id, &sel) {
                    Some(n) => Value::Elem(n),
                    None => Value::Null,
                })
            }
            "querySelectorAll" => {
                let sel = to_string_val(&arg0);
                let d = self.dom.borrow();
                let ids: Vec<usize> = d.query_selector_all(id, &sel).into_iter().filter(|n| *n != id).collect();
                Ok(new_array(ids.into_iter().map(Value::Elem).collect()))
            }
            "getElementsByTagName" | "getElementsByClassName" | "getElementsByName" => self.collect_query(id, m, &arg0),
            "matches" => {
                let sel = to_string_val(&arg0);
                Ok(Value::Bool(self.dom.borrow().matches_selector(id, &sel)))
            }
            "closest" => {
                let sel = to_string_val(&arg0);
                let d = self.dom.borrow();
                let mut cur = Some(id);
                let mut guard = 0;
                let mut found = None;
                while let Some(n) = cur {
                    if d.matches_selector(n, &sel) {
                        found = Some(n);
                        break;
                    }
                    cur = d.nodes[n].parent;
                    guard += 1;
                    if guard > 4096 {
                        break;
                    }
                }
                Ok(match found {
                    Some(n) => Value::Elem(n),
                    None => Value::Null,
                })
            }
            "appendChild" => {
                if let Value::Elem(child) = arg0 {
                    if self.elem_ok(child) {
                        self.append_child_node(id, child);
                    }
                } else {
                    return throw_type("appendChild: parameter is not a node");
                }
                Ok(arg0)
            }
            "removeChild" => {
                if let Value::Elem(child) = arg0 {
                    let is_child = self.elem_ok(child)
                        && self.dom.borrow().nodes[child].parent == Some(id);
                    if !is_child {
                        return throw_error("NotFoundError", "the node to be removed is not a child of this node");
                    }
                    self.dom.borrow_mut().remove_node(child);
                    self.mutated = true;
                }
                Ok(arg0)
            }
            "insertBefore" => {
                let new_id = match arg0 {
                    Value::Elem(c) if self.elem_ok(c) => c,
                    _ => return throw_type("insertBefore: parameter is not a node"),
                };
                match args.get(1) {
                    Some(Value::Elem(r)) if self.elem_ok(*r) && self.dom.borrow().nodes[*r].parent == Some(id) => {
                        self.dom.borrow_mut().insert_before(id, new_id, *r);
                    }
                    _ => self.append_child_node(id, new_id),
                }
                self.mutated = true;
                Ok(arg0)
            }
            "replaceChild" => {
                let new_id = match arg0 {
                    Value::Elem(c) if self.elem_ok(c) => c,
                    _ => return throw_type("replaceChild: parameter is not a node"),
                };
                let old = args.get(1).cloned().unwrap_or(Value::Undef);
                if let Value::Elem(old_id) = &old {
                    if self.elem_ok(*old_id) && self.dom.borrow().nodes[*old_id].parent == Some(id) {
                        self.dom.borrow_mut().insert_before(id, new_id, *old_id);
                        self.dom.borrow_mut().remove_node(*old_id);
                        self.mutated = true;
                    }
                }
                Ok(old)
            }
            "append" => {
                for a in args {
                    self.append_value(id, a);
                }
                Ok(Value::Undef)
            }
            "prepend" => {
                let first = self.dom.borrow().nodes[id].children.first().copied();
                for a in args {
                    match a {
                        Value::Elem(c) if self.elem_ok(*c) => match first {
                            Some(f) => {
                                self.dom.borrow_mut().insert_before(id, *c, f);
                                self.mutated = true;
                            }
                            None => self.append_child_node(id, *c),
                        },
                        other => {
                            let text = to_string_val(other);
                            let t = self.dom.borrow_mut().create_text(&text);
                            match first {
                                Some(f) => self.dom.borrow_mut().insert_before(id, t, f),
                                None => self.dom.borrow_mut().append_child(id, t),
                            }
                            self.mutated = true;
                        }
                    }
                }
                Ok(Value::Undef)
            }
            "remove" => {
                self.dom.borrow_mut().remove_node(id);
                self.mutated = true;
                Ok(Value::Undef)
            }
            "contains" => {
                let mut r = false;
                if let Value::Elem(target) = arg0 {
                    if self.elem_ok(target) {
                        let d = self.dom.borrow();
                        let mut cur = Some(target);
                        let mut guard = 0;
                        while let Some(n) = cur {
                            if n == id {
                                r = true;
                                break;
                            }
                            cur = d.nodes[n].parent;
                            guard += 1;
                            if guard > 4096 {
                                break;
                            }
                        }
                    }
                }
                Ok(Value::Bool(r))
            }
            "click" => {
                self.fire_event(id, "click", true, &Value::Undef)?;
                Ok(Value::Undef)
            }
            "getBoundingClientRect" => {
                let o = new_obj();
                let mut b = o.borrow_mut();
                for k in ["x", "y", "top", "left", "right", "bottom", "width", "height"] {
                    b.push((String::from(k), Value::Num(0.0)));
                }
                drop(b);
                Ok(Value::Obj(o))
            }
            "cloneNode" => {
                let deep = args.first().map(is_truthy).unwrap_or(false);
                let tag = self.dom.borrow().tag(id).to_string();
                let attrs = self.dom.borrow().nodes[id].attrs.clone();
                let inner = self.dom.borrow().inner_html(id);
                let new_id = self.dom.borrow_mut().create_element(&tag);
                for (k, v) in attrs {
                    self.dom.borrow_mut().set_attr(new_id, &k, &v);
                }
                if deep && !inner.is_empty() {
                    self.dom.borrow_mut().set_html(new_id, &inner);
                }
                Ok(Value::Elem(new_id))
            }
            "insertAdjacentHTML" => {
                let pos = to_string_val(&arg0).to_ascii_lowercase();
                let html_text = args.get(1).map(to_string_val).unwrap_or_default();
                match pos.as_str() {
                    "beforeend" => {
                        self.dom.borrow_mut().append_html_fragment(id, &html_text);
                        self.mutated = true;
                    }
                    "afterbegin" => {
                        let first = self.dom.borrow().nodes[id].children.first().copied();
                        let parent = id;
                        let frag_ids = self.parse_fragment_ids(&html_text);
                        for n in frag_ids {
                            match first {
                                Some(f) => self.dom.borrow_mut().insert_before(parent, n, f),
                                None => self.dom.borrow_mut().append_child(parent, n),
                            }
                        }
                        self.mutated = true;
                    }
                    "beforebegin" | "afterend" => {
                        let parent_id = self.dom.borrow().nodes[id].parent;
                        if let Some(p) = parent_id {
                            let frag_ids = self.parse_fragment_ids(&html_text);
                            for n in frag_ids {
                                if pos == "beforebegin" {
                                    self.dom.borrow_mut().insert_before(p, n, id);
                                } else {
                                    let sibs = self.dom.borrow().element_children(p);
                                    let next = sibs.iter().position(|c| *c == id).and_then(|i| sibs.get(i + 1).copied());
                                    match next {
                                        Some(nx) => self.dom.borrow_mut().insert_before(p, n, nx),
                                        None => self.dom.borrow_mut().append_child(p, n),
                                    }
                                }
                            }
                            self.mutated = true;
                        }
                    }
                    _ => {}
                }
                Ok(Value::Undef)
            }
            _ => throw_type(format!("'{}' is not an element method", m)),
        }
    }

    fn parse_fragment_ids(&mut self, html_text: &str) -> Vec<usize> {
        // Parse into a detached holder element, then hand back the children (still
        // parented to the holder; callers re-parent them with insert_before/append_child).
        let holder = self.dom.borrow_mut().create_element("fragment");
        self.dom.borrow_mut().append_html_fragment(holder, html_text);
        self.dom.borrow().nodes[holder].children.clone()
    }

    fn classlist_method(&mut self, m: &str, this: &Value, args: &[Value]) -> JsResult<Value> {
        let id = match this {
            Value::ClassList(id) => *id,
            _ => return throw_type("classList method called on a non-element receiver"),
        };
        if !self.elem_ok(id) {
            return Ok(Value::Undef);
        }
        match m {
            "add" => {
                self.class_add(id, args);
                Ok(Value::Undef)
            }
            "remove" => {
                self.class_remove(id, args);
                Ok(Value::Undef)
            }
            "toggle" => {
                let name = args.first().map(to_string_val).unwrap_or_default();
                let force = args.get(1).map(|v| is_truthy(v));
                Ok(Value::Bool(self.class_toggle(id, &name, force)))
            }
            "contains" => {
                let name = args.first().map(to_string_val).unwrap_or_default();
                Ok(Value::Bool(self.dom.borrow().class_list_has(id, &name)))
            }
            "replace" => {
                let old = args.first().map(to_string_val).unwrap_or_default();
                let new = args.get(1).map(to_string_val).unwrap_or_default();
                if self.dom.borrow().class_list_has(id, &old) {
                    let mut cur: Vec<String> = self.dom.borrow().class_list(id);
                    for c in cur.iter_mut() {
                        if *c == old {
                            *c = new.clone();
                        }
                    }
                    self.dom.borrow_mut().set_attr(id, "class", &cur.join(" "));
                    self.mutated = true;
                    Ok(Value::Bool(true))
                } else {
                    Ok(Value::Bool(false))
                }
            }
            "item" => {
                let i = args.first().map(to_usize).unwrap_or(0);
                let cur = self.dom.borrow().class_list(id);
                Ok(match cur.get(i) {
                    Some(c) => vstr(c),
                    None => Value::Null,
                })
            }
            "toString" => Ok(vstring(self.dom.borrow().class_list(id).join(" "))),
            _ => Ok(Value::Undef),
        }
    }

    fn style_method(&mut self, m: &str, this: &Value, args: &[Value]) -> JsResult<Value> {
        let id = match this {
            Value::Style(id) => *id,
            _ => return throw_type("style method called on a non-element receiver"),
        };
        match m {
            "setProperty" => {
                let prop = args.first().map(to_string_val).unwrap_or_default();
                let val = args.get(1).map(to_string_val).unwrap_or_default();
                let kebab = if prop.starts_with("--") { prop } else { camel_to_kebab(&prop) };
                self.style_set(id, &kebab, &val);
                Ok(Value::Undef)
            }
            "removeProperty" => {
                let prop = args.first().map(to_string_val).unwrap_or_default();
                let kebab = if prop.starts_with("--") { prop } else { camel_to_kebab(&prop) };
                let prev = self.style_get(id, &kebab);
                self.style_set(id, &kebab, "");
                Ok(vstring(prev))
            }
            "getPropertyValue" => {
                let prop = args.first().map(to_string_val).unwrap_or_default();
                let kebab = if prop.starts_with("--") { prop } else { camel_to_kebab(&prop) };
                Ok(vstring(self.style_get(id, &kebab)))
            }
            _ => Ok(Value::Undef),
        }
    }

    fn regex_method(&mut self, m: &str, this: &Value, args: &[Value]) -> JsResult<Value> {
        let r = match this {
            Value::Regex(r) => r.clone(),
            _ => return throw_type("RegExp method called on a non-regexp receiver"),
        };
        match m {
            "toString" => Ok(vstring(format!("/{}/{}", r.0, r.1))),
            "test" | "exec" => {
                let s = args.first().map(to_string_val).unwrap_or_default();
                let chars: Vec<char> = s.chars().collect();
                let prog = re_compile(&r.0).map_err(|e| JsErr::Throw(err_value("SyntaxError", &e)))?;
                let found = re_find_in(&prog, &chars, 0, r.1.contains('i'), r.1.contains('m'), r.1.contains('s'));
                if m == "test" {
                    Ok(Value::Bool(found.is_some()))
                } else {
                    Ok(match found {
                        Some(mm) => match_array(&chars, &mm),
                        None => Value::Null,
                    })
                }
            }
            _ => Ok(Value::Undef),
        }
    }

    // -----------------------------------------------------------------------
    // Events and timers
    // -----------------------------------------------------------------------

    fn fire_event(&mut self, target: usize, event: &str, bubbles: bool, ev_obj: &Value) -> JsResult<()> {
        let saved_steps = self.steps;
        let saved_max = self.max_steps;
        let saved_depth = self.depth;
        self.steps = 0;
        self.max_steps = 1_000_000;
        self.depth = 0;
        self.prevented = false;
        self.stopped = false;
        let ev = match ev_obj {
            Value::Obj(_) => ev_obj.clone(),
            _ => {
                let o = new_obj();
                let mut b = o.borrow_mut();
                b.push((String::from("type"), vstr(event)));
                b.push((String::from("target"), Value::Elem(target)));
                b.push((String::from("currentTarget"), Value::Elem(target)));
                b.push((String::from("defaultPrevented"), Value::Bool(false)));
                b.push((String::from("preventDefault"), Value::Native("ev:preventDefault")));
                b.push((String::from("stopPropagation"), Value::Native("ev:stopPropagation")));
                b.push((String::from("stopImmediatePropagation"), Value::Native("ev:stopPropagation")));
                drop(b);
                Value::Obj(o)
            }
        };
        // Build the propagation path (target -> ancestors).
        let mut path: Vec<usize> = vec![target];
        if bubbles {
            let mut cur = self.dom.borrow().nodes.get(target).and_then(|n| n.parent);
            let mut guard = 0;
            while let Some(p) = cur {
                if path.contains(&p) {
                    break;
                }
                path.push(p);
                cur = self.dom.borrow().nodes.get(p).and_then(|n| n.parent);
                guard += 1;
                if guard > 4096 || path.len() > 512 {
                    break;
                }
            }
        }
        let mut result: JsResult<()> = Ok(());
        'outer: for t in path {
            // 1) Inline attribute handler (onclick="..."), nearest first.
            let attr = format!("on{}", event);
            let handler = self.dom.borrow().get_attr(t, &attr);
            if let Some(code) = handler {
                let trimmed = code.trim();
                if !trimmed.is_empty() {
                    let src = format!("(function(event){{ {} }})", trimmed);
                    match compile(&src) {
                        Ok(ast) => {
                            // The program is a single expression statement holding the function.
                            let g = self.globals.clone();
                            let f = match self.exec_stmts(&ast, &g) {
                                Ok(_) => {
                                    match ast.first() {
                                        Some(Stmt::Expr(e)) => self.eval(e, &g),
                                        _ => Ok(Value::Undef),
                                    }
                                }
                                Err(e) => Err(e),
                            };
                            match f {
                                Ok(func) => {
                                    // Inline handlers: `return false` cancels the default action.
                                    match self.call_value(func, Value::Elem(t), vec![ev.clone()]) {
                                        Ok(Value::Bool(false)) => self.prevented = true,
                                        Ok(_) => {}
                                        Err(e) => {
                                            result = Err(e);
                                            break 'outer;
                                        }
                                    }
                                }
                                Err(e) => {
                                    result = Err(e);
                                    break 'outer;
                                }
                            }
                        }
                        Err(msg) => {
                            result = Err(JsErr::Fatal(format!("SyntaxError in {} handler: {}", attr, msg)));
                            break 'outer;
                        }
                    }
                }
            }
            // 2) Registered listeners on this node (snapshot; additions during dispatch are ignored).
            let snapshot: Vec<Listener> = self
                .listeners
                .iter()
                .filter(|l| l.target == t && l.event == event)
                .cloned()
                .collect();
            for l in snapshot {
                if let Err(e) = self.call_value(l.func, Value::Elem(t), vec![ev.clone()]) {
                    result = Err(e);
                    break 'outer;
                }
                if self.stopped {
                    break 'outer;
                }
            }
            if self.stopped {
                break 'outer;
            }
        }
        self.steps = saved_steps;
        self.max_steps = saved_max;
        self.depth = saved_depth;
        result
    }

    /// Fires a timer tick batch. Returns true when at least one timer callback ran.
    pub fn fire_timers(&mut self, now_ms: f64) -> bool {
        self.now = now_ms;
        let mut ran = false;
        for _ in 0..8 {
            let Some(i) = self.timers.iter().position(|t| t.due <= now_ms) else {
                break;
            };
            let t = self.timers[i].clone();
            match t.interval {
                Some(iv) => {
                    let d = iv.max(10.0);
                    let base = if t.due < now_ms { now_ms } else { t.due };
                    self.timers[i].due = base + d;
                }
                None => {
                    self.timers.remove(i);
                }
            }
            self.steps = 0;
            self.max_steps = 1_000_000;
            self.depth = 0;
            let r = match (&t.func, &t.code) {
                (Some(f), _) => self.call_value(f.clone(), Value::Win, Vec::new()),
                (_, Some(code)) => match compile(code) {
                    Ok(ast) => {
                        let g = self.globals.clone();
                        self.exec_stmts(&ast, &g).map(|_| Value::Undef)
                    }
                    Err(m) => Err(JsErr::Fatal(format!("SyntaxError: {}", m))),
                },
                _ => Ok(Value::Undef),
            };
            self.flush_write();
            ran = true;
            if let Err(e) = r {
                self.errors.push(describe_err(&e));
            }
            if !self.timers.iter().any(|t| t.due <= now_ms) {
                break;
            }
        }
        ran
    }

    // -----------------------------------------------------------------------
    // Public control surface used by the browser UI
    // -----------------------------------------------------------------------

    pub fn set_now(&mut self, now_ms: f64) {
        self.now = now_ms;
    }

    pub fn dispatch_click(&mut self, node: usize) -> bool {
        // Returns true when the default action (following a link) may proceed.
        if !self.elem_ok(node) {
            return true;
        }
        let saved_errors = self.errors.len();
        let r = self.fire_event(node, "click", true, &Value::Undef);
        self.flush_write();
        if let Err(e) = r {
            self.errors.push(describe_err(&e));
        }
        let _ = saved_errors;
        !self.prevented
    }

    pub fn dispatch_event(&mut self, node: usize, event: &str) -> bool {
        if !self.elem_ok(node) {
            return true;
        }
        let r = self.fire_event(node, event, true, &Value::Undef);
        self.flush_write();
        if let Err(e) = r {
            self.errors.push(describe_err(&e));
        }
        !self.prevented
    }

    pub fn take_pending_nav(&mut self) -> Option<String> {
        self.pending_nav.take()
    }

    pub fn take_errors(&mut self) -> Vec<String> {
        core::mem::take(&mut self.errors)
    }
}

// ===========================================================================
// Small free helpers
// ===========================================================================

fn date_native(key: &str) -> &'static str {
    match key {
        "getTime" | "valueOf" => "date:getTime",
        "getFullYear" | "getUTCFullYear" => "date:year",
        "getMonth" | "getUTCMonth" => "date:month",
        "getDate" | "getUTCDate" => "date:date",
        "getDay" | "getUTCDay" => "date:day",
        _ => "date:zero",
    }
}

fn find_chars(hay: &[char], needle: &[char], from: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(from.min(hay.len()));
    }
    if needle.len() > hay.len() {
        return None;
    }
    let mut i = from.min(hay.len());
    while i + needle.len() <= hay.len() {
        if hay[i..i + needle.len()] == needle[..] {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn flatten_into(items: &[Value], depth: usize, out: &mut Vec<Value>) {
    for it in items {
        match it {
            Value::Array(a) if depth > 0 => {
                let inner = a.borrow().clone();
                flatten_into(&inner, depth - 1, out);
            }
            other => out.push(other.clone()),
        }
    }
}

fn regex_escape(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if "\\^$.|?*+()[]{}".contains(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn match_array(chars: &[char], m: &ReMatch) -> Value {
    let mut items: Vec<Value> = Vec::new();
    items.push(vstring(chars[m.start..m.end].iter().collect()));
    for g in m.caps.iter().skip(1) {
        items.push(match g {
            Some((a, b)) => vstring(chars[*a..*b].iter().collect()),
            None => Value::Undef,
        });
    }
    new_array(items)
}

fn math_native(method: &str) -> &'static str {
    match method {
        "abs" => "Math.abs",
        "floor" => "Math.floor",
        "ceil" => "Math.ceil",
        "round" => "Math.round",
        "trunc" => "Math.trunc",
        "sqrt" => "Math.sqrt",
        "cbrt" => "Math.cbrt",
        "pow" => "Math.pow",
        "max" => "Math.max",
        "min" => "Math.min",
        "sin" => "Math.sin",
        "cos" => "Math.cos",
        "tan" => "Math.tan",
        "asin" => "Math.asin",
        "acos" => "Math.acos",
        "atan" => "Math.atan",
        "atan2" => "Math.atan2",
        "exp" => "Math.exp",
        "expm1" => "Math.expm1",
        "log" => "Math.log",
        "log2" => "Math.log2",
        "log10" => "Math.log10",
        "log1p" => "Math.log1p",
        "sign" => "Math.sign",
        "fround" => "Math.fround",
        "sinh" => "Math.sinh",
        "cosh" => "Math.cosh",
        "tanh" => "Math.tanh",
        "hypot" => "Math.hypot",
        "random" => "Math.random",
        _ => "Math.abs",
    }
}

fn str_proto_native(key: &str) -> &'static str {
    match key {
        "charAt" => "str:charAt",
        "charCodeAt" => "str:charCodeAt",
        "codePointAt" => "str:codePointAt",
        "indexOf" => "str:indexOf",
        "lastIndexOf" => "str:lastIndexOf",
        "includes" => "str:includes",
        "startsWith" => "str:startsWith",
        "endsWith" => "str:endsWith",
        "slice" => "str:slice",
        "substring" => "str:substring",
        "substr" => "str:substr",
        "toUpperCase" => "str:toUpperCase",
        "toLowerCase" => "str:toLowerCase",
        "trim" => "str:trim",
        "split" => "str:split",
        "replace" => "str:replace",
        "replaceAll" => "str:replaceAll",
        "repeat" => "str:repeat",
        "concat" => "str:concat",
        "at" => "str:at",
        "match" => "str:match",
        "search" => "str:search",
        "valueOf" | "toString" => "str:valueOf",
        _ => "str:valueOf",
    }
}

fn arr_proto_native(key: &str) -> &'static str {
    match key {
        "push" => "arr:push",
        "pop" => "arr:pop",
        "shift" => "arr:shift",
        "unshift" => "arr:unshift",
        "slice" => "arr:slice",
        "splice" => "arr:splice",
        "concat" => "arr:concat",
        "join" => "arr:join",
        "indexOf" => "arr:indexOf",
        "lastIndexOf" => "arr:lastIndexOf",
        "includes" => "arr:includes",
        "forEach" => "arr:forEach",
        "map" => "arr:map",
        "filter" => "arr:filter",
        "reduce" => "arr:reduce",
        "some" => "arr:some",
        "every" => "arr:every",
        "find" => "arr:find",
        "findIndex" => "arr:findIndex",
        "reverse" => "arr:reverse",
        "sort" => "arr:sort",
        "fill" => "arr:fill",
        "flat" => "arr:flat",
        "flatMap" => "arr:flatMap",
        "at" => "arr:at",
        "toString" => "arr:toString",
        _ => "arr:join",
    }
}

// ===========================================================================
// Mini regular expression engine (backtracking, on char slices)
// ===========================================================================

#[derive(Clone)]
enum ClassItem {
    Ch(char),
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
}

#[derive(Clone)]
enum ReAtom {
    Lit(char),
    Any,
    Class(Vec<ClassItem>, bool),
    Group(usize, Vec<ReNode>),
    NonCap(Vec<ReNode>),
    Alt(Vec<Vec<ReNode>>),
    Start,
    End,
    WordB(bool),
    BackRef(usize),
}

#[derive(Clone)]
enum ReNode {
    Atom(ReAtom),
    Repeat(ReAtom, usize, Option<usize>, bool),
}

struct ReProg {
    nodes: Vec<ReNode>,
    groups: usize,
}

#[derive(Clone)]
struct ReState {
    caps: Vec<Option<(usize, usize)>>,
}

struct ReMatch {
    start: usize,
    end: usize,
    caps: Vec<Option<(usize, usize)>>,
}

fn re_compile(src: &str) -> Result<ReProg, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut groups = 0usize;
    let nodes = re_parse_alt(&chars, &mut i, &mut groups, 0)?;
    if i < chars.len() {
        return Err(String::from("unmatched ')'"));
    }
    Ok(ReProg { nodes, groups })
}

fn re_parse_alt(c: &[char], i: &mut usize, groups: &mut usize, depth: usize) -> Result<Vec<ReNode>, String> {
    if depth > 32 {
        return Err(String::from("regex is too deeply nested"));
    }
    let mut alts: Vec<Vec<ReNode>> = Vec::new();
    let mut cur: Vec<ReNode> = Vec::new();
    while *i < c.len() {
        let ch = c[*i];
        match ch {
            '|' => {
                alts.push(core::mem::take(&mut cur));
                *i += 1;
            }
            ')' => break,
            '(' => {
                *i += 1;
                let mut group_no: Option<usize> = None;
                if *i < c.len() && c[*i] == '?' {
                    *i += 1;
                    if *i < c.len() && c[*i] == ':' {
                        *i += 1;
                    } else {
                        return Err(String::from("lookahead/other (?...) groups are not supported"));
                    }
                } else {
                    *groups += 1;
                    if *groups > 32 {
                        return Err(String::from("too many capture groups"));
                    }
                    group_no = Some(*groups);
                }
                let body = re_parse_alt(c, i, groups, depth + 1)?;
                if *i >= c.len() || c[*i] != ')' {
                    return Err(String::from("unterminated group"));
                }
                *i += 1;
                let atom = match group_no {
                    Some(g) => ReAtom::Group(g, body),
                    None => ReAtom::NonCap(body),
                };
                cur.push(re_quantify(atom, c, i));
            }
            '[' => {
                let (items, neg) = re_parse_class(c, i)?;
                cur.push(re_quantify(ReAtom::Class(items, neg), c, i));
            }
            '.' => {
                *i += 1;
                cur.push(re_quantify(ReAtom::Any, c, i));
            }
            '^' => {
                *i += 1;
                cur.push(ReNode::Atom(ReAtom::Start));
            }
            '$' => {
                *i += 1;
                cur.push(ReNode::Atom(ReAtom::End));
            }
            '\\' => {
                *i += 1;
                let atom = re_parse_escape(c, i, *groups)?;
                cur.push(re_quantify(atom, c, i));
            }
            '*' | '+' | '?' => return Err(String::from("nothing to repeat")),
            other => {
                *i += 1;
                cur.push(re_quantify(ReAtom::Lit(other), c, i));
            }
        }
        if cur.len() > 512 || alts.len() > 64 {
            return Err(String::from("regex is too complex"));
        }
    }
    alts.push(cur);
    if alts.len() == 1 {
        Ok(alts.pop().unwrap_or_default())
    } else {
        Ok(vec![ReNode::Atom(ReAtom::Alt(alts))])
    }
}

fn re_quantify(atom: ReAtom, c: &[char], i: &mut usize) -> ReNode {
    if *i >= c.len() {
        return ReNode::Atom(atom);
    }
    let (min, max) = match c[*i] {
        '*' => {
            *i += 1;
            (0usize, None)
        }
        '+' => {
            *i += 1;
            (1usize, None)
        }
        '?' => {
            *i += 1;
            (0usize, Some(1usize))
        }
        '{' => {
            let save = *i;
            *i += 1;
            let mut n = 0usize;
            let mut any = false;
            while *i < c.len() && c[*i].is_ascii_digit() {
                n = (n * 10 + (c[*i] as u8 - b'0') as usize).min(1000);
                *i += 1;
                any = true;
            }
            if !any {
                *i = save;
                return ReNode::Atom(atom);
            }
            let m = if *i < c.len() && c[*i] == ',' {
                *i += 1;
                let mut m = 0usize;
                let mut any2 = false;
                while *i < c.len() && c[*i].is_ascii_digit() {
                    m = (m * 10 + (c[*i] as u8 - b'0') as usize).min(1000);
                    *i += 1;
                    any2 = true;
                }
                if any2 {
                    Some(m.max(n))
                } else {
                    None
                }
            } else {
                Some(n)
            };
            if *i < c.len() && c[*i] == '}' {
                *i += 1;
            } else {
                *i = save;
                return ReNode::Atom(atom);
            }
            (n, m)
        }
        _ => return ReNode::Atom(atom),
    };
    let mut greedy = true;
    if *i < c.len() && c[*i] == '?' {
        greedy = false;
        *i += 1;
    }
    ReNode::Repeat(atom, min, max, greedy)
}

fn re_parse_escape(c: &[char], i: &mut usize, groups: usize) -> Result<ReAtom, String> {
    let Some(&ch) = c.get(*i) else {
        return Err(String::from("trailing backslash"));
    };
    *i += 1;
    let atom = match ch {
        'd' => ReAtom::Class(vec![ClassItem::Digit(true)], false),
        'D' => ReAtom::Class(vec![ClassItem::Digit(true)], true),
        'w' => ReAtom::Class(vec![ClassItem::Word(true)], false),
        'W' => ReAtom::Class(vec![ClassItem::Word(true)], true),
        's' => ReAtom::Class(vec![ClassItem::Space(true)], false),
        'S' => ReAtom::Class(vec![ClassItem::Space(true)], true),
        'b' => ReAtom::WordB(true),
        'B' => ReAtom::WordB(false),
        'n' => ReAtom::Lit('\n'),
        'r' => ReAtom::Lit('\r'),
        't' => ReAtom::Lit('\t'),
        'f' => ReAtom::Lit('\u{c}'),
        'v' => ReAtom::Lit('\u{b}'),
        '0' => ReAtom::Lit('\0'),
        'x' => {
            let mut v = 0u32;
            let mut ok = true;
            for _ in 0..2 {
                match c.get(*i).and_then(|h| h.to_digit(16)) {
                    Some(d) => {
                        v = v * 16 + d;
                        *i += 1;
                    }
                    None => ok = false,
                }
            }
            if ok {
                ReAtom::Lit(char::from_u32(v).unwrap_or('\u{FFFD}'))
            } else {
                ReAtom::Lit('x')
            }
        }
        'u' => {
            if c.get(*i) == Some(&'{') {
                *i += 1;
                let mut v = 0u32;
                while let Some(d) = c.get(*i).and_then(|h| h.to_digit(16)) {
                    v = v * 16 + d;
                    *i += 1;
                    if v > 0x10FFFF {
                        break;
                    }
                }
                if c.get(*i) == Some(&'}') {
                    *i += 1;
                }
                ReAtom::Lit(char::from_u32(v).unwrap_or('\u{FFFD}'))
            } else {
                let mut v = 0u32;
                let mut ok = true;
                for _ in 0..4 {
                    match c.get(*i).and_then(|h| h.to_digit(16)) {
                        Some(d) => {
                            v = v * 16 + d;
                            *i += 1;
                        }
                        None => ok = false,
                    }
                }
                if ok {
                    ReAtom::Lit(char::from_u32(v).unwrap_or('\u{FFFD}'))
                } else {
                    ReAtom::Lit('u')
                }
            }
        }
        d if d.is_ascii_digit() => {
            let mut n = d.to_digit(10).unwrap_or(0) as usize;
            while n < groups {
                match c.get(*i).and_then(|x| x.to_digit(10)) {
                    Some(dd) if n * 10 + dd as usize <= groups => {
                        n = n * 10 + dd as usize;
                        *i += 1;
                    }
                    _ => break,
                }
            }
            if n >= 1 && n <= groups {
                ReAtom::BackRef(n)
            } else {
                ReAtom::Lit(d)
            }
        }
        other => ReAtom::Lit(other),
    };
    Ok(atom)
}

fn re_parse_class(c: &[char], i: &mut usize) -> Result<(Vec<ClassItem>, bool), String> {
    *i += 1; // skip '['
    let mut neg = false;
    if *i < c.len() && c[*i] == '^' {
        neg = true;
        *i += 1;
    }
    let mut items: Vec<ClassItem> = Vec::new();
    let mut first = true;
    while *i < c.len() {
        let ch = c[*i];
        if ch == ']' && !first {
            *i += 1;
            return Ok((items, neg));
        }
        first = false;
        // Parse one class member: either a single char or a shorthand class.
        let single: Option<char>;
        if ch == '\\' {
            *i += 1;
            let Some(&e) = c.get(*i) else {
                return Err(String::from("trailing backslash in character class"));
            };
            *i += 1;
            single = match e {
                'd' => {
                    items.push(ClassItem::Digit(true));
                    None
                }
                'D' => {
                    items.push(ClassItem::Digit(false));
                    None
                }
                'w' => {
                    items.push(ClassItem::Word(true));
                    None
                }
                'W' => {
                    items.push(ClassItem::Word(false));
                    None
                }
                's' => {
                    items.push(ClassItem::Space(true));
                    None
                }
                'S' => {
                    items.push(ClassItem::Space(false));
                    None
                }
                'n' => Some('\n'),
                'r' => Some('\r'),
                't' => Some('\t'),
                'f' => Some('\u{c}'),
                'v' => Some('\u{b}'),
                '0' => Some('\0'),
                'x' => {
                    let hs: String = c.iter().skip(*i).take(2).collect();
                    *i += 2.min(c.len() - *i);
                    Some(u32::from_str_radix(&hs, 16).ok().and_then(char::from_u32).unwrap_or('x'))
                }
                other => Some(other),
            };
        } else {
            *i += 1;
            single = Some(ch);
        }
        let Some(lo) = single else {
            continue;
        };
        // Range a-b (a '-' that is not immediately before ']').
        if *i + 1 < c.len() && c[*i] == '-' && c[*i + 1] != ']' {
            let save = *i;
            *i += 1;
            let hi = if c[*i] == '\\' {
                *i += 1;
                let Some(&e) = c.get(*i) else {
                    return Err(String::from("trailing backslash in character class"));
                };
                *i += 1;
                match e {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    other => other,
                }
            } else {
                let h = c[*i];
                *i += 1;
                h
            };
            if hi < lo {
                *i = save;
                return Err(String::from("range out of order in character class"));
            }
            items.push(ClassItem::Range(lo, hi));
        } else {
            items.push(ClassItem::Ch(lo));
        }
        if items.len() > 256 {
            return Err(String::from("character class is too large"));
        }
    }
    Err(String::from("unterminated character class"))
}

fn re_eq(a: char, b: char, icase: bool) -> bool {
    if icase {
        a.to_ascii_lowercase() == b.to_ascii_lowercase()
    } else {
        a == b
    }
}

fn is_re_word(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn class_matches(items: &[ClassItem], ch: char, icase: bool) -> bool {
    for it in items {
        let hit = match it {
            ClassItem::Ch(c) => re_eq(ch, *c, icase),
            ClassItem::Range(a, b) => {
                let (c0, a0, b0) = if icase {
                    (ch.to_ascii_lowercase(), a.to_ascii_lowercase(), b.to_ascii_lowercase())
                } else {
                    (ch, *a, *b)
                };
                c0 >= a0 && c0 <= b0
            }
            ClassItem::Digit(want) => ch.is_ascii_digit() == *want,
            ClassItem::Word(want) => is_re_word(ch) == *want,
            ClassItem::Space(want) => ch.is_whitespace() == *want,
        };
        if hit {
            return true;
        }
    }
    false
}

struct ReFlags {
    icase: bool,
    multiline: bool,
    dotall: bool,
}

fn re_atom_match(atom: &ReAtom, c: &[char], pos: usize, st: &mut ReState, f: &ReFlags, depth: usize) -> Option<usize> {
    if depth > 64 {
        return None;
    }
    match atom {
        ReAtom::Lit(x) => {
            if pos < c.len() && re_eq(c[pos], *x, f.icase) {
                Some(pos + 1)
            } else {
                None
            }
        }
        ReAtom::Any => {
            if pos < c.len() && (f.dotall || c[pos] != '\n') {
                Some(pos + 1)
            } else {
                None
            }
        }
        ReAtom::Class(items, neg) => {
            if pos >= c.len() {
                return None;
            }
            let hit = class_matches(items, c[pos], f.icase);
            if hit != *neg {
                Some(pos + 1)
            } else {
                None
            }
        }
        ReAtom::Group(g, body) => {
            let mut inner = ReState { caps: st.caps.clone() };
            let r = re_seq(body, 0, c, pos, &mut inner, f, depth + 1)?;
            if *g < inner.caps.len() {
                inner.caps[*g] = Some((pos, r));
            }
            *st = inner;
            Some(r)
        }
        ReAtom::NonCap(body) => re_seq(body, 0, c, pos, st, f, depth + 1),
        ReAtom::Alt(alts) => {
            for alt in alts {
                let mut inner = ReState { caps: st.caps.clone() };
                if let Some(r) = re_seq(alt, 0, c, pos, &mut inner, f, depth + 1) {
                    *st = inner;
                    return Some(r);
                }
            }
            None
        }
        ReAtom::Start => {
            if pos == 0 || (f.multiline && pos > 0 && c[pos - 1] == '\n') {
                Some(pos)
            } else {
                None
            }
        }
        ReAtom::End => {
            if pos == c.len() || (f.multiline && pos < c.len() && c[pos] == '\n') {
                Some(pos)
            } else {
                None
            }
        }
        ReAtom::WordB(want) => {
            let before = pos > 0 && is_re_word(c[pos - 1]);
            let after = pos < c.len() && is_re_word(c[pos]);
            if (before != after) == *want {
                Some(pos)
            } else {
                None
            }
        }
        ReAtom::BackRef(n) => match st.caps.get(*n).copied().flatten() {
            Some((a, b)) => {
                let sub = &c[a..b];
                if pos + sub.len() <= c.len()
                    && sub
                        .iter()
                        .enumerate()
                        .all(|(k, x)| re_eq(c[pos + k], *x, f.icase))
                {
                    Some(pos + sub.len())
                } else {
                    None
                }
            }
            None => Some(pos),
        },
    }
}

fn re_seq(nodes: &[ReNode], ni: usize, c: &[char], pos: usize, st: &mut ReState, f: &ReFlags, depth: usize) -> Option<usize> {
    if depth > 96 {
        return None;
    }
    let Some(node) = nodes.get(ni) else {
        return Some(pos);
    };
    match node {
        ReNode::Atom(a) => {
            let np = re_atom_match(a, c, pos, st, f, depth)?;
            re_seq(nodes, ni + 1, c, np, st, f, depth + 1)
        }
        ReNode::Repeat(a, min, max, greedy) => {
            let limit = max.unwrap_or(usize::MAX).min(c.len() + 1).min(1000);
            // positions[k] = (end position after k repetitions, captures after k reps)
            let mut positions: Vec<(usize, Vec<Option<(usize, usize)>>)> = Vec::new();
            positions.push((pos, st.caps.clone()));
            let mut cur = pos;
            let mut k = 0usize;
            while k < limit {
                let mut inner = ReState { caps: st.caps.clone() };
                let Some(np) = re_atom_match(a, c, cur, &mut inner, f, depth + 1) else {
                    break;
                };
                if np == cur {
                    if k < *min {
                        k += 1;
                        positions.push((np, inner.caps.clone()));
                    }
                    break;
                }
                cur = np;
                k += 1;
                positions.push((cur, inner.caps.clone()));
            }
            let hi = positions.len().saturating_sub(1);
            let try_idx = |idx: usize, st: &mut ReState| -> Option<usize> {
                if idx < *min || idx > hi {
                    return None;
                }
                let saved = st.caps.clone();
                st.caps = positions[idx].1.clone();
                match re_seq(nodes, ni + 1, c, positions[idx].0, st, f, depth + 1) {
                    Some(end) => Some(end),
                    None => {
                        st.caps = saved;
                        None
                    }
                }
            };
            if *greedy {
                let mut idx = hi;
                loop {
                    if let Some(end) = try_idx(idx, st) {
                        return Some(end);
                    }
                    if idx == 0 {
                        break;
                    }
                    idx -= 1;
                }
            } else {
                for idx in *min..=hi {
                    if let Some(end) = try_idx(idx, st) {
                        return Some(end);
                    }
                }
            }
            None
        }
    }
}

fn re_find_in(prog: &ReProg, chars: &[char], from: usize, icase: bool, multiline: bool, dotall: bool) -> Option<ReMatch> {
    let f = ReFlags { icase, multiline, dotall };
    let mut start = from;
    while start <= chars.len() {
        let mut st = ReState { caps: vec![None; prog.groups + 1] };
        if let Some(end) = re_seq(&prog.nodes, 0, chars, start, &mut st, &f, 0) {
            return Some(ReMatch {
                start,
                end,
                caps: st.caps,
            });
        }
        start += 1;
    }
    None
}

fn re_split(src: &str, flags: &str, chars: &[char]) -> Result<Vec<String>, String> {
    let prog = re_compile(src)?;
    let ic = flags.contains('i');
    let ml = flags.contains('m');
    let da = flags.contains('s');
    let mut out: Vec<String> = Vec::new();
    let mut pos = 0usize;
    let mut last = 0usize;
    while pos <= chars.len() {
        let Some(m) = re_find_in(&prog, chars, pos, ic, ml, da) else {
            break;
        };
        if m.end == m.start && m.start == last && m.start == 0 && out.is_empty() {
            // Zero-width match at the very start: skip it.
            pos = 1;
            continue;
        }
        if m.end == m.start && m.start == chars.len() && last < chars.len() {
            break;
        }
        out.push(chars[last..m.start].iter().collect());
        for g in m.caps.iter().skip(1) {
            if let Some((a, b)) = g {
                out.push(chars[*a..*b].iter().collect());
            }
        }
        last = m.end;
        if m.end == m.start {
            if m.end >= chars.len() {
                break;
            }
            pos = m.end + 1;
            // keep `last` at m.end so the split piece before the next separator keeps the char
        } else {
            pos = m.end;
        }
        if out.len() > 10_000 {
            break;
        }
    }
    if last <= chars.len() {
        out.push(chars[last..].iter().collect());
    }
    Ok(out)
}