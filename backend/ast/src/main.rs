//! warden-ast: parse Rust sources with `syn` and print what Warden's rules need.
//!
//! Input (stdin):  JSON array of {"path": "...", "source": "..."}
//! Output (stdout): JSON array, one entry per input, in the same order:
//!   {"path", "ok": true, "structs", "functions", "tests", "facts"}
//!   {"path", "ok": false, "error", "line"}
//!
//! Lines are 1-based; columns are 0-based character offsets (proc-macro2 spans).
//! Code is only parsed, never compiled or executed; macros are not expanded.

use proc_macro2::{LineColumn, Spacing, TokenStream, TokenTree};
use quote::ToTokens;
use serde::Serialize;
use std::io::{self, Read, Write};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Fields, FnArg, Lit, Meta, Token};

#[derive(serde::Deserialize)]
struct Input {
    path: String,
    source: String,
}

#[derive(Serialize)]
struct Constraint {
    key: String,
    value: Option<String>,
}

#[derive(Serialize)]
struct Field {
    name: String,
    line: usize,
    col: usize,
    ty: String,
    constraints: Vec<Constraint>,
    docs: Vec<String>,
}

#[derive(Serialize)]
struct AccountsStruct {
    name: String,
    line: usize,
    col: usize,
    #[serde(rename = "instructionArgs")]
    instruction_args: Vec<String>,
    fields: Vec<Field>,
}

#[derive(Serialize)]
struct Param {
    name: String,
    ty: String,
}

#[derive(Serialize)]
struct Function {
    name: String,
    line: usize,
    params: Vec<Param>,
    /// [line, col] of the opening and closing brace of the body
    body: [[usize; 2]; 2],
}

#[derive(Serialize, Default)]
struct Facts {
    fields: Vec<serde_json::Value>,
    methods: Vec<serde_json::Value>,
    calls: Vec<serde_json::Value>,
    compares: Vec<serde_json::Value>,
    lets: Vec<serde_json::Value>,
    macros: Vec<serde_json::Value>,
    structs: Vec<serde_json::Value>,
}

#[derive(Serialize, Default)]
struct Output {
    path: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    structs: Vec<AccountsStruct>,
    functions: Vec<Function>,
    tests: Vec<[usize; 2]>,
    facts: Facts,
}

fn pos(lc: LineColumn) -> [usize; 2] {
    [lc.line, lc.column]
}

fn tokens<T: ToTokens>(t: &T) -> String {
    t.to_token_stream().to_string()
}

fn has_derive_accounts(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("derive")
            && a
                .parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
                .map(|paths| paths.iter().any(|p| p.segments.last().map_or(false, |s| s.ident == "Accounts")))
                .unwrap_or(false)
    })
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg") && a.parse_args::<syn::Ident>().map_or(false, |i| i == "test")
    })
}

fn docs(attrs: &[Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("doc"))
        .filter_map(|a| match &a.meta {
            Meta::NameValue(nv) => match &nv.value {
                Expr::Lit(l) => match &l.lit {
                    Lit::Str(s) => Some(s.value().trim().to_string()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Split `#[account(a, b = c, constraint = x == y @ E)]` into key/value items
/// at top-level commas. Groups ((), [], {}) are single token trees, so commas
/// inside them never split.
fn account_constraints(attrs: &[Attribute]) -> Vec<Constraint> {
    let mut out = Vec::new();
    for a in attrs.iter().filter(|a| a.path().is_ident("account")) {
        let Meta::List(list) = &a.meta else { continue };
        let mut item: Vec<TokenTree> = Vec::new();
        let flush = |item: &mut Vec<TokenTree>, out: &mut Vec<Constraint>| {
            if item.is_empty() {
                return;
            }
            // The key ends at the first lone '=' that is not part of ==, !=, <=, >=.
            let mut split = None;
            for (i, t) in item.iter().enumerate() {
                if let TokenTree::Punct(p) = t {
                    let prev_is_punct = i > 0 && matches!(item[i - 1], TokenTree::Punct(_));
                    if p.as_char() == '=' && p.spacing() == Spacing::Alone && !prev_is_punct {
                        split = Some(i);
                        break;
                    }
                }
            }
            let to_string = |ts: &[TokenTree]| ts.iter().cloned().collect::<TokenStream>().to_string();
            match split {
                Some(i) => out.push(Constraint {
                    key: to_string(&item[..i]).replace(' ', ""),
                    value: Some(to_string(&item[i + 1..])),
                }),
                None => out.push(Constraint { key: to_string(item).replace(' ', ""), value: None }),
            }
            item.clear();
        };
        for t in list.tokens.clone() {
            if let TokenTree::Punct(p) = &t {
                if p.as_char() == ',' {
                    flush(&mut item, &mut out);
                    continue;
                }
            }
            item.push(t);
        }
        flush(&mut item, &mut out);
    }
    out
}

fn instruction_args(attrs: &[Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("instruction"))
        .filter_map(|a| {
            a.parse_args_with(|input: syn::parse::ParseStream| {
                Punctuated::<syn::Field, Token![,]>::parse_terminated_with(input, syn::Field::parse_named)
            })
            .ok()
        })
        .flat_map(|fields| fields.into_iter().filter_map(|f| f.ident.map(|i| i.to_string())))
        .collect()
}

struct Collector {
    out: Output,
}

impl Collector {
    fn function(&mut self, name: String, sig: &syn::Signature, block: &syn::Block) {
        let params = sig
            .inputs
            .iter()
            .filter_map(|a| match a {
                FnArg::Typed(pt) => Some(Param { name: tokens(&pt.pat).replace("mut ", ""), ty: tokens(&pt.ty) }),
                FnArg::Receiver(_) => None,
            })
            .collect();
        let open = block.brace_token.span.open().start();
        let close = block.brace_token.span.close().start();
        self.out.functions.push(Function { name, line: sig.ident.span().start().line, params, body: [pos(open), pos(close)] });
    }

    fn test_range(&mut self, attrs: &[Attribute], end: LineColumn) {
        if is_cfg_test(attrs) {
            let start = attrs.first().map(|a| a.pound_token.span.start().line).unwrap_or(end.line);
            self.out.tests.push([start, end.line]);
        }
    }
}

impl<'ast> Visit<'ast> for Collector {
    fn visit_item_struct(&mut self, s: &'ast syn::ItemStruct) {
        if has_derive_accounts(&s.attrs) {
            let mut fields = Vec::new();
            if let Fields::Named(named) = &s.fields {
                for f in &named.named {
                    let Some(ident) = &f.ident else { continue };
                    let start = ident.span().start();
                    fields.push(Field {
                        name: ident.to_string(),
                        line: start.line,
                        col: start.column,
                        ty: tokens(&f.ty),
                        constraints: account_constraints(&f.attrs),
                        docs: docs(&f.attrs),
                    });
                }
            }
            let start = s.ident.span().start();
            self.out.structs.push(AccountsStruct {
                name: s.ident.to_string(),
                line: start.line,
                col: start.column,
                instruction_args: instruction_args(&s.attrs),
                fields,
            });
        }
        visit::visit_item_struct(self, s);
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        self.function(f.sig.ident.to_string(), &f.sig, &f.block);
        self.test_range(&f.attrs, f.block.brace_token.span.close().end());
        visit::visit_item_fn(self, f);
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.function(f.sig.ident.to_string(), &f.sig, &f.block);
        visit::visit_impl_item_fn(self, f);
    }

    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        if let Some((brace, _)) = &m.content {
            self.test_range(&m.attrs, brace.span.close().end());
        }
        visit::visit_item_mod(self, m);
    }

    fn visit_expr_field(&mut self, e: &'ast syn::ExprField) {
        let member = match &e.member {
            syn::Member::Named(i) => i.to_string(),
            syn::Member::Unnamed(i) => i.index.to_string(),
        };
        self.out.facts.fields.push(serde_json::json!({ "base": tokens(&e.base), "member": member, "line": e.span().start().line }));
        visit::visit_expr_field(self, e);
    }

    fn visit_expr_method_call(&mut self, e: &'ast syn::ExprMethodCall) {
        let args: Vec<String> = e.args.iter().map(tokens).collect();
        self.out.facts.methods.push(serde_json::json!({
            "receiver": tokens(&e.receiver), "method": e.method.to_string(), "args": args, "line": e.method.span().start().line,
        }));
        visit::visit_expr_method_call(self, e);
    }

    fn visit_expr_call(&mut self, e: &'ast syn::ExprCall) {
        let args: Vec<String> = e.args.iter().map(tokens).collect();
        self.out.facts.calls.push(serde_json::json!({ "func": tokens(&e.func), "args": args, "line": e.span().start().line }));
        visit::visit_expr_call(self, e);
    }

    fn visit_expr_binary(&mut self, e: &'ast syn::ExprBinary) {
        let op = match e.op {
            syn::BinOp::Eq(_) => Some("=="),
            syn::BinOp::Ne(_) => Some("!="),
            _ => None,
        };
        if let Some(op) = op {
            self.out.facts.compares.push(serde_json::json!({
                "op": op, "left": tokens(&e.left), "right": tokens(&e.right), "line": e.span().start().line,
            }));
        }
        visit::visit_expr_binary(self, e);
    }

    fn visit_local(&mut self, l: &'ast syn::Local) {
        if let Some(init) = &l.init {
            self.out.facts.lets.push(serde_json::json!({ "pat": tokens(&l.pat), "init": tokens(&init.expr), "line": l.span().start().line }));
        }
        visit::visit_local(self, l);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        self.out.facts.macros.push(serde_json::json!({
            "path": tokens(&m.path).replace(' ', ""), "tokens": m.tokens.to_string(), "line": m.path.span().start().line,
        }));
        // Macro bodies are not expanded; parse them as expressions where possible so
        // require!(a.owner == b) style checks are still visible as facts.
        if let Ok(args) = m.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            for a in &args {
                self.visit_expr(a);
            }
        }
        visit::visit_macro(self, m);
    }

    fn visit_expr_struct(&mut self, e: &'ast syn::ExprStruct) {
        let fields: Vec<serde_json::Value> = e
            .fields
            .iter()
            .map(|f| {
                let name = match &f.member {
                    syn::Member::Named(i) => i.to_string(),
                    syn::Member::Unnamed(i) => i.index.to_string(),
                };
                serde_json::json!({ "name": name, "value": tokens(&f.expr) })
            })
            .collect();
        self.out.facts.structs.push(serde_json::json!({ "path": tokens(&e.path).replace(' ', ""), "fields": fields, "line": e.span().start().line }));
        visit::visit_expr_struct(self, e);
    }
}

fn analyze(input: Input) -> Output {
    match syn::parse_file(&input.source) {
        Ok(file) => {
            let mut c = Collector { out: Output { path: input.path, ok: true, ..Default::default() } };
            c.visit_file(&file);
            c.out
        }
        Err(err) => Output {
            path: input.path,
            ok: false,
            error: Some(err.to_string()),
            line: Some(err.span().start().line),
            ..Default::default()
        },
    }
}

fn main() {
    let mut buf = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut buf) {
        eprintln!("warden-ast: cannot read stdin: {e}");
        std::process::exit(2);
    }
    let inputs: Vec<Input> = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("warden-ast: invalid input JSON: {e}");
            std::process::exit(2);
        }
    };
    let outputs: Vec<Output> = inputs.into_iter().map(analyze).collect();
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    if serde_json::to_writer(&mut lock, &outputs).is_err() || lock.flush().is_err() {
        std::process::exit(2);
    }
}
