//! Same-file input-flow classifier shared by code and web sink scanners.
//!
//! Classifies expressions as `StaticLiteral`, `StaticEnv`, `Tainted { source }`, or `Unknown`
//! using explicit user-input sources and bounded transitive same-file assignments (max depth 3).

use regex::Regex;
use std::sync::OnceLock;

/// Maximum transitive assignment hops resolved within the same file.
pub const MAX_FLOW_DEPTH: usize = 3;

const MAX_EXPR_DEPTH: usize = 32;
const MAX_CALL_LINES: usize = 8;

/// Input-flow classification for an expression or sink construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowKind {
    StaticLiteral,
    StaticEnv,
    Tainted { source: String },
    Unknown,
}

impl FlowKind {
    /// Combines two classifications using `StaticLiteral < StaticEnv < Unknown < Tainted`.
    pub fn combine(self, other: Self) -> Self {
        match (self, other) {
            (t @ Self::Tainted { .. }, _) | (_, t @ Self::Tainted { .. }) => t,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::StaticEnv, _) | (_, Self::StaticEnv) => Self::StaticEnv,
            (Self::StaticLiteral, Self::StaticLiteral) => Self::StaticLiteral,
        }
    }

    /// Returns the taint source label when this classification is `Tainted`.
    pub fn taint_source(&self) -> Option<&str> {
        match self {
            Self::Tainted { source } => Some(source.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct Assignment {
    scope: usize,
    line: usize,
    col: usize,
    name: String,
    rhs: String,
}

/// Same-file assignment table and expression flow classifier.
pub struct FileFlow {
    ext: String,
    assignments: Vec<Assignment>,
    line_scopes: Vec<usize>,
    inline_scopes: Vec<(usize, usize, usize, usize)>,
}

impl FileFlow {
    /// Builds a flow table from comment-stripped source lines and lowercase file extension.
    pub fn from_lines(lines: &[String], ext: &str) -> Self {
        let ext_lower = ext.to_ascii_lowercase();
        let mut assignments = Vec::new();
        let mut line_scopes = Vec::with_capacity(lines.len());
        let mut tracker = ScopeTracker::new(&ext_lower);

        for (line_idx, line) in lines.iter().enumerate() {
            tracker.before_line(line);
            for (stmt_col, stmt) in split_top_level(line, ';', &ext_lower) {
                extract_assignments(
                    stmt,
                    line_idx,
                    stmt_col,
                    &ext_lower,
                    &mut tracker,
                    &mut assignments,
                    0,
                );
            }
            line_scopes.push(tracker.current());
            tracker.after_line(line, &ext_lower);
        }
        Self {
            ext: ext_lower,
            assignments,
            line_scopes,
            inline_scopes: tracker.inline_scopes,
        }
    }

    /// Classifies an expression at `(line_idx, col)`.
    pub fn classify_expr(&self, expr: &str, line_idx: usize, col: usize) -> FlowKind {
        let scope = self.scope_at(line_idx, col);
        self.classify_inner(expr, scope, (line_idx, col), 0, 0)
    }

    /// Classifies positional arguments of a call starting at `(line_idx, open_paren_col)`,
    /// and optionally chained `.arg(...)` / `.args(...)` builder calls.
    ///
    /// When `is_builder` is true (e.g. Rust `Command::new("sh")`), seeds with `Unknown` unless
    /// at least one `.arg`/`.args` call is parsed and any variable-assigned builder ends in a
    /// terminal execution call (`.output`/`.status`/`.spawn`).
    pub fn classify_command_sink(
        &self,
        lines: &[String],
        line_idx: usize,
        open_paren_col: usize,
        include_arg_chain: bool,
        is_builder: bool,
    ) -> FlowKind {
        let Some((arg_body, end_line, end_col)) =
            extract_balanced_parens(lines, line_idx, open_paren_col, &self.ext)
        else {
            return FlowKind::Unknown;
        };

        let mut exprs = collect_positional_args(&arg_body, &self.ext);
        let mut seed = FlowKind::StaticLiteral;
        if include_arg_chain {
            let chain = collect_chained_arg_calls(lines, end_line, end_col, &self.ext, &mut exprs);
            let assigned = lines
                .get(line_idx)
                .and_then(|l| l.get(..open_paren_col))
                .is_some_and(|p| find_top_level_assignment_eq(p, &self.ext).is_some());
            if chain.incomplete
                || (is_builder && (!chain.has_arg_call || (assigned && !chain.terminated)))
            {
                seed = FlowKind::Unknown;
            }
        }
        if exprs.is_empty() {
            return FlowKind::Unknown;
        }
        let scope = self.scope_at(line_idx, open_paren_col);
        exprs.into_iter().fold(seed, |acc, arg| {
            acc.combine(self.classify_inner(&arg, scope, (line_idx, open_paren_col), 0, 0))
        })
    }

    /// Classifies positional arguments of a non-chained call (e.g. `eval`, `document.write`).
    pub fn classify_call_args(
        &self,
        lines: &[String],
        line_idx: usize,
        open_paren_col: usize,
    ) -> FlowKind {
        self.classify_command_sink(lines, line_idx, open_paren_col, false, false)
    }

    /// Classifies a specific 0-based positional argument of a call, returning `Unknown` if missing.
    pub fn classify_call_arg(
        &self,
        lines: &[String],
        line_idx: usize,
        open_paren_col: usize,
        arg_index: usize,
    ) -> FlowKind {
        let Some((arg_body, _, _)) =
            extract_balanced_parens(lines, line_idx, open_paren_col, &self.ext)
        else {
            return FlowKind::Unknown;
        };
        let args = collect_positional_args(&arg_body, &self.ext);
        let Some(arg) = args.get(arg_index) else {
            return FlowKind::Unknown;
        };
        let scope = self.scope_at(line_idx, open_paren_col);
        self.classify_inner(arg, scope, (line_idx, open_paren_col), 0, 0)
    }

    /// Returns the raw text of a specific 0-based positional argument of a call, if present.
    pub fn call_arg_text(
        &self,
        lines: &[String],
        line_idx: usize,
        open_paren_col: usize,
        arg_index: usize,
    ) -> Option<String> {
        let (arg_body, _, _) = extract_balanced_parens(lines, line_idx, open_paren_col, &self.ext)?;
        collect_positional_args(&arg_body, &self.ext)
            .into_iter()
            .nth(arg_index)
    }

    fn scope_at(&self, line_idx: usize, col: usize) -> usize {
        if let Some((_, _, _, sid)) = self
            .inline_scopes
            .iter()
            .filter(|&&(l, start, end, _)| l == line_idx && col >= start && col <= end)
            .min_by_key(|&&(_, start, end, _)| end.saturating_sub(start))
        {
            return *sid;
        }
        self.line_scopes
            .get(line_idx)
            .or_else(|| self.line_scopes.last())
            .copied()
            .unwrap_or(0)
    }

    fn classify_inner(
        &self,
        raw: &str,
        scope: usize,
        pos: (usize, usize),
        var_depth: usize,
        expr_depth: usize,
    ) -> FlowKind {
        if expr_depth >= MAX_EXPR_DEPTH {
            return FlowKind::Unknown;
        }
        let expr = strip_outer_parens(raw.trim().trim_end_matches(';').trim(), &self.ext);
        if expr.is_empty() {
            return FlowKind::Unknown;
        }
        if let Some(lit) = self.classify_string_literal(expr, scope, pos, var_depth, expr_depth) {
            return lit;
        }
        if is_primitive_literal(expr) {
            return FlowKind::StaticLiteral;
        }
        if let Some(coll) =
            self.classify_collection_literal(expr, scope, pos, var_depth, expr_depth)
        {
            return coll;
        }
        if let Some(parts) = split_binary_operands(expr, &self.ext) {
            return parts.into_iter().fold(FlowKind::StaticLiteral, |acc, p| {
                acc.combine(self.classify_inner(p, scope, pos, var_depth, expr_depth + 1))
            });
        }

        let unquoted = mask_strings_to_interps(expr, &self.ext);
        if let Some(source) = detect_explicit_taint(&unquoted) {
            return FlowKind::Tainted { source };
        }
        if is_var_ident(expr, &self.ext) {
            return self.resolve_var(expr, scope, pos, var_depth, expr_depth);
        }

        let mut has_unknown_var = false;
        for (ident, is_env_root) in extract_referenced_idents(&unquoted, &self.ext) {
            match self.resolve_var(ident, scope, pos, var_depth, expr_depth) {
                t @ FlowKind::Tainted { .. } => return t,
                FlowKind::Unknown if !is_env_root => has_unknown_var = true,
                _ => {}
            }
        }
        if is_static_env_expr(&unquoted) && !has_unknown_var {
            FlowKind::StaticEnv
        } else {
            FlowKind::Unknown
        }
    }

    /// Combines all prior assignments to `name` in the current function scope (falling back
    /// to module scope 0) so conditional literal branches never mask earlier taint/unknown.
    fn resolve_var(
        &self,
        name: &str,
        scope: usize,
        pos: (usize, usize),
        var_depth: usize,
        expr_depth: usize,
    ) -> FlowKind {
        if var_depth >= MAX_FLOW_DEPTH || expr_depth >= MAX_EXPR_DEPTH {
            return FlowKind::Unknown;
        }
        let mut matches: Vec<&Assignment> = self
            .assignments
            .iter()
            .filter(|a| a.name == name && a.scope == scope && (a.line, a.col) < pos)
            .collect();
        if matches.is_empty() && scope != 0 {
            matches = self
                .assignments
                .iter()
                .filter(|a| a.name == name && a.scope == 0 && (a.line, a.col) < pos)
                .collect();
        }
        if matches.is_empty() {
            return FlowKind::Unknown;
        }

        let mut combined = FlowKind::StaticLiteral;
        for assign in matches.into_iter().rev() {
            let kind = if assign.rhs.is_empty() {
                FlowKind::Unknown
            } else {
                self.classify_inner(
                    &assign.rhs,
                    assign.scope,
                    (assign.line, assign.col),
                    var_depth + 1,
                    expr_depth + 1,
                )
            };
            combined = combined.combine(kind);
            if matches!(combined, FlowKind::Tainted { .. }) {
                break;
            }
        }
        combined
    }

    fn classify_string_literal(
        &self,
        expr: &str,
        scope: usize,
        pos: (usize, usize),
        var_depth: usize,
        expr_depth: usize,
    ) -> Option<FlowKind> {
        if self.ext == "rs" && is_rust_raw_string(expr) {
            return Some(FlowKind::StaticLiteral);
        }
        let (prefix, quoted) = split_string_prefix(expr, &self.ext)?;
        let quote = quoted.as_bytes().first().copied()?;
        if !matches!(quote, b'"' | b'\'' | b'`')
            || quoted.len() < 2
            || quoted.as_bytes()[quoted.len() - 1] != quote
            || skip_quoted(quoted, 0) != quoted.len()
        {
            return None;
        }
        let interps =
            extract_string_interps(&quoted[1..quoted.len() - 1], prefix, quote, &self.ext);
        if interps.is_empty() {
            return Some(FlowKind::StaticLiteral);
        }
        Some(interps.into_iter().fold(FlowKind::StaticLiteral, |acc, p| {
            acc.combine(self.classify_inner(&p, scope, pos, var_depth, expr_depth + 1))
        }))
    }

    fn classify_collection_literal(
        &self,
        expr: &str,
        scope: usize,
        pos: (usize, usize),
        var_depth: usize,
        expr_depth: usize,
    ) -> Option<FlowKind> {
        let (open_idx, open_b, close_b) = if expr.starts_with("&[") {
            (1, b'[', b']')
        } else if expr.starts_with("vec![") {
            (4, b'[', b']')
        } else if expr.starts_with('[') {
            (0, b'[', b']')
        } else if expr.starts_with("[]string{") {
            (8, b'{', b'}')
        } else {
            return None;
        };
        if skip_balanced_byte(&expr[open_idx..], 0, open_b, close_b, &self.ext)
            != Some(expr.len() - open_idx)
        {
            return None;
        }
        let inner = &expr[open_idx + 1..expr.len() - 1];
        Some(
            split_top_level(inner, ',', &self.ext)
                .into_iter()
                .map(|(_, s)| s.trim())
                .filter(|s| !s.is_empty())
                .fold(FlowKind::StaticLiteral, |acc, item| {
                    acc.combine(self.classify_inner(item, scope, pos, var_depth, expr_depth + 1))
                }),
        )
    }
}

/// Slices `s` up to the first top-level delimiter byte outside quotes and brackets.
pub(crate) fn slice_until_delim<'a>(s: &'a str, delims: &[u8], ext: &str) -> &'a str {
    let bytes = s.as_bytes();
    let (mut depth, mut i) = (0i32, 0);
    while i < bytes.len() {
        if is_quote_start(bytes, i, ext) {
            i = skip_quoted(s, i);
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 && delims.contains(&bytes[i]) {
                    return s[..i].trim();
                }
                depth = (depth - 1).max(0);
            }
            x if depth == 0 && delims.contains(&x) => return s[..i].trim(),
            _ => {}
        }
        i += 1;
    }
    s.trim()
}

/// Extracts the inner slice of a balanced `{ ... }` block starting at index 0 of `s`.
pub(crate) fn extract_balanced_braces<'a>(s: &'a str, ext: &str) -> Option<&'a str> {
    let end = skip_balanced_byte(s, 0, b'{', b'}', ext)?;
    Some(&s[1..end - 1])
}

fn taint_source_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?x)
              (?:\breq(?:\?\.|\.)(?:query|body|params)(?:(?:\?\.|\.)[A-Za-z_]\w*)*)
              |(?:\brequest\.(?:args|form|json|values|GET|POST)(?:\.[A-Za-z_]\w*)*)
              |(?:\bctx(?:\?\.|\.)[A-Za-z_]\w*(?:(?:\?\.|\.)[A-Za-z_]\w*)*)
              |(?:\bevent(?:\?\.|\.)[A-Za-z_]\w*(?:(?:\?\.|\.)[A-Za-z_]\w*)*)
              |(?:\$_(?:GET|POST|REQUEST)\b)
              |(?:\bprocess\.argv\b)|(?:\bos\.Args\b)|(?:\br\.URL\b)|(?:\bsys\.argv\b)
              |(?:\binput\s*\()
            ",
        )
        .expect("taint source regex must be valid")
    })
}

fn static_env_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?x)
              \bprocess\.env\b|\bos\.environ\b|\bos\.getenv\s*\(
              |\bos\.(?:Getenv|LookupEnv)\s*\(|\benv::var(?:_os)?\s*\(
              |\b(?:option_)?env!\s*\(|\bSystem\.getenv\s*\(
              |(?:^|[^.\w>:])getenv\s*\(|\$_ENV\b|\bENV(?:\s*\[|\.fetch\s*\()
              |\bEnvironment\.GetEnvironmentVariable\s*\(
            ",
        )
        .expect("static env regex must be valid")
    })
}

fn detect_explicit_taint(unquoted: &str) -> Option<String> {
    for m in taint_source_regex().find_iter(unquoted) {
        let matched = m.as_str();
        let before = unquoted[..m.start()].trim_end();
        if matched.starts_with("input")
            && (before.ends_with('.') || before.ends_with("::") || before.ends_with("->"))
        {
            continue;
        }
        if matched.starts_with('$')
            && unquoted[..m.start()]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        return Some(if matched.starts_with("input") {
            "input()".to_string()
        } else {
            matched.to_string()
        });
    }
    None
}

fn is_static_env_expr(unquoted: &str) -> bool {
    static_env_regex().is_match(unquoted)
}

struct ScopeTracker {
    indent_based: bool,
    next_id: usize,
    stack: Vec<(usize, usize, bool)>,
    inline_scopes: Vec<(usize, usize, usize, usize)>,
    brace_depth: usize,
    line_indent: usize,
}

impl ScopeTracker {
    fn new(ext: &str) -> Self {
        Self {
            indent_based: matches!(ext, "py" | "rb"),
            next_id: 1,
            stack: vec![(0, 0, true)],
            inline_scopes: Vec::new(),
            brace_depth: 0,
            line_indent: 0,
        }
    }

    fn current(&self) -> usize {
        self.stack.last().map_or(0, |&(id, _, _)| id)
    }

    fn alloc(&mut self) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn push_multiline(&mut self) -> usize {
        let id = self.alloc();
        let (marker, entered) = if self.indent_based {
            (self.line_indent, true)
        } else {
            (self.brace_depth + 1, false)
        };
        self.stack.push((id, marker, entered));
        id
    }

    fn before_line(&mut self, line: &str) {
        if !self.indent_based {
            return;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        self.line_indent = line.len() - line.trim_start().len();
        while self.stack.len() > 1
            && self
                .stack
                .last()
                .is_some_and(|&(_, ind, _)| self.line_indent <= ind)
        {
            self.stack.pop();
        }
    }

    fn after_line(&mut self, line: &str, ext: &str) {
        if self.indent_based {
            return;
        }
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if is_quote_start(bytes, i, ext) {
                i = skip_quoted(line, i);
                continue;
            }
            match bytes[i] {
                b'{' => self.brace_depth += 1,
                b'}' => self.brace_depth = self.brace_depth.saturating_sub(1),
                _ => {}
            }
            i += 1;
        }
        for &mut (_, depth, ref mut entered) in self.stack.iter_mut().skip(1) {
            if !*entered && self.brace_depth >= depth {
                *entered = true;
            }
        }
        while self.stack.len() > 1
            && self
                .stack
                .last()
                .is_some_and(|&(_, depth, entered)| entered && self.brace_depth < depth)
        {
            self.stack.pop();
        }
    }
}

fn extract_assignments(
    stmt: &str,
    line: usize,
    stmt_col: usize,
    ext: &str,
    tracker: &mut ScopeTracker,
    out: &mut Vec<Assignment>,
    depth: usize,
) {
    if depth >= 8 {
        return;
    }
    let trimmed = stmt.trim_start_matches(|c: char| c.is_whitespace() || c == '}');
    let col = stmt_col + (stmt.len() - trimmed.len());
    let trimmed = trimmed.trim_end();
    if trimmed.is_empty() {
        return;
    }
    let first = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");

    if matches!(first, "if" | "elif" | "else" | "while" | "for") {
        if let Some((off, body)) = unwrap_control_body(trimmed, first, ext) {
            extract_assignments(body, line, col + off, ext, tracker, out, depth + 1);
        }
        return;
    }

    if is_function_header(trimmed, first) {
        if let Some((params, after)) = find_func_params_and_tail(trimmed, ext) {
            if let Some((off, body)) = unwrap_inline_body(&trimmed[after..], ext) {
                let child = tracker.alloc();
                let body_start = col + after + off;
                tracker
                    .inline_scopes
                    .push((line, body_start, body_start + body.len(), child));
                let saved = tracker.stack.clone();
                tracker.stack.push((child, usize::MAX, true));
                bind_param_names(&params, child, line, col, ext, out);
                for (sub_off, sub) in split_top_level(body, ';', ext) {
                    extract_assignments(
                        sub,
                        line,
                        body_start + sub_off,
                        ext,
                        tracker,
                        out,
                        depth + 1,
                    );
                }
                tracker.stack = saved;
            } else {
                let child = tracker.push_multiline();
                bind_param_names(&params, child, line, col, ext, out);
            }
        } else {
            tracker.push_multiline();
        }
        return;
    }

    if matches!(
        first,
        "return"
            | "throw"
            | "switch"
            | "case"
            | "match"
            | "assert"
            | "class"
            | "struct"
            | "enum"
            | "import"
            | "from"
    ) {
        return;
    }

    if trimmed.starts_with('{') {
        if let Some(end) = skip_balanced_byte(trimmed, 0, b'{', b'}', ext) {
            for (sub_off, sub) in split_top_level(&trimmed[1..end - 1], ';', ext) {
                extract_assignments(sub, line, col + 1 + sub_off, ext, tracker, out, depth + 1);
            }
            let tail = trimmed[end..].trim_start();
            if !tail.is_empty() {
                let tail_off = trimmed.len() - tail.len();
                extract_assignments(tail, line, col + tail_off, ext, tracker, out, depth + 1);
            }
            return;
        }
    }

    let Some((eq_idx, is_compound)) = find_top_level_assignment_eq(trimmed, ext) else {
        return;
    };
    let lhs_raw = trimmed[..eq_idx].trim();
    let rhs_raw = trimmed[eq_idx + 1..].trim();
    if lhs_raw.is_empty() {
        return;
    }
    let lhs = if is_compound {
        lhs_raw.trim_end_matches([':', '+', '.']).trim()
    } else {
        lhs_raw
    };
    let is_append = is_compound && !lhs_raw.ends_with(':');

    // Top-level arrow on RHS (e.g. `const f = (cmd) => { ... }`): bind LHS as Unknown
    // and bind arrow params in a child scope (restoring parent scope for inline bodies).
    if let Some((params, after_arrow)) = find_top_level_arrow(rhs_raw, ext) {
        let cur = tracker.current();
        record_lhs_binding(lhs, "", false, cur, line, col, ext, out);
        let rhs_off = eq_idx + 1 + (trimmed[eq_idx + 1..].len() - rhs_raw.len());
        let tail = &rhs_raw[after_arrow..];
        if let Some((off, body)) = unwrap_inline_body(tail, ext) {
            let child = tracker.alloc();
            let body_start = col + rhs_off + after_arrow + off;
            tracker
                .inline_scopes
                .push((line, body_start, body_start + body.len(), child));
            let saved = tracker.stack.clone();
            tracker.stack.push((child, usize::MAX, true));
            bind_param_names(&params, child, line, col + rhs_off, ext, out);
            for (sub_off, sub) in split_top_level(body, ';', ext) {
                extract_assignments(
                    sub,
                    line,
                    body_start + sub_off,
                    ext,
                    tracker,
                    out,
                    depth + 1,
                );
            }
            tracker.stack = saved;
        } else if tail.trim().is_empty() || tail.trim_start().starts_with('{') {
            let child = tracker.push_multiline();
            bind_param_names(&params, child, line, col + rhs_off, ext, out);
        } else {
            let child = tracker.alloc();
            let expr_start = col + rhs_off + after_arrow;
            tracker
                .inline_scopes
                .push((line, expr_start, col + rhs_off + rhs_raw.len(), child));
            bind_param_names(&params, child, line, col + rhs_off, ext, out);
        }
        return;
    }

    let cur = tracker.current();
    record_lhs_binding(lhs, rhs_raw, is_append, cur, line, col, ext, out);
}

#[allow(clippy::too_many_arguments)]
fn record_lhs_binding(
    lhs: &str,
    rhs_raw: &str,
    is_append: bool,
    scope: usize,
    line: usize,
    col: usize,
    ext: &str,
    out: &mut Vec<Assignment>,
) {
    let stripped = strip_decl_keywords(lhs);
    if stripped.starts_with('{') && stripped.ends_with('}') && !is_append {
        for (_, part) in split_top_level(&stripped[1..stripped.len() - 1], ',', ext) {
            let item = part.trim().trim_start_matches("...");
            let item = item.split('=').next().unwrap_or(item).trim();
            let bound = item.split_once(':').map_or(item, |(_, a)| a.trim());
            if is_var_ident(bound, ext) {
                out.push(Assignment {
                    scope,
                    line,
                    col,
                    name: bound.to_string(),
                    rhs: rhs_raw.to_string(),
                });
            }
        }
        return;
    }
    if let Some(name) = extract_lhs_ident(lhs, ext) {
        let rhs = if is_append && !rhs_raw.is_empty() {
            format!("{name} + {rhs_raw}")
        } else {
            rhs_raw.to_string()
        };
        out.push(Assignment {
            scope,
            line,
            col,
            name,
            rhs,
        });
    }
}

fn unwrap_control_body<'a>(s: &'a str, kw: &str, ext: &str) -> Option<(usize, &'a str)> {
    let after = &s[kw.len()..];
    let rest_off = kw.len() + (after.len() - after.trim_start().len());
    let rest = &s[rest_off..];
    if kw == "else" {
        return Some(match rest.strip_prefix(':') {
            Some(b) => (rest_off + 1, b),
            None => (rest_off, rest),
        });
    }
    if rest.starts_with('(') {
        let end = skip_balanced_byte(rest, 0, b'(', b')', ext)?;
        return Some((rest_off + end, &rest[end..]));
    }
    if ext == "py" {
        if let Some(colon) = find_top_level_byte(rest, b':', ext) {
            return Some((rest_off + colon + 1, &rest[colon + 1..]));
        }
    }
    let brace = find_top_level_byte(rest, b'{', ext)?;
    Some((rest_off + brace, &rest[brace..]))
}

fn is_function_header(trimmed: &str, first: &str) -> bool {
    matches!(first, "function" | "def" | "fn" | "func")
        || (matches!(
            first,
            "async" | "export" | "pub" | "public" | "private" | "protected" | "static"
        ) && [" function ", " def ", " fn ", " func ", "function("]
            .iter()
            .any(|kw| trimmed.contains(kw)))
}

fn find_func_params_and_tail(trimmed: &str, ext: &str) -> Option<(String, usize)> {
    let open = find_top_level_byte(trimmed, b'(', ext)?;
    let close_end = skip_balanced_byte(trimmed, open, b'(', b')', ext)?;
    let mut params = trimmed[open + 1..close_end - 1].to_string();
    let mut tail_pos = close_end;

    // Go receiver method: `func (s *Server) Run(cmd string)` -> also capture method params.
    if ext == "go" && trimmed[..open].trim() == "func" {
        if let Some(rel_open) = find_top_level_byte(&trimmed[close_end..], b'(', ext) {
            let open2 = close_end + rel_open;
            if let Some(close2) = skip_balanced_byte(trimmed, open2, b'(', b')', ext) {
                if !params.is_empty() {
                    params.push(',');
                }
                params.push_str(&trimmed[open2 + 1..close2 - 1]);
                tail_pos = close2;
            }
        }
    }
    Some((params, tail_pos))
}

fn find_top_level_arrow(s: &str, ext: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let (mut depth, mut i) = (0i32, 0);
    while i + 1 < bytes.len() {
        if is_quote_start(bytes, i, ext) {
            i = skip_quoted(s, i);
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'=' if depth == 0 && bytes[i + 1] == b'>' => {
                let prefix = s[..i].trim();
                let prefix = prefix
                    .strip_prefix("async ")
                    .map_or(prefix, str::trim_start);
                if prefix.starts_with('(')
                    && skip_balanced_byte(prefix, 0, b'(', b')', ext) == Some(prefix.len())
                {
                    return Some((prefix[1..prefix.len() - 1].to_string(), i + 2));
                }
                if is_var_ident(prefix, ext) {
                    return Some((prefix.to_string(), i + 2));
                }
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn unwrap_inline_body<'a>(tail: &'a str, ext: &str) -> Option<(usize, &'a str)> {
    if let Some(brace) = find_top_level_byte(tail, b'{', ext) {
        if let Some(end) = skip_balanced_byte(tail, brace, b'{', b'}', ext) {
            return Some((brace + 1, &tail[brace + 1..end - 1]));
        }
    }
    if ext == "py" {
        if let Some(colon) = find_top_level_byte(tail, b':', ext) {
            let body = &tail[colon + 1..];
            if !body.trim().is_empty() {
                return Some((colon + 1, body));
            }
        }
    }
    None
}

fn bind_param_names(
    params: &str,
    scope: usize,
    line: usize,
    col: usize,
    ext: &str,
    out: &mut Vec<Assignment>,
) {
    for (_, raw) in split_top_level(params, ',', ext) {
        let p = raw.trim().trim_start_matches(['*', '&', '.']);
        let p = p.split('=').next().unwrap_or(p).trim();
        let p = find_single_colon(p).map_or(p, |c| p[..c].trim());
        if p.starts_with('{') && p.ends_with('}') {
            record_lhs_binding(p, "", false, scope, line, col, ext, out);
            continue;
        }
        let tokens: Vec<&str> = strip_decl_keywords(p).split_whitespace().collect();
        let name = match tokens.as_slice() {
            [single] => *single,
            [first, ..] if ext == "go" => *first,
            [.., last] => *last,
            [] => continue,
        };
        if is_var_ident(name, ext) && !matches!(name, "self" | "cls" | "this") {
            out.push(Assignment {
                scope,
                line,
                col,
                name: name.to_string(),
                rhs: String::new(),
            });
        }
    }
}

fn find_top_level_assignment_eq(s: &str, ext: &str) -> Option<(usize, bool)> {
    let bytes = s.as_bytes();
    let (mut depth, mut i) = (0i32, 0);
    while i < bytes.len() {
        if is_quote_start(bytes, i, ext) {
            i = skip_quoted(s, i);
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'=' if depth == 0 => {
                let prev = i.checked_sub(1).map(|p| bytes[p]);
                let next = bytes.get(i + 1).copied();
                if matches!(next, Some(b'=' | b'>')) {
                    i += 2;
                    continue;
                }
                if matches!(prev, Some(b'=' | b'!' | b'<' | b'>')) {
                    i += 1;
                    continue;
                }
                if prev.is_some_and(|p| matches!(p, b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^'))
                {
                    return None;
                }
                return Some((i, matches!(prev, Some(b':' | b'+' | b'.'))));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_decl_keywords(mut lhs: &str) -> &str {
    loop {
        let rest = lhs.trim_start();
        let next = [
            "export ",
            "const ",
            "let ",
            "mut ",
            "var ",
            "final ",
            "readonly ",
            "local ",
        ]
        .iter()
        .find_map(|kw| rest.strip_prefix(kw));
        match next {
            Some(after) => lhs = after,
            None => return rest,
        }
    }
}

fn extract_lhs_ident(lhs: &str, ext: &str) -> Option<String> {
    let had_var = lhs.trim_start().starts_with("var ");
    let rest = strip_decl_keywords(lhs);
    let rest = find_single_colon(rest).map_or(rest, |c| rest[..c].trim());
    if rest.contains(['.', '[', ']', '(', ')', '{', '}']) {
        return None;
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let candidate = match tokens.as_slice() {
        [single] => *single,
        [first, _ty] if had_var && ext == "go" => *first,
        [_ty, name] if matches!(ext, "java" | "cs") => *name,
        _ => return None,
    };
    is_var_ident(candidate, ext).then(|| candidate.to_string())
}

fn find_single_colon(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    (0..b.len()).find(|&i| {
        b[i] == b':' && i.checked_sub(1).map(|p| b[p]) != Some(b':') && b.get(i + 1) != Some(&b':')
    })
}

fn is_var_ident(s: &str, ext: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || is_primitive_literal(trimmed) {
        return false;
    }
    let Some(ident) = (if ext == "php" {
        trimmed.strip_prefix('$').filter(|r| !r.is_empty())
    } else {
        Some(trimmed)
    }) else {
        return false;
    };
    let mut chars = ident.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_primitive_literal(s: &str) -> bool {
    if matches!(
        s,
        "true" | "false" | "True" | "False" | "null" | "None" | "nil" | "undefined"
    ) {
        return true;
    }
    let num = s.strip_prefix('-').unwrap_or(s);
    if let Some(hex) = num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
        return !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit() || c == '_');
    }
    let mut dot = false;
    !num.is_empty()
        && num.chars().any(|c| c.is_ascii_digit())
        && num.chars().all(|c| {
            if c == '.' && !dot {
                dot = true;
                true
            } else {
                c.is_ascii_digit() || c == '_'
            }
        })
}

fn is_rust_raw_string(expr: &str) -> bool {
    let Some(after_r) = expr.strip_prefix('r') else {
        return false;
    };
    let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
    let rest = &after_r[hashes..];
    let suffix = format!("\"{}", "#".repeat(hashes));
    rest.starts_with('"')
        && rest.len() > suffix.len()
        && rest.ends_with(&suffix)
        && !rest[1..rest.len() - suffix.len()].contains(&suffix)
}

fn split_string_prefix<'a>(expr: &'a str, ext: &str) -> Option<(&'a str, &'a str)> {
    if expr.starts_with(['"', '\'', '`']) {
        return Some(("", expr));
    }
    let pos = expr.find(['"', '\''])?;
    let prefix = &expr[..pos];
    let valid = match ext {
        "py" => {
            !prefix.is_empty()
                && prefix.len() <= 2
                && prefix
                    .chars()
                    .all(|c| matches!(c.to_ascii_lowercase(), 'f' | 'r' | 'b' | 'u'))
        }
        "cs" => matches!(prefix, "$" | "@" | "$@" | "@$"),
        "rs" => prefix == "b",
        _ => false,
    };
    valid.then_some((prefix, &expr[pos..]))
}

fn extract_string_interps(inner: &str, prefix: &str, quote: u8, ext: &str) -> Vec<String> {
    let mut out = Vec::new();
    if quote == b'`' {
        extract_delimited_interps(inner, "${", &mut out);
    } else if (ext == "py" && prefix.to_ascii_lowercase().contains('f'))
        || (ext == "cs" && prefix.contains('$'))
    {
        extract_brace_interps(inner, &mut out);
    } else if ext == "rb" && quote == b'"' {
        extract_delimited_interps(inner, "#{", &mut out);
    } else if ext == "php" && quote == b'"' {
        extract_php_interps(inner, &mut out);
    }
    out
}

fn extract_delimited_interps(mut rest: &str, open: &str, out: &mut Vec<String>) {
    while let Some(idx) = rest.find(open) {
        let after = &rest[idx + open.len()..];
        let mut depth = 1i32;
        let mut end = None;
        for (i, ch) in after.char_indices() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
        }
        if let Some(e) = end {
            out.push(after[..e].trim().to_string());
            rest = &after[e + 1..];
        } else {
            out.push(after.trim().to_string());
            break;
        }
    }
}

fn extract_brace_interps(inner: &str, out: &mut Vec<String>) {
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut depth = 1i32;
            i += 1;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'{' {
                    depth += 1;
                } else if bytes[i] == b'}' {
                    depth -= 1;
                }
                i += 1;
            }
            let end = if depth == 0 { i - 1 } else { i };
            let expr = inner[start..end].split(':').next().unwrap_or("").trim();
            if !expr.is_empty() {
                out.push(expr.to_string());
            }
        } else {
            i += 1;
        }
    }
}

fn extract_php_interps(inner: &str, out: &mut Vec<String>) {
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = skip_escaped(inner, i);
            continue;
        }
        if bytes[i] == b'{' && bytes.get(i + 1) == Some(&b'$') {
            if let Some(close) = inner[i + 1..].find('}') {
                out.push(inner[i + 1..i + 1 + close].trim().to_string());
                i += close + 2;
                continue;
            }
        }
        if bytes[i] == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i > start + 1 {
                if bytes.get(i) == Some(&b'[') {
                    if let Some(close) = inner[i..].find(']') {
                        i += close + 1;
                    }
                }
                out.push(inner[start..i].to_string());
            }
            continue;
        }
        i += 1;
    }
}

fn strip_outer_parens<'a>(mut s: &'a str, ext: &str) -> &'a str {
    while s.starts_with('(')
        && s.ends_with(')')
        && skip_balanced_byte(s, 0, b'(', b')', ext) == Some(s.len())
    {
        s = s[1..s.len() - 1].trim();
    }
    s
}

fn split_binary_operands<'a>(expr: &'a str, ext: &str) -> Option<Vec<&'a str>> {
    let bytes = expr.as_bytes();
    let (mut parts, mut depth, mut start, mut i) = (Vec::new(), 0i32, 0, 0);
    while i < bytes.len() {
        if is_quote_start(bytes, i, ext) {
            i = skip_quoted(expr, i);
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'+' if depth == 0 && bytes.get(i + 1) != Some(&b'+') => {
                parts.push(expr[start..i].trim());
                start = i + 1;
            }
            b'%' if depth == 0 && ext == "py" => {
                parts.push(expr[start..i].trim());
                start = i + 1;
            }
            b'.' if depth == 0 && ext == "php" => {
                parts.push(expr[start..i].trim());
                start = i + 1;
            }
            b'|' if depth == 0 && bytes.get(i + 1) == Some(&b'|') => {
                parts.push(expr[start..i].trim());
                i += 2;
                start = i;
                continue;
            }
            b'?' if depth == 0 && bytes.get(i + 1) == Some(&b'?') => {
                parts.push(expr[start..i].trim());
                i += 2;
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if parts.is_empty() {
        return None;
    }
    parts.push(expr[start..].trim());
    Some(parts)
}

fn mask_strings_to_interps(expr: &str, ext: &str) -> String {
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_quote_start(bytes, i, ext) {
            let quote = bytes[i];
            let end = skip_quoted(expr, i);
            let inner_end = if end > i + 1 && bytes[end - 1] == quote {
                end - 1
            } else {
                end
            };
            let prefix = expr
                .get(i.saturating_sub(2)..i)
                .unwrap_or("")
                .rsplit(|c: char| !c.is_ascii_alphabetic() && c != '$' && c != '@')
                .next()
                .unwrap_or("");
            out.push(' ');
            for part in extract_string_interps(&expr[i + 1..inner_end], prefix, quote, ext) {
                out.push_str(&part);
                out.push(' ');
            }
            i = end;
            continue;
        }
        let Some(ch) = expr[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn extract_referenced_idents<'a>(unquoted: &'a str, ext: &str) -> Vec<(&'a str, bool)> {
    let bytes = unquoted.as_bytes();
    let mut idents = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let is_php_var = ext == "php" && bytes[i] == b'$';
        if !(is_php_var || bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        if is_php_var {
            i += 1;
        }
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let token = &unquoted[start..i];
        let before = unquoted[..start].trim_end();
        let after = unquoted[i..].trim_start();
        let skip = before.ends_with('.')
            || before.ends_with("::")
            || before.ends_with("->")
            || after.starts_with('(');
        if !skip && is_var_ident(token, ext) {
            let is_env_root = matches!(
                token,
                "process"
                    | "os"
                    | "std"
                    | "env"
                    | "option_env"
                    | "System"
                    | "ENV"
                    | "Environment"
                    | "$_ENV"
            ) && after.starts_with(['.', ':', '[', '!']);
            idents.push((token, is_env_root));
        }
    }
    idents
}

fn extract_balanced_parens(
    lines: &[String],
    start_line: usize,
    open_col: usize,
    ext: &str,
) -> Option<(String, usize, usize)> {
    let first = lines.get(start_line)?;
    if !first.get(open_col..).is_some_and(|s| s.starts_with('(')) {
        return None;
    }
    let mut body = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (offset, line) in lines
        .iter()
        .skip(start_line)
        .take(MAX_CALL_LINES)
        .enumerate()
    {
        let slice_start = if offset == 0 { open_col } else { 0 };
        if offset > 0 {
            body.push('\n');
        }
        let slice = &line[slice_start..];
        let bytes = slice.as_bytes();
        for (rel, ch) in slice.char_indices() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
                body.push(ch);
                continue;
            }
            if is_quote_start(bytes, rel, ext) {
                quote = Some(ch);
                body.push(ch);
                continue;
            }
            if ch == '(' {
                depth += 1;
                if depth > 1 {
                    body.push(ch);
                }
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    return Some((body, start_line + offset, slice_start + rel + 1));
                }
                body.push(ch);
            } else {
                body.push(ch);
            }
        }
    }
    None
}

fn collect_positional_args(body: &str, ext: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (_, raw) in split_top_level(body, ',', ext) {
        let arg = raw.trim();
        if arg.is_empty() {
            continue;
        }
        if ext == "py" {
            if let Some((eq_idx, false)) = find_top_level_assignment_eq(arg, ext) {
                let key = arg[..eq_idx].trim();
                if is_var_ident(key, ext) {
                    if key == "args" {
                        out.push(arg[eq_idx + 1..].trim().to_string());
                    }
                    continue;
                }
            }
        }
        out.push(arg.to_string());
    }
    out
}

struct ChainInfo {
    has_arg_call: bool,
    terminated: bool,
    incomplete: bool,
}

fn collect_chained_arg_calls(
    lines: &[String],
    mut line_idx: usize,
    mut col: usize,
    ext: &str,
    out: &mut Vec<String>,
) -> ChainInfo {
    let mut info = ChainInfo {
        has_arg_call: false,
        terminated: false,
        incomplete: false,
    };
    let limit = (line_idx + MAX_CALL_LINES).min(lines.len());
    while let Some((dl, dc)) = next_non_ws(lines, line_idx, col, limit) {
        if !lines[dl][dc..].starts_with('.') {
            return info;
        }
        let Some((il, ic)) = next_non_ws(lines, dl, dc + 1, limit) else {
            info.incomplete = true;
            return info;
        };
        let rest = &lines[il][ic..];
        let id_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if id_len == 0 {
            return info;
        }
        let method = &rest[..id_len];
        let Some((pl, pc)) = next_non_ws(lines, il, ic + id_len, limit) else {
            info.incomplete = true;
            return info;
        };
        if !lines[pl][pc..].starts_with('(') {
            return info;
        }
        let Some((body, end_l, end_c)) = extract_balanced_parens(lines, pl, pc, ext) else {
            info.incomplete = true;
            return info;
        };
        if method == "arg" || method == "args" {
            info.has_arg_call = true;
            out.extend(collect_positional_args(&body, ext));
        } else if matches!(method, "output" | "status" | "spawn") {
            info.terminated = true;
        }
        line_idx = end_l;
        col = end_c;
    }
    if limit < lines.len()
        && next_non_ws(lines, line_idx, col, lines.len())
            .is_some_and(|(nl, nc)| lines[nl][nc..].starts_with('.'))
    {
        info.incomplete = true;
    }
    info
}

fn next_non_ws(
    lines: &[String],
    start_line: usize,
    start_col: usize,
    limit: usize,
) -> Option<(usize, usize)> {
    for (li, line) in lines.iter().enumerate().take(limit).skip(start_line) {
        let col = if li == start_line { start_col } else { 0 };
        for (rel, ch) in line[col..].char_indices() {
            if !ch.is_whitespace() {
                return Some((li, col + rel));
            }
        }
    }
    None
}

fn find_top_level_byte(s: &str, target: u8, ext: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let (mut depth, mut i) = (0i32, 0);
    while i < bytes.len() {
        if is_quote_start(bytes, i, ext) {
            i = skip_quoted(s, i);
            continue;
        }
        if bytes[i] == target && depth == 0 {
            return Some(i);
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_balanced_byte(s: &str, start: usize, open: u8, close: u8, ext: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&open) {
        return None;
    }
    let (mut depth, mut i) = (0i32, start);
    while i < bytes.len() {
        if is_quote_start(bytes, i, ext) {
            i = skip_quoted(s, i);
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

fn split_top_level<'a>(s: &'a str, sep: char, ext: &str) -> Vec<(usize, &'a str)> {
    let bytes = s.as_bytes();
    let sep_b = sep as u8;
    let (mut out, mut depth, mut start, mut i) = (Vec::new(), 0i32, 0, 0);
    while i < bytes.len() {
        if is_quote_start(bytes, i, ext) {
            i = skip_quoted(s, i);
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            x if x == sep_b && depth == 0 => {
                out.push((start, &s[start..i]));
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push((start, &s[start..]));
    out
}

fn is_quote_start(bytes: &[u8], idx: usize, ext: &str) -> bool {
    match bytes.get(idx).copied() {
        Some(b'"' | b'`') => true,
        Some(b'\'') => ext != "rs" || is_rust_char_lit_bytes(bytes, idx),
        _ => false,
    }
}

fn skip_quoted(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let Some(&q) = bytes.get(start) else {
        return start;
    };
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = skip_escaped(s, i);
            continue;
        }
        if bytes[i] == q {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_escaped(s: &str, backslash_idx: usize) -> usize {
    let after = backslash_idx + 1;
    match s.get(after..).and_then(|rest| rest.chars().next()) {
        Some(ch) => after + ch.len_utf8(),
        None => s.len(),
    }
}

fn is_rust_char_lit_bytes(bytes: &[u8], idx: usize) -> bool {
    match bytes.get(idx + 1) {
        Some(b'\\') => (idx + 2..bytes.len().min(idx + 13)).any(|j| bytes[j] == b'\''),
        Some(&b) => b != b'\n' && bytes.get(idx + 2) == Some(&b'\''),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_lines(src: &str) -> Vec<String> {
        src.lines().map(str::to_string).collect()
    }

    #[test]
    fn classifies_literals_env_taint_sources_and_unknown() {
        let lines = to_lines(
            "const a = 'static';\n\
             const b = process.env.CMD;\n\
             const c = req.query.cmd;\n\
             const d = unknownFn();\n",
        );
        let flow = FileFlow::from_lines(&lines, "ts");
        assert_eq!(flow.classify_expr("a", 4, 0), FlowKind::StaticLiteral);
        assert_eq!(flow.classify_expr("b", 4, 0), FlowKind::StaticEnv);
        assert_eq!(
            flow.classify_expr("c", 4, 0).taint_source(),
            Some("req.query.cmd")
        );
        assert_eq!(flow.classify_expr("d", 4, 0), FlowKind::Unknown);
        assert_eq!(
            flow.classify_expr("\"req.query.cmd\"", 4, 0),
            FlowKind::StaticLiteral
        );

        for (ext, expr, expected) in [
            ("ts", "req.body.name", "req.body.name"),
            ("ts", "req.params.id", "req.params.id"),
            ("py", "request.args.get('q')", "request.args.get"),
            ("py", "request.POST['x']", "request.POST"),
            ("ts", "ctx.params.id", "ctx.params.id"),
            ("ts", "event.body", "event.body"),
            ("php", "$_POST['cmd']", "$_POST"),
            ("js", "process.argv[2]", "process.argv"),
            ("go", "os.Args[1]", "os.Args"),
            ("go", "r.URL.Query().Get(\"q\")", "r.URL"),
            ("py", "sys.argv[1]", "sys.argv"),
            ("py", "input('cmd: ')", "input()"),
        ] {
            assert_eq!(
                FileFlow::from_lines(&[], ext)
                    .classify_expr(expr, 0, 0)
                    .taint_source(),
                Some(expected)
            );
        }
    }

    #[test]
    fn tracks_transitive_assignments_and_command_chains() {
        let chain = to_lines("const a = req.query.cmd;\nconst b = a;\nconst c = b;\nconst d = c;");
        let flow = FileFlow::from_lines(&chain, "js");
        assert!(flow.classify_expr("c", 4, 0).taint_source().is_some());
        assert_eq!(flow.classify_expr("d", 4, 0), FlowKind::Unknown);

        let rs_static = to_lines("Command::new(\"sh\").arg(\"-c\").args([\"echo\", \"hi\"]);");
        assert_eq!(
            FileFlow::from_lines(&rs_static, "rs").classify_command_sink(
                &rs_static,
                0,
                rs_static[0].find('(').unwrap(),
                true,
                true
            ),
            FlowKind::StaticLiteral
        );
        let rs_builder =
            to_lines("let mut c = Command::new(\"sh\").arg(req.query.x);\nc.status();");
        assert_eq!(
            FileFlow::from_lines(&rs_builder, "rs")
                .classify_command_sink(&rs_builder, 0, rs_builder[0].find('(').unwrap(), true, true)
                .taint_source(),
            Some("req.query.x")
        );
    }

    #[test]
    fn handles_branches_callbacks_multiline_else_go_receivers_and_nesting() {
        // Conditional literal fallback never masks an earlier tainted assignment.
        let py_branch = to_lines("cmd = request.args.get('c')\nif not cmd: cmd = 'echo ok'");
        assert_eq!(
            FileFlow::from_lines(&py_branch, "py")
                .classify_expr("cmd", 2, 0)
                .taint_source(),
            Some("request.args.get")
        );

        // Inline `.map(x => ...)` callback in RHS keeps taint and does not drop assignment.
        let cb = to_lines("let cmd = 'ok';\ncmd = req.body.args.map(x => x.trim()).join(' ');");
        assert!(FileFlow::from_lines(&cb, "js")
            .classify_expr("cmd", 2, 0)
            .taint_source()
            .is_some_and(|s| s.starts_with("req.body.args")));

        // Multi-line assignment (`cmd =\n ...`) shadows earlier literal as Unknown.
        let ml = to_lines("let cmd = 'ok';\ncmd =\n    req.query.cmd;");
        assert_eq!(
            FileFlow::from_lines(&ml, "js").classify_expr("cmd", 3, 0),
            FlowKind::Unknown
        );

        // Leading `}` before `else` still extracts reassignment.
        let else_brace = to_lines("let cmd = 'ok';\nif (a) {\n} else cmd = req.query.cmd;");
        assert_eq!(
            FileFlow::from_lines(&else_brace, "js")
                .classify_expr("cmd", 3, 0)
                .taint_source(),
            Some("req.query.cmd")
        );

        // Go receiver method binds method parameters, shadowing earlier methods.
        let go_recv = to_lines(
            "func (s *Server) A() { cmd := \"ls\" }\nfunc (s *Server) Run(cmd string) { }",
        );
        assert_eq!(
            FileFlow::from_lines(&go_recv, "go").classify_expr("cmd", 1, 34),
            FlowKind::Unknown
        );

        // StaticEnv does not mask tainted/unknown args; deep nesting stays safe.
        let env_mix = to_lines("const arg = req.query.arg;");
        let em = FileFlow::from_lines(&env_mix, "js");
        assert_eq!(
            em.classify_expr("buildCmd(process.env.BIN, arg)", 1, 0)
                .taint_source(),
            Some("req.query.arg")
        );
        assert_eq!(
            em.classify_expr("buildCmd(process.env.BIN, other)", 1, 0),
            FlowKind::Unknown
        );
        // Closed function/arrow scopes restore module scope 0 so local literals never shadow it.
        let after_fn = to_lines(
            "const cmd = req.query.cmd;\n\
             function helper() { const cmd = 'ok'; }\n\
             const f = () => { const cmd = 'ok'; };\n\
             function multi() {\n\
                 const cmd = 'ok';\n\
             }\n\
             run(cmd);\n",
        );
        assert_eq!(
            FileFlow::from_lines(&after_fn, "js")
                .classify_expr("cmd", 6, 4)
                .taint_source(),
            Some("req.query.cmd")
        );

        let after_py_fn = to_lines(
            "cmd = request.args.get('c')\n\
             def helper():\n\
                 cmd = 'ok'\n\
             run(cmd)\n",
        );
        assert_eq!(
            FileFlow::from_lines(&after_py_fn, "py")
                .classify_expr("cmd", 3, 4)
                .taint_source(),
            Some("request.args.get")
        );

        let allman = to_lines(
            "const cmd = 'ok';\n\
             function run(cmd)\n\
             {\n\
                 run(cmd);\n\
             }\n",
        );
        assert_eq!(
            FileFlow::from_lines(&allman, "js").classify_expr("cmd", 3, 8),
            FlowKind::Unknown
        );

        let inline_param = to_lines(
            "const cmd = 'ok';\n\
             function run(cmd) { call(cmd); }\n\
             const arrow = cmd => cmd.trim();\n\
             const outer = req.query.cmd;\n\
             const f = outer => outer.trim();\n\
             call(outer);\n",
        );
        let ip_flow = FileFlow::from_lines(&inline_param, "js");
        assert_eq!(ip_flow.classify_expr("cmd", 1, 25), FlowKind::Unknown);
        assert_eq!(
            ip_flow.classify_expr("outer", 5, 5).taint_source(),
            Some("req.query.cmd")
        );

        let deep = format!("{}{}", "[".repeat(2000), "]".repeat(2000));
        assert_eq!(em.classify_expr(&deep, 1, 0), FlowKind::Unknown);
    }
}
