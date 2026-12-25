//! Multi-language dangerous code sink scanner.

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

const BUILTIN_CODE_RULES_YAML: &str = include_str!("../../rules/code.yml");

const SCANNABLE_EXTENSIONS: &[&str] = &[
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "py", "go", "rs", "java", "php", "rb", "cs",
];

#[derive(Debug, Deserialize)]
struct RawCodeRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    pattern: String,
}

struct CompiledCodeRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    regex: Regex,
}

/// Scans source files for command injection, unsafe evaluation/deserialization, XSS, and weak ciphers.
pub struct CodeScanner {
    rules: Vec<CompiledCodeRule>,
    py_subprocess_start_regex: Regex,
    py_shell_true_regex: Regex,
}

impl Default for CodeScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeScanner {
    /// Creates a code sink scanner loaded with the built-in YAML rule set.
    pub fn new() -> Self {
        let raw_rules: Vec<RawCodeRule> =
            serde_yaml::from_str(BUILTIN_CODE_RULES_YAML).expect("built-in code.yml must be valid");
        let rules = raw_rules
            .into_iter()
            .map(|raw| {
                let regex = Regex::new(&raw.pattern).expect("built-in code regex must be valid");
                CompiledCodeRule {
                    id: raw.id,
                    category: raw.category,
                    severity: raw.severity,
                    title: raw.title,
                    description: raw.description,
                    remediation: raw.remediation,
                    regex,
                }
            })
            .collect();
        let py_subprocess_start_regex =
            Regex::new(r"\bsubprocess\.(?:call|run|Popen|check_call|check_output)\s*\(")
                .expect("python subprocess regex must be valid");
        let py_shell_true_regex =
            Regex::new(r"\bshell\s*=\s*True\b").expect("python shell=True regex must be valid");
        Self {
            rules,
            py_subprocess_start_regex,
            py_shell_true_regex,
        }
    }
}

impl Scanner for CodeScanner {
    fn name(&self) -> &'static str {
        "code"
    }

    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding> {
        let file_str = path.to_string_lossy().replace('\\', "/");
        if !is_scannable_file(path, &file_str) {
            return Vec::new();
        }
        let Some(ext) = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
        else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        let mut in_block_comment = false;
        let mut previous_code_line = String::new();

        let code_lines: Vec<String> = content
            .lines()
            .map(|raw| strip_code_comments(raw, &ext, &mut in_block_comment))
            .collect();

        for (idx, code_line) in code_lines.iter().enumerate() {
            if code_line.trim().is_empty() {
                previous_code_line = code_line.clone();
                continue;
            }

            let mut matched_subprocess_on_line = false;
            for rule in &self.rules {
                for m in rule.regex.find_iter(code_line) {
                    if should_skip_match(
                        &rule.id,
                        &ext,
                        code_line,
                        &previous_code_line,
                        m.start(),
                        m.as_str(),
                    ) {
                        continue;
                    }
                    if rule.id == "CODE-001" && m.as_str().contains("subprocess.") {
                        matched_subprocess_on_line = true;
                    }
                    let (evidence, match_offset) = sanitize_code_match(&rule.id, m.as_str());
                    let column = m.start() + match_offset + 1;
                    let fingerprint_line = format!(
                        "{}{}{}",
                        &code_line[..m.start()],
                        evidence,
                        &code_line[m.end()..]
                    );
                    let snippet = format!("{}:{column}", fingerprint_line.trim());
                    let fingerprint = compute_fingerprint(&rule.id, &file_str, &snippet);
                    findings.push(Finding {
                        id: rule.id.clone(),
                        fingerprint,
                        category: rule.category.clone(),
                        severity: rule.severity,
                        title: rule.title.clone(),
                        description: rule.description.clone(),
                        remediation: rule.remediation.clone(),
                        evidence,
                        location: Location {
                            file: file_str.clone(),
                            line: Some(idx + 1),
                            column: Some(column),
                        },
                    });
                }
            }

            if ext == "py" && !matched_subprocess_on_line {
                for m in self.py_subprocess_start_regex.find_iter(code_line) {
                    if has_multiline_shell_true(
                        &code_lines[idx..],
                        m.end(),
                        &self.py_shell_true_regex,
                    ) {
                        if let Some(rule) = self.rules.iter().find(|r| r.id == "CODE-001") {
                            let evidence = m.as_str().to_string();
                            let column = m.start() + 1;
                            let snippet = format!("{}:{column}", code_line.trim());
                            let fingerprint = compute_fingerprint(&rule.id, &file_str, &snippet);
                            findings.push(Finding {
                                id: rule.id.clone(),
                                fingerprint,
                                category: rule.category.clone(),
                                severity: rule.severity,
                                title: rule.title.clone(),
                                description: rule.description.clone(),
                                remediation: rule.remediation.clone(),
                                evidence,
                                location: Location {
                                    file: file_str.clone(),
                                    line: Some(idx + 1),
                                    column: Some(column),
                                },
                            });
                        }
                    }
                }
            }
            previous_code_line = code_line.clone();
        }

        findings
    }
}

fn sanitize_code_match(rule_id: &str, matched: &str) -> (String, usize) {
    let trimmed = matched.trim();
    let trim_offset = matched.len() - matched.trim_start().len();
    if rule_id == "CODE-001" {
        let sink = trimmed.trim_start_matches(|c: char| !c.is_alphanumeric() && c != '_');
        let sink_offset = trim_offset + trimmed.len() - sink.len();
        let evidence = match sink.find('(') {
            Some(paren) => sink[..=paren].to_string(),
            None => sink.to_string(),
        };
        return (evidence, sink_offset);
    }
    if rule_id == "CODE-002" {
        let candidate = trimmed.trim_start_matches(|c: char| !c.is_alphanumeric() && c != '_');
        let candidate_offset = trim_offset + trimmed.len() - candidate.len();
        if candidate
            .to_ascii_lowercase()
            .strip_prefix("exec")
            .is_some_and(|rest| rest.trim_start().starts_with('('))
        {
            let evidence = match candidate.find('(') {
                Some(paren) => candidate[..=paren].to_string(),
                None => candidate.to_string(),
            };
            return (evidence, candidate_offset);
        }
    }
    if rule_id == "CODE-004" {
        let token = trimmed.trim_start_matches(|c: char| !c.is_alphanumeric() && c != '_');
        let token_offset = trim_offset + trimmed.len() - token.len();
        let evidence = token
            .trim_end_matches(|c: char| !c.is_alphanumeric() && c != '_')
            .to_string();
        return (evidence, token_offset);
    }
    (trimmed.to_string(), trim_offset)
}

fn should_skip_match(
    rule_id: &str,
    ext: &str,
    code_line: &str,
    previous_code_line: &str,
    match_start: usize,
    matched: &str,
) -> bool {
    match rule_id {
        "CODE-001" => {
            let sink = matched.trim_start_matches(|c: char| !c.is_alphanumeric() && c != '_');
            let sink_offset = matched.len() - sink.len();
            let is_exec_call = sink
                .strip_prefix("exec")
                .is_some_and(|rest| rest.trim_start().starts_with('('));
            if !is_exec_call {
                return false;
            }
            if ext == "py" {
                return true;
            }
            let exec_start = match_start + sink_offset;
            let before = code_line[..exec_start].trim_end();
            before.ends_with('.') || before.ends_with("->") || before.ends_with("::")
        }
        "CODE-002" => {
            let sink = matched.trim_start_matches(|c: char| !c.is_alphanumeric() && c != '_');
            let sink_offset = matched.len() - sink.len();
            let candidate = sink.to_ascii_lowercase();
            let is_exec_call = candidate
                .strip_prefix("exec")
                .is_some_and(|rest| rest.trim_start().starts_with('('));
            if is_exec_call {
                if ext != "py" {
                    return true;
                }
                let exec_start = match_start + sink_offset;
                let before = code_line[..exec_start].trim_end();
                if before.ends_with('.') || before.ends_with("->") || before.ends_with("::") {
                    return true;
                }
            }
            let is_eval_call = candidate
                .strip_prefix("eval")
                .is_some_and(|rest| rest.trim_start().starts_with('('));
            if is_eval_call {
                let before = code_line[..match_start].trim_end();
                if before.trim_end_matches('$').ends_with('.') {
                    return true;
                }
            }
            if candidate.starts_with("yaml.load") {
                return ext != "py" || code_line.to_ascii_lowercase().contains("safeloader");
            }
            false
        }
        "CODE-003" => {
            let lower_match = matched.to_ascii_lowercase();
            let is_html_assignment =
                lower_match.contains(".innerhtml") || lower_match.contains(".outerhtml");
            if is_html_assignment && is_plain_string_assignment(&code_line[match_start..]) {
                return true;
            }
            has_dompurify_sanitize(code_line) || has_dompurify_sanitize(previous_code_line)
        }
        _ => false,
    }
}

/// Looks ahead up to 6 lines from a Python `subprocess.*(` call to see if `shell=True`
/// appears before the matching `)`. Only checks continuation lines (`offset > 0`) because
/// single-line `shell=True` calls are already matched by the `CODE-001` regex rule.
fn has_multiline_shell_true(window: &[String], start_col: usize, shell_true_regex: &Regex) -> bool {
    let mut depth: i32 = 1;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (offset, line) in window.iter().take(6).enumerate() {
        let slice = if offset == 0 {
            &line[start_col..]
        } else {
            line.as_str()
        };
        let mut call_part = String::new();
        for ch in slice.chars() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
                call_part.push(ch);
                continue;
            }
            match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    call_part.push(ch);
                }
                '(' => {
                    depth += 1;
                    call_part.push(ch);
                }
                ')' => {
                    depth -= 1;
                    if depth <= 0 {
                        break;
                    }
                    call_part.push(ch);
                }
                _ => call_part.push(ch),
            }
        }
        if offset > 0 && shell_true_regex.is_match(&call_part) {
            return true;
        }
        if depth <= 0 {
            return false;
        }
    }
    false
}

fn has_dompurify_sanitize(line: &str) -> bool {
    let compact: String = line
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    compact.contains("dompurify.sanitize(")
}

fn is_plain_string_assignment(code: &str) -> bool {
    let Some(eq) = code.find('=') else {
        return false;
    };
    let value = code[eq + 1..].trim().trim_end_matches(';').trim();
    let Some(quote) = value.chars().next() else {
        return false;
    };
    if !matches!(quote, '\'' | '"' | '`') {
        return false;
    }
    if value.len() < 2 || !value.ends_with(quote) {
        return false;
    }
    let inner = &value[quote.len_utf8()..value.len() - quote.len_utf8()];
    if inner.contains('\\') {
        return false;
    }
    if quote == '`' && inner.contains("${") {
        return false;
    }
    !inner.contains(quote)
}

fn strip_code_comments(line: &str, ext: &str, in_block_comment: &mut bool) -> String {
    let slash_comments = !matches!(ext, "py" | "rb");
    let hash_comments = matches!(ext, "py" | "rb" | "php");
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut quote: Option<char> = None;
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if *in_block_comment {
            if ch == '*' && chars.get(i + 1) == Some(&'/') {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(open_quote) = quote {
            out.push(ch);
            i += 1;
            if ch == '\\' {
                if let Some(&next) = chars.get(i) {
                    out.push(next);
                    i += 1;
                }
            } else if ch == open_quote {
                quote = None;
            }
            continue;
        }
        if slash_comments && ch == '/' && chars.get(i + 1) == Some(&'*') {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if slash_comments && ch == '/' && chars.get(i + 1) == Some(&'/') {
            break;
        }
        if hash_comments && ch == '#' {
            if ext == "php" && chars.get(i + 1) == Some(&'[') {
                out.push(ch);
                i += 1;
                continue;
            }
            break;
        }
        if ch == '"'
            || ch == '`'
            || (ch == '\'' && (ext != "rs" || is_rust_char_literal(&chars, i)))
        {
            quote = Some(ch);
        }
        out.push(ch);
        i += 1;
    }

    out
}

fn is_rust_char_literal(chars: &[char], quote_idx: usize) -> bool {
    match chars.get(quote_idx + 1) {
        Some('\\') => {
            let mut i = quote_idx + 2;
            while i < chars.len() && i <= quote_idx + 12 {
                if chars[i] == '\'' {
                    return true;
                }
                i += 1;
            }
            false
        }
        Some(&ch) => ch != '\n' && chars.get(quote_idx + 2) == Some(&'\''),
        None => false,
    }
}

fn is_scannable_file(path: &Path, normalized_path: &str) -> bool {
    if normalized_path.starts_with("rules/") || normalized_path.contains("/rules/") {
        return false;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    SCANNABLE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_code_sinks_and_skips_safe_or_commented_cases() {
        let scanner = CodeScanner::new();
        let js = concat!(
            "child_process.exec(userInput);\n",  // wolfgate:ignore CODE-001
            "eval(userInput);\n",                // wolfgate:ignore CODE-002
            "el.innerHTML = userInput;\n",       // wolfgate:ignore CODE-003
            "el.innerHTML = `hello ${name}`;\n", // wolfgate:ignore CODE-003
            "const cipher = crypto.createCipher(\"aes-128-cbc\", key);\n", // wolfgate:ignore CODE-004
            "crypto.createCipheriv('aes-128-ecb', key, null);\n", // wolfgate:ignore CODE-004
            "Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n",    // wolfgate:ignore CODE-004
            "Cipher.getInstance(\"DES/CBC/PKCS5Padding\");\n",    // wolfgate:ignore CODE-004
            "Cipher.getInstance(\"DESede/CBC/PKCS5Padding\");\n", // wolfgate:ignore CODE-004
            "crypto.createCipheriv('des-cbc', key, iv);\n",       // wolfgate:ignore CODE-004
            "CryptoJS.DES.encrypt(message, key);\n",              // wolfgate:ignore CODE-004
            "Cipher.getInstance(\"des/cbc/pkcs5padding\");\n",    // wolfgate:ignore CODE-004
            "const mode = \"RC4\";\n",                            // wolfgate:ignore CODE-004
            "const legacy = \"DES\";\n",                          // wolfgate:ignore CODE-004
            "// eval(commented);\n",                              // wolfgate:ignore CODE-002
            "const x = model.eval(input);\n",
            "const clean = DOMPurify.sanitize(input); el.innerHTML = clean;\n",
            "yaml.load(data, Loader=SafeLoader);\n",
        );
        let findings = scanner.scan_file(Path::new("src/client.ts"), js);
        let count = |id: &str| findings.iter().filter(|f| f.id == id).count();
        assert_eq!(count("CODE-001"), 1);
        assert_eq!(count("CODE-002"), 1);
        assert_eq!(count("CODE-003"), 2);
        assert_eq!(count("CODE-004"), 10);
        assert!(findings
            .iter()
            .filter(|f| f.id == "CODE-003" || f.id == "CODE-004")
            .all(|f| f.severity == Severity::Medium));

        let py = concat!(
            "os.system(user_input)\n", // wolfgate:ignore CODE-001
            "exec(user_code)\n",       // wolfgate:ignore CODE-001
            "if ok:exec(user_code)\n", // wolfgate:ignore CODE-001
            "# eval(commented)\n",     // wolfgate:ignore CODE-002
            "yaml.load(data)\n",       // wolfgate:ignore CODE-002
            "pickle.loads(payload)\n", // wolfgate:ignore CODE-002
        );
        let py_findings = scanner.scan_file(Path::new("app/worker.py"), py);
        assert_eq!(py_findings.iter().filter(|f| f.id == "CODE-001").count(), 1);
        assert_eq!(py_findings.iter().filter(|f| f.id == "CODE-002").count(), 4);

        let fake_token = format!("{}{}", "ghp_", "1234567890abcdef1234567890abcdef1234");
        let sink = "subprocess.run(";
        let subprocess_fixture = format!(
            "{sink}\"curl -H 'Authorization: Bearer {fake_token}'\", shell=True)\n{sink}build_cmd(), shell=True)\n"
        );
        let subprocess_findings = scanner.scan_file(Path::new("app/run.py"), &subprocess_fixture);
        let code1: Vec<_> = subprocess_findings
            .iter()
            .filter(|f| f.id == "CODE-001")
            .collect();
        assert_eq!(code1.len(), 2);
        assert!(code1.iter().all(|f| f.evidence == "subprocess.run("));
        assert!(!code1[0].evidence.contains(&fake_token));

        let java = "new java.io.ObjectInputStream(stream);\n"; // wolfgate:ignore CODE-002
        let java_findings = scanner.scan_file(Path::new("Reader.java"), java);
        assert_eq!(
            java_findings.iter().filter(|f| f.id == "CODE-002").count(),
            1
        );

        let leading = "if (exec(cmd)) {}\n;exec(cmd);\n"; // wolfgate:ignore CODE-001
        let leading_findings = scanner.scan_file(Path::new("src/run.js"), leading);
        let leading_code1: Vec<_> = leading_findings
            .iter()
            .filter(|f| f.id == "CODE-001")
            .collect();
        assert_eq!(leading_code1.len(), 2);
        assert!(leading_code1.iter().all(|f| f.evidence == "exec(")); // wolfgate:ignore CODE-001
        assert_eq!(leading_code1[0].location.column, Some(5));
        assert_eq!(leading_code1[1].location.column, Some(2));

        let py_leading = ";exec(user_code)\n"; // wolfgate:ignore CODE-001 CODE-002
        let py_leading_findings = scanner.scan_file(Path::new("app/runner.py"), py_leading);
        let leading_code2: Vec<_> = py_leading_findings
            .iter()
            .filter(|f| f.id == "CODE-002")
            .collect();
        assert_eq!(leading_code2.len(), 1);
        assert_eq!(leading_code2[0].evidence, "exec("); // wolfgate:ignore CODE-001
        assert_eq!(leading_code2[0].location.column, Some(2));

        let fake_secret = format!("{}{}", "SECRET", "TOKEN123");
        let cipher_name = ["D", "ES"].concat();
        let quoted =
            format!("const key = \"Authorization: Bearer {fake_secret} {cipher_name}\";\n");
        let quoted_findings = scanner.scan_file(Path::new("src/client.ts"), &quoted);
        let quoted_code4: Vec<_> = quoted_findings
            .iter()
            .filter(|f| f.id == "CODE-004")
            .collect();
        assert_eq!(quoted_code4.len(), 1);
        assert_eq!(quoted_code4[0].evidence, "DES"); // wolfgate:ignore CODE-004
        assert!(!quoted_code4[0].evidence.contains(&fake_secret));

        let cases = [
            ("main.go", "exec.Command(\"sh\", \"-c\", cmd)\n"), // wolfgate:ignore CODE-001
            ("main.rs", "Command::new(\"sh\").arg(cmd);\n"),    // wolfgate:ignore CODE-001
            ("Main.java", "Runtime.getRuntime().exec(cmd);\n"), // wolfgate:ignore CODE-001
            ("index.php", "shell_exec($cmd);\n"),               // wolfgate:ignore CODE-001
            ("attr.php", "#[Attr] shell_exec($cmd);\n"),        // wolfgate:ignore CODE-001
            ("worker.rb", "system(cmd)\n"),                     // wolfgate:ignore CODE-001
            ("Program.cs", "Process.Start(fileName);\n"),       // wolfgate:ignore CODE-001
        ];
        for (file, content) in cases {
            let case_findings = scanner.scan_file(Path::new(file), content);
            assert!(
                case_findings.iter().any(|f| f.id == "CODE-001"),
                "expected CODE-001 in {file}"
            );
        }

        assert!(scanner
            .scan_file(Path::new("rules/example.js"), js)
            .is_empty());
    }

    #[test]
    fn skips_spawn_identifiers_and_static_html_literals() {
        let scanner = CodeScanner::new();
        let rust = concat!("std::thread::spawn(|| {});\n", "tokio::spawn(async {});\n",);
        assert!(scanner.scan_file(Path::new("src/lib.rs"), rust).is_empty());

        let rust_comment = "let s: &'static str = \"x\"; // eval(user_input)\n"; // wolfgate:ignore CODE-002
        assert!(scanner
            .scan_file(Path::new("src/lib.rs"), rust_comment)
            .is_empty());

        let js = concat!(
            "const file_des = 1;\n",
            "const ecb_mode = 1;\n",
            "const rc4_value = 1;\n",
            "const des_key = 1;\n",
            "const des = 1;\n",
            "const m = pattern.exec(input);\n",
            "db.exec(query);\n",
            "$pdo->exec($sql);\n",
            "Foo::exec($x);\n",
            "$pdo -> exec($sql);\n",
            "Foo :: exec($x);\n",
            "model.EVAL(input);\n",
            "$pdo->EXEC($sql);\n",
            "el.innerHTML = '';\n",         // wolfgate:ignore CODE-003
            "el.innerHTML = \"static\";\n", // wolfgate:ignore CODE-003
            "el.innerHTML = `static`;\n",   // wolfgate:ignore CODE-003
        );
        assert!(scanner.scan_file(Path::new("src/client.ts"), js).is_empty());

        let py_method = "db.exec(query)\n";
        assert!(scanner
            .scan_file(Path::new("app/db.py"), py_method)
            .is_empty());

        let dompurify_import = concat!(
            "import DOMPurify from 'dompurify';\n",
            "el.innerHTML = userInput;\n", // wolfgate:ignore CODE-003
        );
        let import_findings = scanner.scan_file(Path::new("src/legacy.ts"), dompurify_import);
        assert_eq!(
            import_findings
                .iter()
                .filter(|f| f.id == "CODE-003")
                .count(),
            1
        );

        let py_multiline_vuln =
            "if ok(): subprocess.Popen(\n    \"echo :)\",\n    shell=True,\n)\n"; // wolfgate:ignore CODE-001
        assert_eq!(
            scanner
                .scan_file(Path::new("app/run.py"), py_multiline_vuln)
                .iter()
                .filter(|f| f.id == "CODE-001")
                .count(),
            1
        );

        let py_multiline_second =
            "subprocess.run(a); subprocess.Popen(\n    cmd,\n    shell=True,\n)\n"; // wolfgate:ignore CODE-001
        assert_eq!(
            scanner
                .scan_file(Path::new("app/run2.py"), py_multiline_second)
                .iter()
                .filter(|f| f.id == "CODE-001")
                .count(),
            1
        );

        let py_multiline_safe =
            "subprocess.run(\n    cmd\n); other(shell=True)\nwrap(subprocess.run(cmd),\n    shell=True)\n"; // wolfgate:ignore CODE-001
        assert!(scanner
            .scan_file(Path::new("app/safe.py"), py_multiline_safe)
            .is_empty());
    }
}
