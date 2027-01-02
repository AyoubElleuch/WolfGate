//! Shared read-only project file context (`WorkingTree` / `GitIndex`) for cross-file scanners.

use ignore::WalkBuilder;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::RwLock;

/// Maximum file size read through [`ProjectContext::read`] (2 MiB).
pub const MAX_PROJECT_READ_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum number of files indexed by [`ProjectContext::list_files`].
pub const MAX_PROJECT_FILES: usize = 20_000;
/// Maximum directory traversal depth in working-tree mode.
pub const MAX_PROJECT_WALK_DEPTH: usize = 32;

#[derive(Debug)]
enum Backend {
    WorkingTree {
        root: PathBuf,
    },
    GitIndex {
        repo_root: PathBuf,
        blobs: HashMap<String, String>,
    },
}

/// Thread-safe, bounded, read-only view of project files for cross-file scanner checks.
///
/// Built once per directory scan (`WorkingTree` for full and `--diff` scans, `GitIndex` for
/// `--staged` scans) and shared across scanner threads via `Arc<ProjectContext>`.
#[derive(Debug)]
pub struct ProjectContext {
    backend: Backend,
    files: Vec<String>,
    has_git_dir: bool,
    read_cache: RwLock<HashMap<String, Option<String>>>,
}

impl ProjectContext {
    /// Builds a working-tree context for a directory target.
    ///
    /// Returns `None` for single-file targets or unreadable directories.
    pub fn for_working_tree(target: &Path) -> Option<Self> {
        if !target.is_dir() {
            return None;
        }
        let root = fs::canonicalize(target).ok()?;
        let has_git_dir = root.join(".git").exists();

        let walker = WalkBuilder::new(&root)
            .hidden(false)
            .require_git(false)
            .max_depth(Some(MAX_PROJECT_WALK_DEPTH))
            .filter_entry(|entry| entry.depth() == 0 || entry.file_name() != ".git")
            .build();

        let mut files = Vec::new();
        for result in walker {
            let Ok(entry) = result else {
                continue;
            };
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&root) else {
                continue;
            };
            let rel_str = normalize_path_slashes(rel);
            if !rel_str.is_empty() {
                files.push(rel_str);
            }
        }
        files.sort();
        files.dedup();
        files.truncate(MAX_PROJECT_FILES);

        Some(Self {
            backend: Backend::WorkingTree { root },
            files,
            has_git_dir,
            read_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Builds a Git-index context for a directory target using `git ls-files -z -s`.
    ///
    /// Returns `None` for single-file targets, non-Git directories, or any Git failure.
    /// Never falls back to working-tree files.
    pub fn for_git_index(target: &Path) -> Option<Self> {
        if !target.is_dir() {
            return None;
        }
        let top_out = Command::new("git")
            .arg("-C")
            .arg(target)
            .args(["rev-parse", "--show-toplevel"])
            .output()
            .ok()?;
        if !top_out.status.success() {
            return None;
        }
        let repo_root_raw = String::from_utf8(top_out.stdout).ok()?;
        let repo_root = fs::canonicalize(repo_root_raw.trim()).ok()?;
        let canon_target = fs::canonicalize(target).ok()?;
        let target_rel = canon_target.strip_prefix(&repo_root).ok()?;
        let target_prefix = normalize_path_slashes(target_rel);

        let ls_out = Command::new("git")
            .arg("-C")
            .arg(&repo_root)
            .args(["ls-files", "-z", "-s"])
            .output()
            .ok()?;
        if !ls_out.status.success() {
            return None;
        }

        let mut blobs = HashMap::new();
        let mut files = Vec::new();
        for entry in ls_out.stdout.split(|&b| b == 0) {
            if entry.is_empty() {
                continue;
            }
            let Ok(entry_str) = std::str::from_utf8(entry) else {
                continue;
            };
            let Some((meta, git_path)) = entry_str.split_once('\t') else {
                continue;
            };
            let mut fields = meta.split_whitespace();
            let Some(mode) = fields.next() else {
                continue;
            };
            let Some(oid) = fields.next() else {
                continue;
            };
            let Some(stage) = fields.next() else {
                continue;
            };
            // Keep regular staged files only; skip symlinks (120000), submodules (160000),
            // and unmerged conflict stages.
            if (mode != "100644" && mode != "100755") || stage != "0" {
                continue;
            }

            let rel = if target_prefix.is_empty() {
                git_path.to_string()
            } else {
                let Some(stripped) = git_path
                    .strip_prefix(&target_prefix)
                    .and_then(|rest| rest.strip_prefix('/'))
                else {
                    continue;
                };
                stripped.to_string()
            };
            if rel.is_empty() {
                continue;
            }
            blobs.insert(rel.clone(), oid.to_string());
            files.push(rel);
        }

        files.sort();
        files.dedup();
        if files.len() > MAX_PROJECT_FILES {
            files.truncate(MAX_PROJECT_FILES);
            let allowed: std::collections::HashSet<&str> =
                files.iter().map(String::as_str).collect();
            blobs.retain(|k, _| allowed.contains(k.as_str()));
        }

        Some(Self {
            backend: Backend::GitIndex { repo_root, blobs },
            files,
            has_git_dir: false,
            read_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Returns the deterministic sorted list of normalized relative file paths under the target.
    pub fn list_files(&self) -> &[String] {
        &self.files
    }

    /// Returns `true` when scanning a working tree whose root contains `.git`.
    /// Always `false` in `GitIndex` mode.
    pub fn has_git_dir(&self) -> bool {
        self.has_git_dir
    }

    /// Returns `true` when backed by the Git index (`--staged`) rather than the working tree.
    pub fn is_git_index(&self) -> bool {
        matches!(self.backend, Backend::GitIndex { .. })
    }

    /// Reads a UTF-8 file relative to the project target (capped at 2 MiB).
    ///
    /// Rejects absolute paths, `..` traversal, escaping symlinks, binary blobs, and oversized files.
    pub fn read(&self, rel: &str) -> Option<String> {
        let normalized = sanitize_rel_path(rel)?;
        if let Ok(cache) = self.read_cache.read() {
            if let Some(cached) = cache.get(&normalized) {
                return cached.clone();
            }
        }

        let loaded = match &self.backend {
            Backend::WorkingTree { root } => read_working_tree_file(root, &normalized),
            Backend::GitIndex { repo_root, blobs } => {
                let oid = blobs.get(&normalized)?;
                read_git_index_blob(repo_root, oid)
            }
        };

        if let Ok(mut cache) = self.read_cache.write() {
            cache.insert(normalized, loaded.clone());
        }
        loaded
    }
}

fn normalize_path_slashes(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn sanitize_rel_path(rel: &str) -> Option<String> {
    if rel.is_empty() || rel.contains('\0') || rel.starts_with('/') || rel.starts_with('\\') {
        return None;
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }

    let mut parts = Vec::new();
    for part in rel.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn read_working_tree_file(root: &Path, normalized_rel: &str) -> Option<String> {
    let mut candidate = root.to_path_buf();
    for part in normalized_rel.split('/') {
        candidate.push(part);
    }
    let canon = fs::canonicalize(&candidate).ok()?;
    if !canon.starts_with(root) {
        return None;
    }
    let meta = fs::metadata(&canon).ok()?;
    if !meta.is_file() || meta.len() > MAX_PROJECT_READ_BYTES {
        return None;
    }

    let file = File::open(&canon).ok()?;
    let mut buf = Vec::with_capacity(meta.len().min(MAX_PROJECT_READ_BYTES) as usize);
    file.take(MAX_PROJECT_READ_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_PROJECT_READ_BYTES || buf.contains(&0) {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn read_git_index_blob(repo_root: &Path, oid: &str) -> Option<String> {
    let size_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["cat-file", "-s", oid])
        .output()
        .ok()?;
    if !size_out.status.success() {
        return None;
    }
    let size: u64 = String::from_utf8(size_out.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    if size > MAX_PROJECT_READ_BYTES {
        return None;
    }

    let blob_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["cat-file", "blob", oid])
        .output()
        .ok()?;
    if !blob_out.status.success()
        || blob_out.stdout.len() as u64 > MAX_PROJECT_READ_BYTES
        || blob_out.stdout.contains(&0)
    {
        return None;
    }
    String::from_utf8(blob_out.stdout).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rayon::prelude::*;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wolfgate_project_ctx_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn working_tree_non_git_lists_deterministically_enforces_cap_and_rejects_traversal() {
        let dir = unique_temp_dir("worktree");
        fs::create_dir_all(dir.join("sub")).expect("create sub");
        fs::write(dir.join("b.txt"), "hello b").expect("write b");
        fs::write(dir.join("sub/a.txt"), "hello a").expect("write a");
        fs::write(dir.join(".hidden"), "visible hidden").expect("write hidden");
        fs::write(
            dir.join("big.txt"),
            vec![b'x'; (MAX_PROJECT_READ_BYTES + 1) as usize],
        )
        .expect("write big");

        // Single-file target disables cross-file context.
        assert!(ProjectContext::for_working_tree(&dir.join("b.txt")).is_none());
        // Git index mode fails cleanly on a non-git directory.
        assert!(ProjectContext::for_git_index(&dir).is_none());

        let ctx = Arc::new(ProjectContext::for_working_tree(&dir).expect("working tree context"));
        assert!(!ctx.has_git_dir());
        assert!(!ctx.is_git_index());
        assert_eq!(
            ctx.list_files(),
            &[".hidden", "b.txt", "big.txt", "sub/a.txt"]
        );

        assert_eq!(ctx.read("sub/a.txt").as_deref(), Some("hello a"));
        assert_eq!(ctx.read("./b.txt").as_deref(), Some("hello b"));
        assert!(ctx.read("big.txt").is_none());
        assert!(ctx.read("../outside.txt").is_none());
        assert!(ctx.read("sub/../../outside.txt").is_none());
        assert!(ctx.read("/etc/passwd").is_none());
        assert!(ctx.read("C:\\Windows\\win.ini").is_none());

        // Thread-safe parallel reads return identical results.
        let results: Vec<Option<String>> = (0..16)
            .into_par_iter()
            .map(|i| {
                let c = Arc::clone(&ctx);
                if i % 2 == 0 {
                    c.read("sub/a.txt")
                } else {
                    c.read("b.txt")
                }
            })
            .collect();
        assert!(results.iter().enumerate().all(|(i, v)| {
            if i % 2 == 0 {
                v.as_deref() == Some("hello a")
            } else {
                v.as_deref() == Some("hello b")
            }
        }));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_index_reads_staged_blobs_without_worktree_fallback_and_has_git_dir_false() {
        let dir = unique_temp_dir("git_index");
        run_git(&dir, &["init", "-q"]);
        run_git(&dir, &["config", "user.email", "test@wolfgate.local"]);
        run_git(&dir, &["config", "user.name", "WolfGate Test"]);

        fs::write(dir.join("app.ts"), "const v = 'staged';\n").expect("write staged");
        run_git(&dir, &["add", "app.ts"]);
        // Mutate working tree and add untracked file after staging.
        fs::write(dir.join("app.ts"), "const v = 'worktree';\n").expect("mutate worktree");
        fs::write(dir.join("untracked.ts"), "const u = 1;\n").expect("write untracked");

        // Single-file target disables index context.
        assert!(ProjectContext::for_git_index(&dir.join("app.ts")).is_none());

        let wt = ProjectContext::for_working_tree(&dir).expect("working tree in git repo");
        assert!(wt.has_git_dir());
        assert_eq!(
            wt.read("app.ts").as_deref(),
            Some("const v = 'worktree';\n")
        );

        let idx = ProjectContext::for_git_index(&dir).expect("git index context");
        assert!(idx.is_git_index());
        assert!(!idx.has_git_dir());
        assert_eq!(idx.list_files(), &["app.ts"]);
        assert_eq!(idx.read("app.ts").as_deref(), Some("const v = 'staged';\n"));
        assert!(idx.read("untracked.ts").is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
