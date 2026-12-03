use crate::error::GitError;
use crate::worktree::run_git;
use saif_bot_core::{redact_sensitive_text, DiffAnnotationPayload};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Add,
    Del,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub header: String,
    pub old_start: u32,
    pub old_count: u32,
    pub new_start: u32,
    pub new_count: u32,
    pub lines: Vec<DiffLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFile {
    pub old_path: String,
    pub new_path: String,
    pub is_binary: bool,
    pub hunks: Vec<DiffHunk>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedDiff {
    pub files: Vec<DiffFile>,
}

/// Parse standard `git diff` unified diff output into structured files, hunks, and exact line coords.
pub fn parse_unified_diff(raw: &str) -> UnifiedDiff {
    let mut files: Vec<DiffFile> = Vec::new();
    let mut cur_file: Option<DiffFile> = None;
    let mut cur_hunk: Option<DiffHunk> = None;
    let mut old_cursor: u32 = 0;
    let mut new_cursor: u32 = 0;

    let flush_hunk = |file: &mut Option<DiffFile>, hunk: &mut Option<DiffHunk>| {
        if let (Some(f), Some(h)) = (file.as_mut(), hunk.take()) {
            f.hunks.push(h);
        }
    };
    let flush_file =
        |files: &mut Vec<DiffFile>, file: &mut Option<DiffFile>, hunk: &mut Option<DiffHunk>| {
            flush_hunk(file, hunk);
            if let Some(f) = file.take() {
                files.push(f);
            }
        };

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_file(&mut files, &mut cur_file, &mut cur_hunk);
            let (old_p, new_p) = parse_diff_git_paths(rest);
            cur_file = Some(DiffFile {
                old_path: old_p,
                new_path: new_p,
                is_binary: false,
                hunks: Vec::new(),
            });
            continue;
        }

        if let Some(file) = cur_file.as_mut() {
            if let Some(path) = line.strip_prefix("--- ") {
                if cur_hunk.is_none() {
                    file.old_path = clean_diff_path(path);
                    continue;
                }
            }
            if let Some(path) = line.strip_prefix("+++ ") {
                if cur_hunk.is_none() {
                    file.new_path = clean_diff_path(path);
                    continue;
                }
            }
            if line.starts_with("Binary files ") || line == "GIT binary patch" {
                file.is_binary = true;
                continue;
            }
        }

        if line.starts_with("@@ ") {
            if let Some((header, os, oc, ns, nc)) = parse_hunk_header(line) {
                flush_hunk(&mut cur_file, &mut cur_hunk);
                old_cursor = os;
                new_cursor = ns;
                cur_hunk = Some(DiffHunk {
                    header,
                    old_start: os,
                    old_count: oc,
                    new_start: ns,
                    new_count: nc,
                    lines: Vec::new(),
                });
                continue;
            }
        }

        if let Some(hunk) = cur_hunk.as_mut() {
            if line == r"\ No newline at end of file" {
                continue;
            }
            if let Some(rest) = line.strip_prefix('+') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Add,
                    old_line: None,
                    new_line: Some(new_cursor),
                    content: rest.to_string(),
                });
                new_cursor = new_cursor.saturating_add(1);
            } else if let Some(rest) = line.strip_prefix('-') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Del,
                    old_line: Some(old_cursor),
                    new_line: None,
                    content: rest.to_string(),
                });
                old_cursor = old_cursor.saturating_add(1);
            } else if let Some(rest) = line.strip_prefix(' ') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Context,
                    old_line: Some(old_cursor),
                    new_line: Some(new_cursor),
                    content: rest.to_string(),
                });
                old_cursor = old_cursor.saturating_add(1);
                new_cursor = new_cursor.saturating_add(1);
            }
        }
    }

    flush_file(&mut files, &mut cur_file, &mut cur_hunk);
    UnifiedDiff { files }
}

/// Run `git diff HEAD` inside `worktree_path` and parse it into `UnifiedDiff`.
pub fn collect_worktree_diff(worktree_path: &Path) -> Result<(String, UnifiedDiff), GitError> {
    let raw = run_git(worktree_path, &["diff", "HEAD"])?;
    let parsed = parse_unified_diff(&raw);
    Ok((raw, parsed))
}

/// Format line-anchored annotations into structured `<diff_review>` feedback for the next agent turn.
pub fn format_diff_review_prompt(
    thread_id: &str,
    branch: &str,
    annotations: &[DiffAnnotationPayload],
) -> String {
    let mut out = format!(
        "<diff_review thread_id=\"{}\" worktree_branch=\"{}\">\n",
        escape_xml_attr(thread_id),
        escape_xml_attr(branch),
    );
    for ann in annotations {
        let mut attrs = format!(
            "file=\"{}\" hunk=\"{}\"",
            escape_xml_attr(&ann.file_path),
            escape_xml_attr(&ann.hunk_header),
        );
        if let Some(old_l) = ann.old_line {
            attrs.push_str(&format!(" old_line=\"{old_l}\""));
        }
        if let Some(new_l) = ann.new_line {
            attrs.push_str(&format!(" new_line=\"{new_l}\""));
        }
        let safe_comment = escape_xml_text(&redact_sensitive_text(ann.comment.trim()));
        out.push_str(&format!("  <comment {attrs}>{safe_comment}</comment>\n"));
    }
    out.push_str("</diff_review>");
    out
}

fn parse_diff_git_paths(rest: &str) -> (String, String) {
    let mut parts = rest.split_whitespace();
    let a = parts.next().map(clean_diff_path).unwrap_or_default();
    let b = parts
        .next()
        .map(clean_diff_path)
        .unwrap_or_else(|| a.clone());
    (a, b)
}

fn clean_diff_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    trimmed
        .strip_prefix("a/")
        .or_else(|| trimmed.strip_prefix("b/"))
        .unwrap_or(trimmed)
        .to_string()
}

fn parse_hunk_header(line: &str) -> Option<(String, u32, u32, u32, u32)> {
    let rest = line.strip_prefix("@@ ")?;
    let end_idx = rest.find(" @@")?;
    let range_part = &rest[..end_idx];
    let header = format!("@@ {range_part} @@");
    let mut pieces = range_part.split_whitespace();
    let old_spec = pieces.next()?.strip_prefix('-')?;
    let new_spec = pieces.next()?.strip_prefix('+')?;
    let (os, oc) = parse_range(old_spec)?;
    let (ns, nc) = parse_range(new_spec)?;
    Some((header, os, oc, ns, nc))
}

fn parse_range(spec: &str) -> Option<(u32, u32)> {
    match spec.split_once(',') {
        Some((s, c)) => Some((s.parse::<u32>().ok()?, c.parse::<u32>().ok()?)),
        None => Some((spec.parse::<u32>().ok()?, 1)),
    }
}

fn escape_xml_attr(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_xml_text(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hunk_line_numbers_and_formats_redacted_review_xml() {
        let raw = "\
diff --git a/src/auth.rs b/src/auth.rs
index 1111111..2222222 100644
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -10,3 +10,4 @@ fn verify() {
 let ok = true;
-if token == expected {
+if constant_time_eq(token, expected) {
+    tracing::debug!(\"ok\");
 }
";
        let diff = parse_unified_diff(raw);
        assert_eq!(diff.files.len(), 1);
        assert_eq!(diff.files[0].new_path, "src/auth.rs");
        let hunk = &diff.files[0].hunks[0];
        assert_eq!(hunk.header, "@@ -10,3 +10,4 @@");
        assert_eq!(hunk.lines[0].old_line, Some(10));
        assert_eq!(hunk.lines[0].new_line, Some(10));
        assert_eq!(hunk.lines[1].kind, DiffLineKind::Del);
        assert_eq!(hunk.lines[1].old_line, Some(11));
        assert_eq!(hunk.lines[2].kind, DiffLineKind::Add);
        assert_eq!(hunk.lines[2].new_line, Some(11));
        assert_eq!(hunk.lines[3].new_line, Some(12));

        let xml = format_diff_review_prompt(
            "thr-1",
            "saif/auth-fix",
            &[DiffAnnotationPayload {
                file_path: "src/auth.rs".into(),
                hunk_header: hunk.header.clone(),
                old_line: None,
                new_line: Some(11),
                comment: "Remove Bearer sk-ant-secret1234567890 & check <bounds>".into(),
            }],
        );
        assert!(xml.contains("<diff_review thread_id=\"thr-1\" worktree_branch=\"saif/auth-fix\">"));
        assert!(xml.contains("new_line=\"11\""));
        assert!(!xml.contains("sk-ant-secret1234567890"));
        assert!(xml.contains("&lt;bounds&gt;"));
    }
}
