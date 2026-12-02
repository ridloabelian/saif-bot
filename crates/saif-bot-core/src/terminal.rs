use serde::{Deserialize, Serialize};

const MAX_PENDING_ESCAPE: usize = 512;

/// Pure-Rust VT100/CSI terminal screen grid shared between the PTY multiplexer and WASM PWA.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalScreenBuffer {
    pub cols: u16,
    pub rows: u16,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cells: Vec<Vec<char>>,
    #[serde(default, skip_serializing)]
    wrap_pending: bool,
    #[serde(default, skip_serializing)]
    pending: String,
    #[serde(default, skip_serializing)]
    saved_cursor: (u16, u16),
}

impl Default for TerminalScreenBuffer {
    fn default() -> Self {
        Self::new(80, 24)
    }
}

impl TerminalScreenBuffer {
    pub fn new(cols: u16, rows: u16) -> Self {
        let c = cols.max(1);
        let r = rows.max(1);
        Self {
            cols: c,
            rows: r,
            cursor_col: 0,
            cursor_row: 0,
            cells: vec![vec![' '; usize::from(c)]; usize::from(r)],
            wrap_pending: false,
            pending: String::new(),
            saved_cursor: (0, 0),
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let c = cols.max(1);
        let r = rows.max(1);
        let mut next = vec![vec![' '; usize::from(c)]; usize::from(r)];
        let copy_rows = usize::from(self.rows.min(r));
        let copy_cols = usize::from(self.cols.min(c));
        for row in 0..copy_rows {
            next[row][..copy_cols].copy_from_slice(&self.cells[row][..copy_cols]);
        }
        self.cols = c;
        self.rows = r;
        self.cells = next;
        self.cursor_col = self.cursor_col.min(c - 1);
        self.cursor_row = self.cursor_row.min(r - 1);
        self.wrap_pending = false;
    }

    /// Feed raw PTY output chunks (may contain split ANSI/CSI/OSC escape sequences).
    pub fn feed_text(&mut self, chunk: &str) {
        let mut combined = String::new();
        if !self.pending.is_empty() {
            combined.push_str(&self.pending);
            self.pending.clear();
        }
        combined.push_str(chunk);

        let bytes = combined.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == 0x1b {
                if i + 1 >= bytes.len() {
                    self.stash_pending(&combined[i..]);
                    return;
                }
                match bytes[i + 1] {
                    b'[' => {
                        if let Some((end, params, cmd)) = parse_csi(&combined[i + 2..]) {
                            self.apply_csi(params, cmd);
                            i += 2 + end;
                            continue;
                        }
                        self.stash_pending(&combined[i..]);
                        return;
                    }
                    b']' | b'P' => {
                        if let Some(end) = find_string_terminator(&combined[i + 2..]) {
                            i += 2 + end;
                            continue;
                        }
                        self.stash_pending(&combined[i..]);
                        return;
                    }
                    b'(' | b')' => {
                        if i + 2 >= bytes.len() {
                            self.stash_pending(&combined[i..]);
                            return;
                        }
                        i += 3;
                        continue;
                    }
                    b'7' => {
                        self.saved_cursor = (self.cursor_col, self.cursor_row);
                        i += 2;
                        continue;
                    }
                    b'8' => {
                        self.cursor_col = self.saved_cursor.0.min(self.cols - 1);
                        self.cursor_row = self.saved_cursor.1.min(self.rows - 1);
                        self.wrap_pending = false;
                        i += 2;
                        continue;
                    }
                    _ => {
                        i += 2;
                        continue;
                    }
                }
            }

            let ch = match combined[i..].chars().next() {
                Some(c) => c,
                None => break,
            };
            i += ch.len_utf8();
            self.put_char(ch);
        }
    }

    pub fn render_lines(&self) -> Vec<String> {
        self.cells
            .iter()
            .map(|row| row.iter().collect::<String>().trim_end().to_string())
            .collect()
    }

    fn stash_pending(&mut self, tail: &str) {
        if tail.len() <= MAX_PENDING_ESCAPE {
            self.pending.push_str(tail);
        }
    }

    fn put_char(&mut self, ch: char) {
        match ch {
            '\r' => {
                self.cursor_col = 0;
                self.wrap_pending = false;
            }
            '\n' => {
                self.line_feed();
            }
            '\x08' => {
                self.wrap_pending = false;
                self.cursor_col = self.cursor_col.saturating_sub(1);
            }
            '\t' => {
                self.wrap_pending = false;
                let next_tab = ((self.cursor_col / 8) + 1) * 8;
                self.cursor_col = next_tab.min(self.cols - 1);
            }
            c if c.is_control() => {}
            c => {
                if self.wrap_pending {
                    self.cursor_col = 0;
                    self.line_feed();
                }
                let r = usize::from(self.cursor_row);
                let col = usize::from(self.cursor_col);
                self.cells[r][col] = c;
                if self.cursor_col + 1 >= self.cols {
                    self.wrap_pending = true;
                } else {
                    self.cursor_col += 1;
                }
            }
        }
    }

    fn line_feed(&mut self) {
        self.wrap_pending = false;
        if self.cursor_row + 1 >= self.rows {
            self.cells.remove(0);
            self.cells.push(vec![' '; usize::from(self.cols)]);
        } else {
            self.cursor_row += 1;
        }
    }

    fn apply_csi(&mut self, params: &str, cmd: char) {
        let clean = params.trim_start_matches('?');
        let nums: Vec<u16> = if clean.is_empty() {
            Vec::new()
        } else {
            clean
                .split(';')
                .map(|p| p.parse::<u16>().unwrap_or(0))
                .collect()
        };
        let p1 = nums.first().copied().unwrap_or(0);
        let p2 = nums.get(1).copied().unwrap_or(0);

        match cmd {
            'H' | 'f' => {
                let r = p1.max(1).saturating_sub(1).min(self.rows - 1);
                let c = p2.max(1).saturating_sub(1).min(self.cols - 1);
                self.cursor_row = r;
                self.cursor_col = c;
                self.wrap_pending = false;
            }
            'A' => {
                self.cursor_row = self.cursor_row.saturating_sub(p1.max(1));
                self.wrap_pending = false;
            }
            'B' => {
                self.cursor_row = (self.cursor_row + p1.max(1)).min(self.rows - 1);
                self.wrap_pending = false;
            }
            'C' => {
                self.cursor_col = (self.cursor_col + p1.max(1)).min(self.cols - 1);
                self.wrap_pending = false;
            }
            'D' => {
                self.cursor_col = self.cursor_col.saturating_sub(p1.max(1));
                self.wrap_pending = false;
            }
            'G' => {
                self.cursor_col = p1.max(1).saturating_sub(1).min(self.cols - 1);
                self.wrap_pending = false;
            }
            'J' => match p1 {
                0 => {
                    let r = usize::from(self.cursor_row);
                    let c = usize::from(self.cursor_col);
                    self.cells[r][c..].fill(' ');
                    for row in self.cells.iter_mut().skip(r + 1) {
                        row.fill(' ');
                    }
                }
                1 => {
                    let r = usize::from(self.cursor_row);
                    let c = usize::from(self.cursor_col);
                    for row in self.cells.iter_mut().take(r) {
                        row.fill(' ');
                    }
                    self.cells[r][..=c].fill(' ');
                }
                2 => {
                    for row in &mut self.cells {
                        row.fill(' ');
                    }
                }
                _ => {}
            },
            'K' => {
                let r = usize::from(self.cursor_row);
                let c = usize::from(self.cursor_col);
                match p1 {
                    0 => self.cells[r][c..].fill(' '),
                    1 => self.cells[r][..=c].fill(' '),
                    2 => self.cells[r].fill(' '),
                    _ => {}
                }
            }
            's' => self.saved_cursor = (self.cursor_col, self.cursor_row),
            'u' => {
                self.cursor_col = self.saved_cursor.0.min(self.cols - 1);
                self.cursor_row = self.saved_cursor.1.min(self.rows - 1);
                self.wrap_pending = false;
            }
            _ => {}
        }
    }
}

fn parse_csi(slice: &str) -> Option<(usize, &str, char)> {
    for (idx, ch) in slice.char_indices() {
        if ('@'..='~').contains(&ch) {
            return Some((idx + ch.len_utf8(), &slice[..idx], ch));
        }
    }
    None
}

fn find_string_terminator(slice: &str) -> Option<usize> {
    let bytes = slice.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x07 {
            return Some(i + 1);
        }
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

/// Format control frame `\x1b[RESIZE:<cols>;<rows>]` compatible with `saif-agent` PTY bridges.
pub fn format_resize_frame(cols: u16, rows: u16) -> String {
    format!("\x1b[RESIZE:{};{}]", cols.max(1), rows.max(1))
}

/// Parse `\x1b[RESIZE:<cols>;<rows>]` control frames into `(cols, rows)`.
pub fn parse_resize_frame(frame: &str) -> Option<(u16, u16)> {
    let inner = frame.strip_prefix("\x1b[RESIZE:")?.strip_suffix(']')?;
    let (c, r) = inner.split_once(';')?;
    let cols = c.parse::<u16>().ok()?.max(1);
    let rows = r.parse::<u16>().ok()?.max(1);
    Some((cols, rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_buffer_handles_split_csi_and_resize_frames() {
        let mut buf = TerminalScreenBuffer::new(20, 4);
        buf.feed_text("hello\x1b[3");
        buf.feed_text("2m world\r\nline2");
        let lines = buf.render_lines();
        assert_eq!(lines[0], "hello world");
        assert_eq!(lines[1], "line2");

        let frame = format_resize_frame(120, 40);
        assert_eq!(parse_resize_frame(&frame), Some((120, 40)));
    }
}
