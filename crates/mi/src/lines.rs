//! Reassembles gdb stream records, which arrive in arbitrary fragments, into whole lines.

#[derive(Debug, Default)]
pub struct LineBuffer {
    partial: String,
}

impl LineBuffer {
    /// Appends `text` and returns every line it completes, without line terminators.
    pub fn push(&mut self, mut text: &str) -> Vec<String> {
        // Only the new fragment can contain a newline. A long unterminated line may
        // arrive in thousands of fragments, and a single read can contain many lines.
        let mut lines = Vec::new();
        while let Some((part, rest)) = text.split_once('\n') {
            let mut line = std::mem::take(&mut self.partial);
            line.push_str(part);
            line.truncate(line.trim_end_matches('\r').len());
            lines.push(line);
            text = rest;
        }
        self.partial.push_str(text);
        lines
    }

    /// Whether there is no unterminated trailing text.
    pub fn is_empty(&self) -> bool {
        self.partial.is_empty()
    }

    /// Takes any unterminated trailing text.
    pub fn flush(&mut self) -> Option<String> {
        (!self.partial.is_empty()).then(|| std::mem::take(&mut self.partial))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_fragments_and_splits_lines() {
        let mut b = LineBuffer::default();
        assert!(b.push("Type \"").is_empty());
        assert_eq!(b.push("show copying\" for details.\nThis GDB"), ["Type \"show copying\" for details."]);
        assert_eq!(b.push(" was configured.\r\n\nnext"), ["This GDB was configured.", ""]);
        assert!(!b.is_empty());
        assert_eq!(b.flush().as_deref(), Some("next"));
        assert!(b.is_empty());
        assert_eq!(b.flush(), None);
    }

    #[test]
    fn long_unterminated_output_and_split_crlf() {
        let mut buffer = LineBuffer::default();
        let fragment = "λ".repeat(2048);
        for _ in 0..4096 {
            assert!(buffer.push(&fragment).is_empty());
        }
        assert!(buffer.push("\r").is_empty());
        let lines = buffer.push("\nsecond\r\n\nlast");
        assert_eq!(lines[0], fragment.repeat(4096));
        assert_eq!(lines[1..], ["second", ""]);
        assert_eq!(buffer.flush().as_deref(), Some("last"));
        assert_eq!(buffer.push("after flush\n"), ["after flush"]);
        assert!(buffer.is_empty());
    }
}
