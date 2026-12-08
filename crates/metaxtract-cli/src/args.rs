use std::{collections::BTreeMap, ffi::OsString, io, path::PathBuf};
pub struct Args {
    pub words: Vec<OsString>,
    pub flags: BTreeMap<String, OsString>,
}
impl Args {
    pub fn validate(&self) -> io::Result<()> {
        if self.flags.contains_key("help") {
            return Ok(());
        }
        let (min, max, allowed): (usize, usize, &[&str]) = match self.word(0)?.as_str() {
            "scan" | "rescan" => (
                2,
                2,
                &[
                    "case",
                    "baseline",
                    "workers",
                    "journal",
                    "resume",
                    "scan",
                    "progress",
                    "pause-after",
                    "include-hidden",
                    "decode-previews",
                    "max-files",
                    "cache",
                    "max-member-bytes",
                    "max-decoded-bytes",
                    "max-tree-bytes",
                    "max-expansion-ratio",
                    "pdf-password-stdin",
                    "input-password-stdin",
                    "pdf-trust-roots",
                    "pdf-verification-time",
                ],
            ),
            "inspect" => (
                2,
                2,
                &[
                    "max-member-bytes",
                    "max-decoded-bytes",
                    "max-tree-bytes",
                    "max-expansion-ratio",
                    "pdf-password-stdin",
                    "input-password-stdin",
                    "pdf-trust-roots",
                    "pdf-verification-time",
                ],
            ),
            "watch" => (
                2,
                2,
                &["case", "interval-ms", "polls", "include-hidden", "progress"],
            ),
            "sanitize" => (
                3,
                3,
                &[
                    "allow-signature-invalidation",
                    "remove",
                    "image-remove",
                    "preview",
                ],
            ),
            "sanitize-batch" => match self.word(1)?.as_str() {
                "create" => (
                    4,
                    10004,
                    &[
                        "folder",
                        "case",
                        "scan",
                        "source-root",
                        "query",
                        "order",
                        "suffix",
                        "collision",
                        "remove",
                        "image-remove",
                        "allow-signature-invalidation",
                    ],
                ),
                "run" | "resume" => (3, 3, &["retry-failed", "stop-after-files", "progress"]),
                "status" => (3, 3, &[]),
                _ => return Err(invalid("unknown sanitize-batch command")),
            },
            "c2pa" if self.word(1)? == "verify" => (
                3,
                3,
                &[
                    "case",
                    "original",
                    "trust-roots",
                    "policy-id",
                    "verification-time",
                ],
            ),
            "verify" => (2, 2, &[]),
            "verify-originals" => (4, 4, &["query", "order"]),
            "export-evidence" => (5, 5, &["query", "order"]),
            "verify-evidence" => (2, 2, &[]),
            "doctor" | "diagnostics" => (1, 1, &["case"]),
            "cache" if self.word(1)? == "purge" => (3, 3, &[]),
            "compare" => (4, 4, &[]),
            "preview" => (4, 4, &["page"]),
            "case" => match self.word(1)?.as_str() {
                "create" => (3, 4, &[]),
                "info" => (3, 3, &[]),
                "history" => (3, 3, &["limit", "cursor"]),
                "notes" => (4, 4, &[]),
                _ => return Err(invalid("unknown case command")),
            },
            "search" => (3, 3, &["query", "order", "limit", "cursor", "save"]),
            "export" => (4, 4, &["query", "order", "format", "profile", "columns"]),
            "redact" => {
                if self.flags.contains_key("preview") {
                    (3, 3, &["query", "order", "profile", "preview"])
                } else {
                    (4, 4, &["query", "order", "format", "profile", "columns"])
                }
            }
            "report" => (
                4,
                4,
                &[
                    "query",
                    "order",
                    "title",
                    "analyst",
                    "language",
                    "profile",
                    "trusted-anchor",
                    "baseline",
                    "format",
                    "key",
                    "name",
                    "password-stdin",
                    "receipt",
                    "source-root",
                    "progress",
                    "max-records",
                    "max-input-bytes",
                    "max-working-bytes",
                    "max-temp-bytes",
                    "max-results",
                    "max-result-bytes",
                    "max-comparisons",
                    "timeout-ms",
                ],
            ),
            "keygen" => (3, 3, &["name", "password-stdin"]),
            "sign" => (3, 3, &["key", "name", "password-stdin"]),
            "verify-signature" | "verify-report" => (4, 4, &[]),
            "bundle" => match self.word(1)?.as_str() {
                "export" => (4, 4, &["key", "name", "password-stdin"]),
                "verify" => (3, 3, &["public-key"]),
                "open" => (4, 4, &["public-key"]),
                _ => return Err(invalid("unknown bundle command")),
            },
            "import" => (3, 3, &["kind", "public-key"]),
            "analyze" => (
                3,
                3,
                &[
                    "query",
                    "order",
                    "view",
                    "threshold",
                    "format",
                    "output",
                    "focus-record",
                    "focus-group",
                    "offset",
                    "limit",
                ],
            ),
            _ => return Err(invalid("unknown command; use --help")),
        };
        if !(min..=max).contains(&self.words.len()) {
            return Err(invalid("unexpected number of arguments; use --help"));
        }
        for (name, value) in &self.flags {
            let job_flag = matches!(self.word(0)?.as_str(), "analyze" | "compare")
                && [
                    "query",
                    "order",
                    "progress",
                    "section",
                    "group",
                    "offset",
                    "limit",
                    "profile",
                    "source-root",
                    "radius",
                    "max-records",
                    "max-input-bytes",
                    "max-working-bytes",
                    "max-temp-bytes",
                    "max-results",
                    "max-result-bytes",
                    "max-comparisons",
                    "timeout-ms",
                    "detail-before",
                    "detail-after",
                    "detail-section",
                ]
                .contains(&name.as_str());
            if !allowed.contains(&name.as_str())
                && !job_flag
                && !["json", "pretty"].contains(&name.as_str())
            {
                return Err(invalid(&format!("unknown option --{name}")));
            }
            if ([
                "json",
                "pretty",
                "progress",
                "password-stdin",
                "pdf-password-stdin",
                "input-password-stdin",
                "allow-signature-invalidation",
                "retry-failed",
                "include-hidden",
                "decode-previews",
            ]
            .contains(&name.as_str())
                || (self.word(0)? == "sanitize" && name == "preview"))
                && value != "true"
            {
                return Err(invalid("boolean flags cannot have a value"));
            }
            if ![
                "case",
                "journal",
                "profile",
                "trusted-anchor",
                "key",
                "public-key",
                "receipt",
                "output",
                "folder",
                "source-root",
                "original",
                "trust-roots",
                "pdf-trust-roots",
            ]
            .contains(&name.as_str())
                && value.to_str().is_none()
            {
                return Err(invalid("option requires UTF-8 text"));
            }
        }
        if matches!(self.word(0)?.as_str(), "scan" | "rescan")
            && self.flags.contains_key("scan") != self.flags.contains_key("resume")
        {
            return Err(invalid("--scan and --resume must be supplied together"));
        }
        if self.word(0)? == "analyze" {
            let view = self.flag("view").unwrap_or_else(|| "dashboard".into());
            if ["focus-record", "focus-group"]
                .iter()
                .any(|key| self.flags.contains_key(*key))
                && view != "relationships"
            {
                return Err(invalid(
                    "relationship focus and paging options require --view relationships",
                ));
            }
            if self.flags.contains_key("threshold")
                && !["similar", "content"].contains(&view.as_str())
            {
                return Err(invalid("--threshold requires --view similar or content"));
            }
            if (self.flags.contains_key("format") || self.flags.contains_key("output"))
                && view != "locations"
            {
                return Err(invalid("--format and --output require --view locations"));
            }
        }
        Ok(())
    }
    pub fn parse(input: impl Iterator<Item = OsString>) -> io::Result<Self> {
        let mut out = Self {
            words: vec![],
            flags: BTreeMap::new(),
        };
        let mut input = input.peekable();
        let mut positional = false;
        while let Some(word) = input.next() {
            if word == "--" {
                positional = true;
                continue;
            }
            if !positional && let Some(s) = word.to_str().and_then(|s| s.strip_prefix("--")) {
                let (name, value) = if let Some((k, v)) = s.split_once('=') {
                    (k.to_owned(), OsString::from(v))
                } else if [
                    "help",
                    "json",
                    "progress",
                    "pretty",
                    "password-stdin",
                    "pdf-password-stdin",
                    "input-password-stdin",
                    "allow-signature-invalidation",
                    "retry-failed",
                    "include-hidden",
                    "decode-previews",
                ]
                .contains(&s)
                    || (s == "preview" && out.words.first().is_some_and(|word| word == "sanitize"))
                {
                    (s.into(), "true".into())
                } else {
                    (
                        s.into(),
                        input.next().ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidInput, "option requires a value")
                        })?,
                    )
                };
                if out.flags.insert(name, value).is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "repeated option",
                    ));
                }
                continue;
            }
            out.words.push(word);
        }
        Ok(out)
    }
    pub fn word(&self, i: usize) -> io::Result<String> {
        self.words
            .get(i)
            .and_then(|s| s.to_str())
            .map(str::to_owned)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing or non-UTF8 argument")
            })
    }
    pub fn path(&self, i: usize) -> io::Result<PathBuf> {
        self.words
            .get(i)
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing path"))
    }
    pub fn flag(&self, name: &str) -> Option<String> {
        self.flags
            .get(name)
            .and_then(|v| v.to_str())
            .map(str::to_owned)
    }
    pub fn flag_path(&self, name: &str) -> Option<PathBuf> {
        self.flags.get(name).map(PathBuf::from)
    }
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parsed(words: &[&str]) -> Args {
        Args::parse(words.iter().map(OsString::from)).unwrap()
    }
    #[test]
    fn image_preview_is_boolean_while_redaction_preview_keeps_record_id() {
        assert!(
            parsed(&["sanitize", "input.jpg", "output.jpg", "--preview=false"])
                .validate()
                .is_err()
        );
        assert!(
            parsed(&["sanitize", "input.jpg", "output.jpg", "--preview"])
                .validate()
                .is_ok()
        );
        let redact = parsed(&["redact", "case.mxcase", "scan-id", "--preview", "42"]);
        assert!(redact.validate().is_ok());
        assert_eq!(redact.flag("preview").as_deref(), Some("42"));
    }
}
