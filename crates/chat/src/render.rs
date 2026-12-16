use crate::mode::Mode;
use crate::{history, local_time};
use airgraph_chat_contacts::{Id, hex};
use std::borrow::Cow;
use std::io::{self, Write};

fn bare_target_char(ch: char) -> bool {
    !ch.is_ascii_whitespace() && !matches!(ch, '"' | '\\' | ':')
}

pub fn format_target_token(label: &str) -> Cow<'_, str> {
    if !label.is_empty() && label.chars().all(bare_target_char) {
        return Cow::Borrowed(label);
    }
    let mut token = String::from("\"");
    for ch in label.chars() {
        if matches!(ch, '"' | '\\') {
            token.push('\\');
        }
        token.push(ch);
    }
    token.push('"');
    Cow::Owned(token)
}

pub fn parse_target_token(input: &str) -> Option<(Cow<'_, str>, &str)> {
    if let Some(quoted) = input.strip_prefix('"') {
        let mut label = String::new();
        let mut chars = quoted.char_indices();
        while let Some((index, ch)) = chars.next() {
            match ch {
                '"' => return Some((Cow::Owned(label), &quoted[index + 1..])),
                '\\' => match chars.next()?.1 {
                    escaped @ ('"' | '\\') => label.push(escaped),
                    _ => return None,
                },
                _ => label.push(ch),
            }
        }
        return None;
    }
    let end = input
        .find(|ch| !bare_target_char(ch))
        .unwrap_or(input.len());
    (end > 0).then(|| (Cow::Borrowed(&input[..end]), &input[end..]))
}

pub fn one_line(text: &str) -> String {
    let mut line = String::new();
    for ch in text.chars() {
        match ch {
            '\r' => line.push_str("\\r"),
            '\n' => line.push_str("\\n"),
            ch if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') => line.push(' '),
            ch => line.push(ch),
        }
    }
    line
}

pub fn message(
    out: &mut impl Write,
    mode: Mode,
    time: &str,
    label: &str,
    inactive: bool,
    text: &str,
) -> io::Result<()> {
    let text = one_line(text);
    match mode {
        Mode::Plain => writeln!(out, "[{time}] {}: {text}", format_target_token(label)),
        Mode::Interactive if inactive => writeln!(out, "[{time}] [new in {label}] {label}: {text}"),
        Mode::Interactive => writeln!(out, "[{time}] {label}: {text}"),
    }
}

pub fn error(out: &mut impl Write, mode: Mode, detail: impl std::fmt::Display) -> io::Result<()> {
    let detail = one_line(&detail.to_string());
    match mode {
        Mode::Plain => writeln!(out, "error: {detail}"),
        Mode::Interactive => writeln!(out, "{detail}"),
    }
}

pub fn contact_card(out: &mut impl Write, fingerprint: &Id, encoded: &str) -> io::Result<()> {
    writeln!(out, "Persona fingerprint: {}", &hex(fingerprint)[..8])?;
    writeln!(out, "{encoded}")
}

pub fn knock(
    out: &mut impl Write,
    label: &str,
    thread: &Id,
    persona: &Id,
    unverified: bool,
    intro: Option<&[u8]>,
) -> io::Result<()> {
    let direction = if unverified { "from" } else { "to" };
    write!(
        out,
        "{label} {} {direction} {}",
        &hex(thread)[..8],
        &hex(persona)[..8]
    )?;
    if unverified {
        write!(out, " (unverified)")?;
    }
    if let Some(intro) = intro {
        let text = String::from_utf8_lossy(intro);
        let inert = one_line(&text).replace(
            [
                '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
                '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
            ],
            " ",
        );
        write!(out, ": {inert}")?;
    }
    writeln!(out)
}

pub fn knocks(out: &mut impl Write, rows: airgraph_transport::Knocks) -> io::Result<()> {
    if rows.outbound.is_empty() && rows.inbound.is_empty() {
        return writeln!(out, "No knocks.");
    }
    for (label, unverified, rows) in [
        ("Outbound", false, rows.outbound),
        ("Inbound", true, rows.inbound),
    ] {
        for row in rows {
            knock(
                out,
                label,
                &row.thread_id,
                &row.persona_fingerprint,
                unverified,
                row.intro.as_deref(),
            )?;
        }
    }
    Ok(())
}

pub fn snippet(text: &str) -> String {
    let line = one_line(text);
    match line.char_indices().nth(60) {
        Some((end, _)) => format!("{}...", &line[..end]),
        None => line,
    }
}

pub fn history(out: &mut impl Write, record: &history::Record) -> io::Result<()> {
    let direction = match record.dir {
        history::Direction::In => "in",
        history::Direction::Out => "out",
    };
    writeln!(
        out,
        "history [{}] {direction}: {}",
        local_time::at(record.ts_unix),
        one_line(&record.text)
    )
}

pub struct Terminal<W> {
    out: W,
    mode: Mode,
    prompt_visible: bool,
}

impl<W: Write> Terminal<W> {
    pub fn new(out: W, mode: Mode) -> Self {
        Self {
            out,
            mode,
            prompt_visible: false,
        }
    }

    pub fn input_received(&mut self) {
        self.prompt_visible = false;
    }

    pub fn show(&mut self, lines: &[u8], active: Option<&str>) -> io::Result<()> {
        if self.mode == Mode::Plain {
            if !lines.is_empty() {
                self.out.write_all(lines)?;
                self.out.flush()?;
            }
            return Ok(());
        }
        if !lines.is_empty() {
            if self.prompt_visible {
                self.out.write_all(b"\r\x1b[2K")?;
            }
            self.out.write_all(lines)?;
            self.prompt_visible = false;
        }
        if !self.prompt_visible {
            match active {
                Some(label) => write!(self.out, "[{label}]> ")?,
                None => self.out.write_all(b"> ")?,
            }
            self.out.flush()?;
            self.prompt_visible = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_tokens_round_trip_without_moving_the_separator() {
        for (name, spelling) in [
            ("ark", "ark"),
            ("Friend A", r#""Friend A""#),
            ("Friend: A", r#""Friend: A""#),
            (r#"Friend "A" \"#, r#""Friend \"A\" \\""#),
            ("1234abcd", "1234abcd"),
        ] {
            assert_eq!(format_target_token(name), spelling);
            let line = format!("{spelling}: hello");
            assert_eq!(
                parse_target_token(&line),
                Some((Cow::Borrowed(name), ": hello"))
            );
        }
        assert!(parse_target_token(r#""invalid\q""#).is_none());
        assert!(parse_target_token(r#""not closed"#).is_none());
    }

    #[test]
    fn plain_lines_keep_targets_unambiguous_and_flush_without_a_prompt() {
        #[derive(Default)]
        struct Spy {
            bytes: Vec<u8>,
            flushes: usize,
        }

        impl Write for Spy {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.bytes.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.flushes += 1;
                Ok(())
            }
        }

        let mut lines = Vec::new();
        message(&mut lines, Mode::Plain, "12:00", "Friend: A", true, "hello").unwrap();
        message(
            &mut lines,
            Mode::Plain,
            "12:00",
            "Friend",
            false,
            "A: hello\r\n\x1b",
        )
        .unwrap();
        let mut terminal = Terminal::new(Spy::default(), Mode::Plain);
        terminal.show(b"", Some("Friend")).unwrap();
        terminal.show(&lines, Some("Friend")).unwrap();
        assert_eq!(terminal.out.flushes, 1);
        assert_eq!(
            terminal.out.bytes,
            b"[12:00] \"Friend: A\": hello\n[12:00] Friend: A: hello\\r\\n \n"
        );
    }

    #[test]
    fn interactive_notice_reprints_the_active_prompt() {
        let mut terminal = Terminal::new(Vec::new(), Mode::Interactive);
        terminal.show(b"Connecting...\n", Some("ark")).unwrap();
        let mut lines = Vec::new();
        message(&mut lines, Mode::Interactive, "12:00", "bob", true, "hi").unwrap();
        terminal.show(&lines, Some("ark")).unwrap();
        assert_eq!(
            terminal.out,
            b"Connecting...\n[ark]> \r\x1b[2K[12:00] [new in bob] bob: hi\n[ark]> "
        );
    }

    #[test]
    fn contact_card_is_printed_on_its_own_line() {
        let mut out = Vec::new();
        contact_card(&mut out, &[0xab; 32], "airgraph1:example").unwrap();
        assert_eq!(out, b"Persona fingerprint: abababab\nairgraph1:example\n");
    }

    #[test]
    fn knock_intro_is_inert_and_the_claim_is_unverified() {
        let mut out = Vec::new();
        knock(
            &mut out,
            "Knock received",
            &[0xab; 32],
            &[0xcd; 32],
            true,
            Some("hi\n\u{1b}[31m\u{202e}bob".as_bytes()),
        )
        .unwrap();
        assert_eq!(
            out,
            b"Knock received abababab from cdcdcdcd (unverified): hi\\n [31m bob\n"
        );
    }
}
