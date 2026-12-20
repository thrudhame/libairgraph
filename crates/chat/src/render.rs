use crate::mode::Mode;
use crate::{history, local_time};
use airgraph_chat_contacts::{Id, hex};
use airgraph_transport::{ContactRole, ConversationCapability, ConversationState, KnockInfo};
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

pub fn command_error(
    out: &mut impl Write,
    mode: Mode,
    code: &str,
    detail: impl std::fmt::Display,
) -> io::Result<()> {
    match mode {
        Mode::Plain => error(out, mode, format_args!("{code} {detail}")),
        Mode::Interactive => error(out, mode, detail),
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
    knock_description(out, label, &hex(thread)[..8], persona, unverified, intro)?;
    writeln!(out)
}

fn knock_description(
    out: &mut impl Write,
    label: &str,
    thread: &str,
    persona: &Id,
    unverified: bool,
    intro: Option<&[u8]>,
) -> io::Result<()> {
    let direction = if unverified { "from" } else { "to" };
    write!(out, "{label} {thread} {direction} {}", &hex(persona)[..8])?;
    if unverified {
        write!(out, " (unverified)")?;
    }
    if let Some(intro) = intro {
        write!(out, ": {}", knock_intro(intro))?;
    }
    Ok(())
}

fn knock_intro(intro: &[u8]) -> String {
    one_line(&String::from_utf8_lossy(intro)).replace(
        [
            '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
            '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ],
        " ",
    )
}

pub fn knock_row(
    out: &mut impl Write,
    mode: Mode,
    thread_prefix: &str,
    row: &KnockInfo,
    role: ContactRole,
    linked: bool,
) -> io::Result<()> {
    let (label, state) = match (role, linked) {
        (ContactRole::Requester, false) => ("Outbound", "outbound"),
        (ContactRole::Requester, true) => ("Outbound", "reply-received"),
        (ContactRole::Accepter, false) => ("Inbound", "unverified"),
        (ContactRole::Accepter, true) => ("Inbound", "accepted"),
    };
    match mode {
        Mode::Plain => writeln!(
            out,
            "{label}\t{}\t{}\t{state}\t{}",
            hex(&row.thread_id),
            hex(&row.persona_fingerprint),
            row.intro.as_deref().map_or_else(String::new, knock_intro),
        ),
        Mode::Interactive => {
            knock_description(
                out,
                label,
                thread_prefix,
                &row.persona_fingerprint,
                role == ContactRole::Accepter,
                row.intro.as_deref(),
            )?;
            if linked {
                write!(out, " [{state}]")?;
            }
            writeln!(out)
        }
    }
}

pub fn status(mode: Mode, capability: ConversationCapability) -> &'static str {
    use ConversationCapability::*;
    match (mode, capability) {
        (Mode::Plain, WaitingForRoot) => "awaiting-witness",
        (Mode::Plain, Undesignated) => "ready-for-first-send",
        (Mode::Plain, GenesisPending) => "opening",
        (Mode::Plain, Writable) => "ready",
        (Mode::Plain, Listener) => "listener",
        (Mode::Plain, OpeningFailed) => "opening-failed",
        (Mode::Interactive, WaitingForRoot) => "Awaiting witness",
        (Mode::Interactive, Undesignated) => "Ready for first message",
        (Mode::Interactive, GenesisPending) => "Opening",
        (Mode::Interactive, Writable) => "Ready to chat",
        (Mode::Interactive, Listener) => "Listener (read only)",
        (Mode::Interactive, OpeningFailed) => "Opening failed",
    }
}

pub fn peer_status(mode: Mode, row: ConversationState) -> &'static str {
    let Some(origin) = row.contact_origin else {
        return "-";
    };
    match (mode, row.peer_proven, row.peer_genesis) {
        (Mode::Plain, true, true) => "peer-ready",
        (Mode::Interactive, true, true) => "peer ready",
        (Mode::Plain, false, genesis) if genesis || origin.role == ContactRole::Accepter => {
            "awaiting-proof"
        }
        (Mode::Interactive, false, genesis) if genesis || origin.role == ContactRole::Accepter => {
            "awaiting proof"
        }
        (Mode::Plain, _, _) => "awaiting-peer-genesis",
        (Mode::Interactive, _, _) => "awaiting peer genesis",
    }
}

pub fn conversation_changed(
    out: &mut impl Write,
    mode: Mode,
    row: ConversationState,
    prefix: &str,
    nickname: Option<&str>,
) -> io::Result<()> {
    let status = status(mode, row.capability);
    let peer = peer_status(mode, row);
    match mode {
        Mode::Plain => {
            write!(
                out,
                "conversation-changed\t{}\t{status}\t{peer}",
                hex(&row.conv_id)
            )?;
            if let Some(nickname) = nickname {
                write!(out, "\t{}", one_line(nickname))?;
            }
            writeln!(out)
        }
        Mode::Interactive => {
            write!(out, "Conversation {prefix}")?;
            if let Some(nickname) = nickname {
                write!(out, " [{}]", one_line(nickname))?;
            }
            write!(out, ": {status}")?;
            if peer != "-" {
                write!(out, "; {peer}")?;
            }
            writeln!(out, ".")
        }
    }
}

pub fn acceptance_candidate(
    out: &mut impl Write,
    mode: Mode,
    thread: Id,
    conv: Id,
    prefix: &str,
    capability: Option<ConversationCapability>,
) -> io::Result<()> {
    match mode {
        Mode::Plain => writeln!(
            out,
            "acceptance-candidate\t{}\t{}",
            hex(&thread),
            hex(&conv)
        ),
        Mode::Interactive => {
            let status = capability.map_or("No longer listed", |cap| status(mode, cap));
            writeln!(
                out,
                "Reply received for knock {}. Conversation {prefix}: {status}.",
                &hex(&thread)[..8],
            )
        }
    }
}

pub fn accepted(
    out: &mut impl Write,
    mode: Mode,
    thread: Id,
    thread_prefix: &str,
    row: ConversationState,
    conv_prefix: &str,
    repeated: bool,
) -> io::Result<()> {
    match mode {
        Mode::Plain => {
            let tag = if repeated {
                "already-accepted"
            } else {
                "accepted"
            };
            writeln!(out, "{tag}\t{}\t{}", hex(&thread), hex(&row.conv_id))
        }
        Mode::Interactive if repeated => writeln!(
            out,
            "Knock {thread_prefix} was already accepted as {conv_prefix}."
        ),
        Mode::Interactive => writeln!(
            out,
            "Accepted knock {thread_prefix}. Conversation {conv_prefix}: {}.",
            status(mode, row.capability)
        ),
    }
}

pub fn opened(
    out: &mut impl Write,
    mode: Mode,
    row: ConversationState,
    label: &str,
) -> io::Result<()> {
    let label = one_line(label);
    let status = status(mode, row.capability);
    match mode {
        Mode::Plain => writeln!(out, "opened\t{}\t{status}\t{label}", hex(&row.conv_id)),
        Mode::Interactive => {
            let peer = peer_status(mode, row);
            if peer == "-" {
                writeln!(out, "Opened {label}. {status}.")
            } else {
                writeln!(out, "Opened {label}. {status}; {peer}.")
            }
        }
    }
}

pub fn send_submitted(out: &mut impl Write, mode: Mode, id: &Id) -> io::Result<()> {
    match mode {
        Mode::Plain => writeln!(out, "send-submitted\t{}", hex(id)),
        Mode::Interactive => writeln!(
            out,
            "Opening this conversation; message submitted for sending."
        ),
    }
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

    pub fn commit_input(&mut self) -> io::Result<()> {
        self.out.write_all(b"\n")?;
        self.out.flush()?;
        self.input_received();
        Ok(())
    }

    pub fn show(&mut self, lines: &[u8], active: Option<&str>) -> io::Result<()> {
        self.show_with_edit(lines, active, None)
    }

    pub fn redraw_prompt(&mut self, active: Option<&str>, edit: (&str, usize)) -> io::Result<()> {
        self.clear_prompt()?;
        self.show_with_edit(b"", active, Some(edit))
    }

    pub fn show_with_edit(
        &mut self,
        lines: &[u8],
        active: Option<&str>,
        edit: Option<(&str, usize)>,
    ) -> io::Result<()> {
        if self.mode == Mode::Plain {
            if !lines.is_empty() {
                self.out.write_all(lines)?;
                self.out.flush()?;
            }
            return Ok(());
        }
        if !lines.is_empty() {
            self.clear_prompt()?;
            self.out.write_all(lines)?;
        }
        if !self.prompt_visible {
            match active {
                Some(label) => write!(self.out, "[{label}]> ")?,
                None => self.out.write_all(b"> ")?,
            }
            if let Some((buffer, cursor)) = edit {
                self.out.write_all(buffer.as_bytes())?;
                let remaining = buffer[cursor..].chars().count();
                if remaining != 0 {
                    write!(self.out, "\x1b[{remaining}D")?;
                }
            }
            self.out.flush()?;
            self.prompt_visible = true;
        }
        Ok(())
    }

    fn clear_prompt(&mut self) -> io::Result<()> {
        if self.prompt_visible {
            self.out.write_all(b"\r\x1b[2K")?;
            self.prompt_visible = false;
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
    fn interactive_message_reprints_the_draft_at_its_cursor() {
        let mut terminal = Terminal::new(Vec::new(), Mode::Interactive);
        terminal.show(b"", Some("ark")).unwrap();
        terminal.redraw_prompt(Some("ark"), ("hélo", 3)).unwrap();
        let mut lines = Vec::new();
        message(&mut lines, Mode::Interactive, "12:00", "bob", true, "hi").unwrap();
        terminal
            .show_with_edit(&lines, Some("ark"), Some(("hélo", 3)))
            .unwrap();
        terminal.commit_input().unwrap();
        assert_eq!(
            terminal.out,
            "[ark]> \r\x1b[2K[ark]> hélo\x1b[2D\r\x1b[2K[12:00] [new in bob] bob: hi\n[ark]> hélo\x1b[2D\n".as_bytes()
        );
    }

    #[test]
    fn live_conversation_notice_redraws_the_new_active_prompt() {
        let mut terminal = Terminal::new(Vec::new(), Mode::Interactive);
        terminal.show(b"", None).unwrap();
        let row = ConversationState {
            conv_id: [0xab; 32],
            capability: ConversationCapability::Writable,
            peer_proven: true,
            peer_genesis: false,
            local_author: Some([1; 32]),
            contact_origin: Some(airgraph_transport::ContactOriginInfo {
                thread_id: [2; 32],
                role: ContactRole::Accepter,
            }),
        };
        let mut lines = Vec::new();
        conversation_changed(&mut lines, Mode::Interactive, row, "abababab", Some("Bob")).unwrap();
        terminal.show(&lines, Some("Bob")).unwrap();
        assert_eq!(
            terminal.out,
            b"> \r\x1b[2KConversation abababab [Bob]: Ready to chat; awaiting peer genesis.\n[Bob]> "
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
