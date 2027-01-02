use crate::mode::Mode;
use crate::{history, local_time};
use airgraph_chat_contacts::{Id, hex};
use airgraph_transport::{
    ContactRole, ContactStatus, ConversationCapability, ConversationState, KnockInfo,
    WaitingContact,
};
use std::borrow::Cow;
use std::io::{self, Write};

pub(super) fn kit_ready(out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "kit-ready")
}

pub(super) fn asynchronous_diagnostic(
    out: &mut impl Write,
    mode: Mode,
    detail: impl std::fmt::Display,
) -> io::Result<()> {
    match mode {
        Mode::Plain => writeln!(out, "diagnostic\t{}", one_line(&detail.to_string())),
        Mode::Interactive => error(out, mode, detail),
    }
}

/// This boundary is used only for asynchronous producer output, never for a
/// counted command response. Ordinary CLI output keeps its existing spelling.
pub(super) fn background_output(
    out: &mut impl Write,
    local_first: bool,
    lines: &[u8],
) -> io::Result<()> {
    if !local_first {
        return out.write_all(lines);
    }
    for line in lines.split_inclusive(|byte| *byte == b'\n') {
        let detail = line
            .strip_prefix(b"error: ")
            .or_else(|| line.strip_prefix(b"[warning] "));
        if let Some(detail) = detail {
            let detail = String::from_utf8_lossy(detail);
            asynchronous_diagnostic(out, Mode::Plain, detail.trim_end_matches('\n'))?;
        } else {
            out.write_all(line)?;
        }
    }
    Ok(())
}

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
    late: bool,
    text: &str,
) -> io::Result<()> {
    let text = one_line(text);
    if mode == Mode::Plain {
        return writeln!(out, "[{time}] {}: {text}", format_target_token(label));
    }
    write!(out, "[{time}] ")?;
    if inactive {
        write!(out, "[new in {label}] ")?;
    }
    let marker = if late {
        " (earlier message, arrived late)"
    } else {
        ""
    };
    writeln!(out, "{label}{marker}: {text}")
}

pub fn error(out: &mut impl Write, mode: Mode, detail: impl std::fmt::Display) -> io::Result<()> {
    let detail = one_line(&detail.to_string());
    match mode {
        Mode::Plain => writeln!(out, "error: {detail}"),
        Mode::Interactive => writeln!(out, "{detail}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NetworkStatus {
    Searching,
    Connected,
    Offline,
    Unreachable,
}

pub(super) fn network_status(
    out: &mut impl Write,
    mode: Mode,
    status: NetworkStatus,
) -> io::Result<()> {
    let (plain, interactive) = match status {
        NetworkStatus::Searching => (
            "searching",
            "No answer from the network yet. Still searching.",
        ),
        NetworkStatus::Connected => ("connected", "Connected to the network."),
        NetworkStatus::Offline => ("offline", "Offline."),
        NetworkStatus::Unreachable => (
            "unreachable",
            "Network unreachable. Waiting to reconnect...",
        ),
    };
    match mode {
        Mode::Plain => writeln!(out, "network\t{plain}"),
        Mode::Interactive => writeln!(out, "{interactive}"),
    }
}

pub(super) fn unusable_candidate(
    out: &mut impl Write,
    mode: Mode,
    name: &str,
    ipv4: bool,
) -> io::Result<()> {
    let family = if ipv4 { "IPv4" } else { "IPv6" };
    match mode {
        Mode::Plain => writeln!(out, "network\tunusable\t{name}\t{family}"),
        Mode::Interactive => writeln!(out, "No {family} address at {name}. Still searching."),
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

pub fn pending_knock(
    out: &mut impl Write,
    mode: Mode,
    prefix: &str,
    row: &WaitingContact,
) -> io::Result<()> {
    let (state, detail) = match row.status {
        ContactStatus::Checking => ("checking", "Checking for a current contact key"),
        ContactStatus::Unavailable => ("pq-key-unavailable", "Contact key unavailable; will retry"),
        ContactStatus::Conflict => ("conflict", "Conflicting verified successions"),
    };
    match mode {
        Mode::Plain => writeln!(
            out,
            "Pending\t{}\t{}\t{state}\t{}",
            hex(&row.request_id),
            hex(&row.persona_fingerprint),
            row.intro.as_deref().map_or_else(String::new, knock_intro),
        ),
        Mode::Interactive => {
            knock_description(
                out,
                "Pending",
                prefix,
                &row.persona_fingerprint,
                false,
                row.intro.as_deref(),
            )?;
            writeln!(out, " [{detail}; /cancel {prefix}]")
        }
    }
}

pub fn knock_row(
    out: &mut impl Write,
    mode: Mode,
    thread_prefix: &str,
    row: &KnockInfo,
    role: ContactRole,
    linked: bool,
) -> io::Result<()> {
    use airgraph_transport::KnockDisposition::*;
    let label = match role {
        ContactRole::Requester => "Outbound",
        ContactRole::Accepter => "Inbound",
    };
    let state = match (row.disposition, role, linked) {
        (Conflict, _, _) => "conflict",
        (Expired { retired: true }, _, _) | (Expired { .. }, _, false) => "expired",
        (_, ContactRole::Requester, true) => "reply-received",
        (_, ContactRole::Accepter, true) => "accepted",
        (Normal, ContactRole::Requester, false) => "outbound",
        (Normal, ContactRole::Accepter, false) => "unverified",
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
            if linked || row.disposition != Normal {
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

pub(super) fn desktop(out: &mut impl Write, tag: &str, body: &serde_json::Value) -> io::Result<()> {
    writeln!(out, "{tag}\t{body}")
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

fn display_columns(ch: char) -> usize {
    match ch {
        '\u{0300}'..='\u{036f}'
        | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}'
        | '\u{0610}'..='\u{061a}'
        | '\u{064b}'..='\u{065f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{20d0}'..='\u{20ff}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{fe20}'..='\u{fe2f}'
        | '\u{e0100}'..='\u{e01ef}' => 0,
        '\u{1100}'..='\u{115f}'
        | '\u{2e80}'..='\u{a4cf}'
        | '\u{ac00}'..='\u{d7a3}'
        | '\u{f900}'..='\u{faff}'
        | '\u{fe30}'..='\u{fe4f}'
        | '\u{ff00}'..='\u{ff60}'
        | '\u{ffe0}'..='\u{ffe6}'
        | '\u{1f300}'..='\u{1f64f}'
        | '\u{1f900}'..='\u{1f9ff}'
        | '\u{20000}'..='\u{3fffd}' => 2,
        _ => 1,
    }
}

fn display_width(text: &str) -> usize {
    text.chars().map(display_columns).sum()
}

#[derive(Clone, Copy, Default)]
struct Position {
    row: usize,
    col: usize,
}

impl Position {
    fn advance(&mut self, ch: char, columns: usize) {
        let width = display_columns(ch).min(columns);
        if width == 0 {
            return;
        }
        if width > columns - self.col {
            self.row += 1;
            self.col = 0;
        }
        self.col += width;
    }

    fn after_wrap(self, columns: usize) -> Self {
        if self.col == columns {
            Self {
                row: self.row + 1,
                col: 0,
            }
        } else {
            self
        }
    }

    fn move_from(self, out: &mut impl Write, from: Self) -> io::Result<()> {
        if from.row > self.row {
            write!(out, "\x1b[{}A", from.row - self.row)?;
        } else if self.row > from.row {
            write!(out, "\x1b[{}B", self.row - from.row)?;
        } else if self.col == from.col {
            return Ok(());
        }
        out.write_all(b"\r")?;
        if self.col != 0 {
            write!(out, "\x1b[{}C", self.col)?;
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Layout {
    rows: usize,
    cursor_row: usize,
    cursor_col: usize,
    end_col: usize,
    ends_at_margin: bool,
}

impl Layout {
    fn cursor(&self) -> Position {
        Position {
            row: self.cursor_row,
            col: self.cursor_col,
        }
    }

    fn end(&self) -> Position {
        Position {
            row: self.rows - 1,
            col: self.end_col,
        }
    }
}

fn prompt_layout(prompt: &str, text: &str, cursor: usize, columns: usize) -> Layout {
    let mut position = Position::default();
    let prompt_width = display_width(prompt);
    if prompt_width <= columns {
        position.col = prompt_width;
    } else {
        for ch in prompt.chars() {
            position.advance(ch, columns);
        }
    }
    let (before, after) = text.split_at(cursor);
    for ch in before.chars() {
        position.advance(ch, columns);
    }
    let cursor = position.after_wrap(columns);
    for ch in after.chars() {
        position.advance(ch, columns);
    }
    let end = position.after_wrap(columns);
    Layout {
        rows: end.row + 1,
        cursor_row: cursor.row,
        cursor_col: cursor.col,
        end_col: end.col,
        ends_at_margin: position.col == columns,
    }
}

struct Drawn {
    prompt: String,
    text: String,
    cursor: usize,
}

impl Drawn {
    fn layout(&self, columns: usize) -> Layout {
        prompt_layout(&self.prompt, &self.text, self.cursor, columns)
    }
}

enum Output<W> {
    Vt(W),
    #[cfg(windows)]
    LegacyWin32(legacy::LegacyConsole),
}

impl<W: Write> Write for Output<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Vt(out) => out.write(bytes),
            #[cfg(windows)]
            Self::LegacyWin32(out) => {
                out.write_text(std::str::from_utf8(bytes).map_err(io::Error::other)?)?;
                Ok(bytes.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Vt(out) => out.flush(),
            #[cfg(windows)]
            Self::LegacyWin32(_) => Ok(()),
        }
    }
}

pub struct Terminal<W> {
    out: Output<W>,
    mode: Mode,
    columns: Box<dyn FnMut() -> Option<usize>>,
    drawn: Option<Drawn>,
}

impl<W: Write> Terminal<W> {
    pub fn new(out: W, mode: Mode, columns: Box<dyn FnMut() -> Option<usize>>) -> Self {
        Self {
            out: Output::Vt(out),
            mode,
            columns,
            drawn: None,
        }
    }

    pub fn with_legacy_console(self, _legacy: bool) -> io::Result<Self> {
        #[cfg(windows)]
        if _legacy {
            return Ok(Self {
                out: Output::LegacyWin32(legacy::LegacyConsole::stdout()?),
                ..self
            });
        }
        Ok(self)
    }

    fn columns(&mut self) -> usize {
        (self.columns)()
            .filter(|&columns| columns != 0)
            .unwrap_or(80)
    }

    pub fn input_received(&mut self) {
        self.drawn = None;
    }

    pub fn commit_input(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        if let Output::LegacyWin32(out) = &mut self.out {
            out.commit(self.drawn.take().as_ref())?;
            return Ok(());
        }
        let newline: &[u8] = if self.mode == Mode::Interactive {
            let columns = self.columns();
            let mut newline = b"\r\n".as_slice();
            if let Some(drawn) = &self.drawn {
                let layout = drawn.layout(columns);
                layout.end().move_from(&mut self.out, layout.cursor())?;
                if layout.ends_at_margin {
                    // The margin-ending draft already advanced to the output row.
                    newline = b"";
                }
            }
            newline
        } else {
            b"\n"
        };
        self.out.write_all(newline)?;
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
            if edit.is_some() || self.is_legacy_console() {
                self.write_editor_lines(lines)?;
            } else {
                self.out.write_all(lines)?;
            }
        }
        if self.drawn.is_none() {
            self.draw_prompt(active, edit.unwrap_or(("", 0)))?;
        }
        Ok(())
    }

    fn is_legacy_console(&self) -> bool {
        match &self.out {
            Output::Vt(_) => false,
            #[cfg(windows)]
            Output::LegacyWin32(_) => true,
        }
    }

    fn write_editor_lines(&mut self, lines: &[u8]) -> io::Result<()> {
        // A console in delayed-wrap mode can advance on LF without returning
        // to column zero. Start each output line at the left margin explicitly.
        for line in lines.split_inclusive(|&byte| byte == b'\n') {
            if let Some(text) = line.strip_suffix(b"\n") {
                let text = text.strip_suffix(b"\r").unwrap_or(text);
                self.out.write_all(text)?;
                self.out.write_all(b"\r\n")?;
            } else {
                self.out.write_all(line)?;
            }
        }
        Ok(())
    }

    fn draw_prompt(
        &mut self,
        active: Option<&str>,
        (text, cursor): (&str, usize),
    ) -> io::Result<()> {
        let prompt = active.map_or_else(|| "> ".to_owned(), |label| format!("[{label}]> "));
        #[cfg(windows)]
        if let Output::LegacyWin32(out) = &mut self.out {
            let drawn = Drawn {
                prompt,
                text: text.to_owned(),
                cursor,
            };
            out.draw(&drawn)?;
            self.drawn = Some(drawn);
            return Ok(());
        }
        let layout = prompt_layout(&prompt, text, cursor, self.columns());
        self.out.write_all(prompt.as_bytes())?;
        self.out.write_all(text.as_bytes())?;
        if layout.ends_at_margin {
            self.out.write_all(b"\r\n")?;
        }
        layout.cursor().move_from(&mut self.out, layout.end())?;
        self.out.flush()?;
        self.drawn = Some(Drawn {
            prompt,
            text: text.to_owned(),
            cursor,
        });
        Ok(())
    }

    fn clear_prompt(&mut self) -> io::Result<()> {
        if let Some(drawn) = self.drawn.take() {
            #[cfg(windows)]
            if let Output::LegacyWin32(out) = &mut self.out {
                return out.clear(&drawn);
            }
            let layout = drawn.layout(self.columns());
            Position::default().move_from(&mut self.out, layout.cursor())?;
            self.out.write_all(b"\x1b[J")?;
        }
        Ok(())
    }
}

#[cfg(any(windows, test))]
fn legacy_prompt_origin(cursor_y: i16, layout_cursor_row: usize) -> i16 {
    cursor_y
        .saturating_sub(i16::try_from(layout_cursor_row).unwrap_or(i16::MAX))
        .max(0)
}

#[cfg(any(windows, test))]
fn legacy_clear_cells(origin_y: i16, rows: usize, width: i16, height: i16) -> u32 {
    let available = height.saturating_sub(origin_y.max(0)).max(0) as usize;
    rows.min(available).saturating_mul(width.max(0) as usize) as u32
}

#[cfg(any(windows, test))]
fn legacy_cursor_after_draw(
    end_y: i16,
    rows: usize,
    cursor_row: usize,
    cursor_col: usize,
    ends_at_margin: bool,
) -> (i16, i16) {
    // Layout includes the extra blank row when immediate console wrapping has
    // already moved past an exact-margin end. Never advance it a second time.
    let end_row = rows.max(1 + usize::from(ends_at_margin)) - 1;
    let distance = end_row.saturating_sub(cursor_row);
    (
        i16::try_from(cursor_col).unwrap_or(i16::MAX),
        legacy_prompt_origin(end_y, distance),
    )
}

#[cfg(windows)]
mod legacy {
    use super::*;
    use windows_sys::Win32::{
        Foundation::{HANDLE, INVALID_HANDLE_VALUE},
        System::Console::{
            CONSOLE_SCREEN_BUFFER_INFO, COORD, FillConsoleOutputAttribute,
            FillConsoleOutputCharacterW, GetConsoleScreenBufferInfo, GetStdHandle,
            STD_OUTPUT_HANDLE, SetConsoleCursorPosition, WriteConsoleW,
        },
    };

    fn checked(result: i32) -> io::Result<()> {
        if result == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) struct LegacyConsole {
        handle: HANDLE,
    }

    impl LegacyConsole {
        pub(super) fn stdout() -> io::Result<Self> {
            // SAFETY: standard output is borrowed; info validates the console.
            let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let console = Self { handle };
            console.info()?;
            Ok(console)
        }

        fn info(&self) -> io::Result<CONSOLE_SCREEN_BUFFER_INFO> {
            let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
            // SAFETY: borrowed console handle and writable output structure.
            checked(unsafe { GetConsoleScreenBufferInfo(self.handle, &mut info) })?;
            Ok(info)
        }

        fn position(&self, x: i16, y: i16) -> io::Result<()> {
            // SAFETY: coordinates are derived from this buffer's current size.
            checked(unsafe { SetConsoleCursorPosition(self.handle, COORD { X: x, Y: y }) })
        }

        pub(super) fn write_text(&mut self, text: &str) -> io::Result<()> {
            let units: Vec<u16> = text.encode_utf16().collect();
            let mut rest = units.as_slice();
            while !rest.is_empty() {
                let length = u32::try_from(rest.len()).map_err(io::Error::other)?;
                let mut written = 0;
                // SAFETY: UTF-16 input and writable count live across the call.
                checked(unsafe {
                    WriteConsoleW(
                        self.handle,
                        rest.as_ptr(),
                        length,
                        &mut written,
                        std::ptr::null(),
                    )
                })?;
                if written == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "console wrote no text",
                    ));
                }
                rest = &rest[written as usize..];
            }
            Ok(())
        }

        pub(super) fn clear(&mut self, drawn: &Drawn) -> io::Result<()> {
            let info = self.info()?;
            let layout = drawn.layout(info.dwSize.X as usize);
            let origin = legacy_prompt_origin(info.dwCursorPosition.Y, layout.cursor_row);
            let cells = legacy_clear_cells(origin, layout.rows, info.dwSize.X, info.dwSize.Y);
            let coord = COORD { X: 0, Y: origin };
            self.position(0, origin)?;
            let mut written = 0;
            // SAFETY: the fill range is bounded by the live console buffer.
            checked(unsafe {
                FillConsoleOutputCharacterW(
                    self.handle,
                    u16::from(b' '),
                    cells,
                    coord,
                    &mut written,
                )
            })?;
            checked(unsafe {
                FillConsoleOutputAttribute(
                    self.handle,
                    info.wAttributes,
                    cells,
                    coord,
                    &mut written,
                )
            })?;
            self.position(0, origin)
        }

        pub(super) fn draw(&mut self, drawn: &Drawn) -> io::Result<()> {
            let layout = drawn.layout(self.info()?.dwSize.X as usize);
            self.write_text(&drawn.prompt)?;
            self.write_text(&drawn.text)?;
            let end = self.info()?.dwCursorPosition;
            let (x, y) = legacy_cursor_after_draw(
                end.Y,
                layout.rows,
                layout.cursor_row,
                layout.cursor_col,
                layout.ends_at_margin,
            );
            self.position(x, y)
        }

        pub(super) fn commit(&mut self, drawn: Option<&Drawn>) -> io::Result<()> {
            if let Some(drawn) = drawn {
                let info = self.info()?;
                let layout = drawn.layout(info.dwSize.X as usize);
                let origin = legacy_prompt_origin(info.dwCursorPosition.Y, layout.cursor_row);
                let end_y = (usize::from(origin as u16) + layout.rows - 1)
                    .min(info.dwSize.Y.saturating_sub(1) as usize)
                    as i16;
                self.position(layout.end_col as i16, end_y)?;
                if layout.ends_at_margin {
                    return Ok(());
                }
            }
            self.write_text("\r\n")
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use windows_sys::Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE},
            Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE},
            System::Console::{
                AllocConsole, CONSOLE_TEXTMODE_BUFFER, CreateConsoleScreenBuffer,
                ENABLE_PROCESSED_OUTPUT, ENABLE_WRAP_AT_EOL_OUTPUT, FreeConsole,
                ReadConsoleOutputCharacterW, STD_ERROR_HANDLE, STD_INPUT_HANDLE, SetConsoleMode,
                SetStdHandle,
            },
        };

        struct Attachment(bool);
        impl Drop for Attachment {
            fn drop(&mut self) {
                if self.0 {
                    // SAFETY: only detach the console this test process allocated.
                    unsafe { FreeConsole() };
                }
            }
        }

        #[test]
        fn native_legacy_buffer_preserves_unicode_drafts_clear_wrap_and_scroll() {
            // The inactive screen buffer never replaces the desktop's active
            // buffer or changes another process's console modes.
            let handles = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
                .map(|kind| (kind, unsafe { GetStdHandle(kind) }));
            let _attachment = Attachment(unsafe { AllocConsole() } != 0);
            for (kind, handle) in handles {
                checked(unsafe { SetStdHandle(kind, handle) }).unwrap();
            }
            let handle = unsafe {
                CreateConsoleScreenBuffer(
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    CONSOLE_TEXTMODE_BUFFER,
                    std::ptr::null(),
                )
            };
            assert_ne!(
                handle,
                INVALID_HANDLE_VALUE,
                "{}",
                io::Error::last_os_error()
            );
            let _owned = unsafe { OwnedHandle::from_raw_handle(handle) };
            checked(unsafe {
                SetConsoleMode(handle, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT)
            })
            .unwrap();
            let console = LegacyConsole { handle };
            let info = console.info().unwrap();
            let width = info.dwSize.X as usize;
            let height = info.dwSize.Y;
            assert!(width > 4 && height > 4);
            console.position(0, height - 2).unwrap();
            let mut terminal = Terminal {
                out: Output::<Vec<u8>>::LegacyWin32(console),
                mode: Mode::Interactive,
                columns: Box::new(move || Some(width)),
                drawn: None,
            };
            let text = "\u{42f}".repeat(width * 2 + 3);
            terminal.redraw_prompt(None, (&text, 4)).unwrap();
            let read = || {
                let mut buffer = vec![0u16; width * height as usize];
                let mut count = 0;
                checked(unsafe {
                    ReadConsoleOutputCharacterW(
                        handle,
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                        COORD { X: 0, Y: 0 },
                        &mut count,
                    )
                })
                .unwrap();
                String::from_utf16(&buffer[..count as usize]).unwrap()
            };
            assert!(read().contains(&format!("> {text}")));
            terminal
                .show_with_edit(b"Incoming\n", None, Some((&text, 4)))
                .unwrap();
            let buffer = read();
            assert_eq!(buffer.matches(&format!("> {text}")).count(), 1);
            assert!(buffer.contains("Incoming"));
            let Output::LegacyWin32(console) = &terminal.out else {
                unreachable!()
            };
            let cursor = console.info().unwrap().dwCursorPosition;
            assert_eq!((cursor.X, cursor.Y), (4, height - 3));
            terminal.redraw_prompt(None, ("\u{42f}", 2)).unwrap();
            let buffer = read();
            assert_eq!(
                buffer.matches("\u{42f}").count(),
                1,
                "old wrapped text must be erased"
            );
            terminal.commit_input().unwrap();
            let margin = "x".repeat(width - 2);
            terminal.redraw_prompt(None, (&margin, 0)).unwrap();
            let Output::LegacyWin32(console) = &terminal.out else {
                unreachable!()
            };
            let before = console.info().unwrap().dwCursorPosition;
            terminal.commit_input().unwrap();
            let Output::LegacyWin32(console) = &terminal.out else {
                unreachable!()
            };
            let after = console.info().unwrap().dwCursorPosition;
            assert_eq!(after.X, 0);
            assert_eq!(after.Y, (before.Y + 1).min(height - 1));
            assert!(read().contains(&format!("> {margin}")));
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) struct Screen {
        columns: usize,
        cells: Vec<Vec<String>>,
        pub(crate) cursor: (usize, usize),
        pub(super) pending_wrap: bool,
        pub(super) translate_newlines: bool,
    }

    impl Screen {
        pub(crate) fn new(columns: usize) -> Self {
            Self {
                columns,
                cells: vec![vec![" ".into(); columns]; 24],
                cursor: (0, 0),
                pending_wrap: false,
                translate_newlines: true,
            }
        }

        fn line_feed(&mut self) {
            self.cursor.0 += 1;
            self.pending_wrap = false;
            if self.cursor.0 == self.cells.len() {
                self.cells.rotate_left(1);
                self.cursor.0 -= 1;
                self.cells[self.cursor.0].fill(" ".into());
            }
        }

        fn print(&mut self, ch: char) {
            // The width cases exercised below, independent of the renderer.
            let width = match ch {
                '\u{0301}' => 0,
                '界' => 2,
                _ => 1,
            };
            let (row, col) = self.cursor;
            if width == 0 {
                let base = if self.pending_wrap { col } else { col - 1 };
                self.cells[row][base].push(ch);
                return;
            }
            if self.pending_wrap || col + width > self.columns {
                self.line_feed();
                self.cursor.1 = 0;
            }
            let (row, col) = self.cursor;
            self.cells[row][col] = ch.to_string();
            if width == 2 {
                self.cells[row][col + 1].clear();
            }
            let next = col + width;
            self.pending_wrap = next == self.columns;
            self.cursor.1 = next.min(self.columns - 1);
        }

        pub(crate) fn apply(&mut self, bytes: &[u8]) {
            let mut input = std::str::from_utf8(bytes).unwrap().chars();
            while let Some(ch) = input.next() {
                match ch {
                    '\r' => {
                        self.cursor.1 = 0;
                        self.pending_wrap = false;
                    }
                    '\n' => {
                        if self.translate_newlines {
                            self.cursor.1 = 0;
                        }
                        self.line_feed();
                    }
                    '\x1b' => {
                        assert_eq!(input.next(), Some('['));
                        let mut parameter = String::new();
                        let command = loop {
                            let ch = input.next().unwrap();
                            if !ch.is_ascii_digit() {
                                break ch;
                            }
                            parameter.push(ch);
                        };
                        self.control(command, parameter.parse().ok());
                    }
                    _ => self.print(ch),
                }
            }
        }

        fn control(&mut self, command: char, parameter: Option<usize>) {
            let (row, col) = self.cursor;
            let distance = parameter.unwrap_or(1);
            self.pending_wrap = false;
            match command {
                'A' => self.cursor.0 = row.saturating_sub(distance),
                'B' => self.cursor.0 = (row + distance).min(self.cells.len() - 1),
                'C' => self.cursor.1 = (col + distance).min(self.columns - 1),
                'D' => self.cursor.1 = col.saturating_sub(distance),
                'J' => {
                    self.cells[row][col..].fill(" ".into());
                    for line in &mut self.cells[row + 1..] {
                        line.fill(" ".into());
                    }
                }
                'K' if parameter == Some(2) => self.cells[row].fill(" ".into()),
                'K' => self.cells[row][col..].fill(" ".into()),
                _ => panic!("unexpected terminal command {parameter:?} {command}"),
            }
        }

        pub(super) fn row(&self, row: usize) -> String {
            self.cells[row].concat()
        }

        pub(crate) fn rows(&self) -> impl Iterator<Item = String> + '_ {
            self.cells.iter().map(|line| line.concat())
        }

        pub(super) fn draft_text(&self, expected: &str) {
            let visible: String = self.rows().collect();
            assert_eq!(visible.trim_end(), expected.trim_end());
        }

        pub(super) fn draft(&self, expected: &str, row: usize, col: usize) {
            self.draft_text(expected);
            assert_eq!(self.cursor, (row, col));
            assert!(!self.pending_wrap);
        }

        pub(super) fn reflow_draft(&mut self, columns: usize) {
            // This test reflows one ASCII logical line, with no preceding output.
            let text: String = self.rows().collect();
            let offset = self.cursor.0 * self.columns + self.cursor.1;
            *self = Self::new(columns);
            self.apply(text.trim_end().as_bytes());
            self.cursor = (offset / columns, offset % columns);
            self.pending_wrap = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::Screen;
    use super::*;
    use crate::prompt::{EditAction, Key, PromptEditor};
    use std::cell::Cell;
    use std::rc::Rc;

    #[test]
    fn local_markers_and_background_diagnostics_keep_command_errors_distinct() {
        let mut marker = Vec::new();
        kit_ready(&mut marker).unwrap();
        assert_eq!(marker, b"kit-ready\n");
        let background = b"ready\nerror: publish-rejected retained text\n[warning] local path\n";
        let mut desktop = Vec::new();
        background_output(&mut desktop, true, background).unwrap();
        assert_eq!(
            desktop,
            b"ready\ndiagnostic\tpublish-rejected retained text\ndiagnostic\tlocal path\n"
        );
        let mut ordinary = Vec::new();
        background_output(&mut ordinary, false, background).unwrap();
        assert_eq!(ordinary, background);
        let mut immediate = Vec::new();
        command_error(
            &mut immediate,
            Mode::Plain,
            "network-starting",
            "Text retained.",
        )
        .unwrap();
        assert_eq!(immediate, b"error: network-starting Text retained.\n");
        let mut escaped = Vec::new();
        asynchronous_diagnostic(
            &mut escaped,
            Mode::Plain,
            "network-configuration bad\nready",
        )
        .unwrap();
        assert_eq!(escaped, b"diagnostic\tnetwork-configuration bad\\nready\n");
    }

    const LABEL: &str = "747eb2ab";
    const PROMPT: &str = "[747eb2ab]> ";
    const SENTENCE: &str = "Длинное сообщение в чате должно переноситься на следующую строку, \
        сохраняя введённый текст и показывая курсор в том месте, где продолжается правка.";

    fn replay(terminal: &mut Terminal<Vec<u8>>, screen: &mut Screen) {
        match &mut terminal.out {
            Output::Vt(out) => screen.apply(&std::mem::take(out)),
            #[cfg(windows)]
            Output::LegacyWin32(_) => unreachable!(),
        }
    }

    fn terminal_at(columns: usize) -> Terminal<Vec<u8>> {
        Terminal::new(
            Vec::new(),
            Mode::Interactive,
            Box::new(move || Some(columns)),
        )
    }

    #[test]
    fn legacy_origin_and_clear_ranges_stay_inside_the_buffer() {
        assert_eq!(legacy_prompt_origin(10, 0), 10);
        assert_eq!(legacy_prompt_origin(10, 3), 7);
        assert_eq!(legacy_prompt_origin(1, 3), 0);
        assert_eq!(legacy_prompt_origin(20, usize::MAX), 0);
        assert_eq!(legacy_clear_cells(7, 3, 80, 25), 240);
        assert_eq!(legacy_clear_cells(23, 3, 80, 25), 160);
        assert_eq!(legacy_clear_cells(25, 3, 80, 25), 0);
        assert_eq!(legacy_clear_cells(0, usize::MAX, 80, 25), 2000);
    }

    #[test]
    fn legacy_cursor_uses_real_end_position_after_wrap_and_scroll() {
        for (text, cursor, width, end_y, expected) in [
            ("abc", 1, 20, 10, (3, 10)),
            (
                "\u{42f}\u{42f}\u{42f}\u{42f}\u{42f}\u{42f}\u{42f}\u{42f}\u{42f}\u{42f}\u{42f}",
                18,
                10,
                11,
                (1, 11),
            ),
            ("12345678", 0, 10, 11, (2, 10)),
            ("12345678", 8, 10, 11, (0, 11)),
            ("123456789012345678901", 4, 10, 24, (6, 22)),
        ] {
            let layout = prompt_layout("> ", text, cursor, width);
            assert_eq!(
                legacy_cursor_after_draw(
                    end_y,
                    layout.rows,
                    layout.cursor_row,
                    layout.cursor_col,
                    layout.ends_at_margin
                ),
                expected
            );
        }
    }

    fn type_key(
        terminal: &mut Terminal<Vec<u8>>,
        screen: &mut Screen,
        editor: &mut PromptEditor,
        key: Key,
    ) {
        assert_eq!(editor.apply(key), EditAction::Redraw);
        terminal.redraw_prompt(Some(LABEL), editor.edit()).unwrap();
        replay(terminal, screen);
    }

    #[test]
    fn typing_past_the_right_margin_shows_one_copy_of_the_line() {
        let sentence: String = SENTENCE
            .chars()
            .chain(std::iter::repeat('.'))
            .take(150)
            .collect();
        assert_eq!(sentence.chars().count(), 150);
        for columns in [20, 40, 80] {
            let mut terminal = terminal_at(columns);
            let mut screen = Screen::new(columns);
            let mut editor = PromptEditor::default();
            terminal.show(b"", Some(LABEL)).unwrap();
            replay(&mut terminal, &mut screen);
            let mut expected = PROMPT.to_owned();
            for (index, ch) in sentence.chars().enumerate() {
                type_key(&mut terminal, &mut screen, &mut editor, Key::Char(ch));
                expected.push(ch);
                let cells = PROMPT.len() + index + 1;
                screen.draft_text(&expected);
                let (row, col) = screen.cursor;
                let offset = row * columns + col + usize::from(screen.pending_wrap);
                assert_eq!(offset, cells);
            }
        }
    }

    #[test]
    fn text_ending_exactly_at_the_margin_keeps_one_copy() {
        let mut terminal = terminal_at(20);
        let mut screen = Screen::new(20);
        let mut editor = PromptEditor::default();
        for ch in "1234567".chars() {
            type_key(&mut terminal, &mut screen, &mut editor, Key::Char(ch));
        }
        for (ch, text, col) in [
            ('8', "12345678", 0),
            ('9', "123456789", 1),
            ('0', "1234567890", 2),
        ] {
            type_key(&mut terminal, &mut screen, &mut editor, Key::Char(ch));
            screen.draft(&format!("{PROMPT}{text}"), 1, col);
        }
    }

    #[test]
    fn submitting_a_margin_ending_draft_uses_the_next_row_for_output() {
        let text = "12345678";
        for cursor in [0, text.len()] {
            let mut terminal = terminal_at(20);
            let mut screen = Screen::new(20);
            screen.translate_newlines = false;
            terminal.redraw_prompt(Some(LABEL), (text, cursor)).unwrap();
            terminal.commit_input().unwrap();
            terminal
                .show_with_edit(b"Command output\n", None, Some(("", 0)))
                .unwrap();
            replay(&mut terminal, &mut screen);
            assert_eq!(screen.row(0), format!("{PROMPT}{text}"));
            assert_eq!(screen.row(1).trim_end(), "Command output");
            assert_eq!(screen.row(2).trim_end(), ">");
        }
    }

    #[test]
    fn cursor_moves_and_edits_cross_wrapped_rows() {
        let mut terminal = terminal_at(20);
        let mut screen = Screen::new(20);
        let mut editor = PromptEditor::default();
        let text = "012345678901234567890123456789";
        for ch in text.chars() {
            editor.apply(Key::Char(ch));
        }
        for (key, row, col) in [
            (Key::Left, 2, 1),
            (Key::Left, 2, 0),
            (Key::Left, 1, 19),
            (Key::Right, 2, 0),
            (Key::Home, 0, 12),
            (Key::End, 2, 2),
            (Key::Left, 2, 1),
            (Key::Left, 2, 0),
        ] {
            type_key(&mut terminal, &mut screen, &mut editor, key);
            screen.draft(&format!("{PROMPT}{text}"), row, col);
        }
        type_key(&mut terminal, &mut screen, &mut editor, Key::Backspace);
        screen.draft(&format!("{PROMPT}01234567890123456789012345689"), 1, 19);
        type_key(&mut terminal, &mut screen, &mut editor, Key::Char('Я'));
        screen.draft(&format!("{PROMPT}012345678901234567890123456Я89"), 2, 0);
    }

    #[test]
    fn a_message_arriving_over_a_wrapped_draft_keeps_one_draft() {
        let mut terminal = terminal_at(20);
        let mut screen = Screen::new(20);
        screen.translate_newlines = false;
        let text = "012345678901234567890123456789";
        terminal.redraw_prompt(Some(LABEL), (text, 9)).unwrap();
        replay(&mut terminal, &mut screen);
        terminal
            .show_with_edit(b"New message\n", Some(LABEL), Some((text, 9)))
            .unwrap();
        replay(&mut terminal, &mut screen);
        assert_eq!(screen.row(0).trim_end(), "New message");
        assert_eq!(screen.row(1), format!("{PROMPT}01234567"));
        assert_eq!(screen.row(2), "89012345678901234567");
        assert_eq!(screen.row(3).trim_end(), "89");
        assert!(screen.row(4).trim_end().is_empty());
        assert_eq!(screen.cursor, (2, 1));
    }

    #[test]
    fn enter_in_the_middle_of_a_wrapped_draft_keeps_every_row() {
        let mut terminal = terminal_at(20);
        let mut screen = Screen::new(20);
        screen.translate_newlines = false;
        let mut editor = PromptEditor::default();
        let text = "012345678901234567890123456789";
        for ch in text.chars() {
            editor.apply(Key::Char(ch));
        }
        terminal.redraw_prompt(Some(LABEL), editor.edit()).unwrap();
        replay(&mut terminal, &mut screen);
        type_key(&mut terminal, &mut screen, &mut editor, Key::Home);
        assert_eq!(screen.cursor, (0, PROMPT.len()));
        assert_eq!(editor.apply(Key::Enter), EditAction::Submit(text.into()));
        terminal.commit_input().unwrap();
        terminal
            .show_with_edit(b"Command output\n", None, Some(editor.edit()))
            .unwrap();
        replay(&mut terminal, &mut screen);
        assert_eq!(screen.row(0), format!("{PROMPT}01234567"));
        assert_eq!(screen.row(1), "89012345678901234567");
        assert_eq!(screen.row(2).trim_end(), "89");
        assert_eq!(screen.row(3).trim_end(), "Command output");
        assert_eq!(screen.row(4).trim_end(), ">");
    }

    #[test]
    fn shrinking_or_deleting_a_wrapped_draft_leaves_no_stale_rows() {
        let mut terminal = terminal_at(20);
        let mut screen = Screen::new(20);
        let mut editor = PromptEditor::default();
        let text = "012345678901234567890123456789";
        for ch in text.chars() {
            type_key(&mut terminal, &mut screen, &mut editor, Key::Char(ch));
        }
        for end in (7..text.len()).rev() {
            type_key(&mut terminal, &mut screen, &mut editor, Key::Backspace);
            let cells = PROMPT.len() + end;
            screen.draft(&format!("{PROMPT}{}", &text[..end]), cells / 20, cells % 20);
        }
        for ch in text.chars() {
            type_key(&mut terminal, &mut screen, &mut editor, Key::Char(ch));
        }
        type_key(&mut terminal, &mut screen, &mut editor, Key::CtrlU);
        screen.draft(PROMPT, 0, PROMPT.len());
    }

    #[test]
    fn a_width_change_between_draws_clears_from_the_first_row() {
        let columns = Rc::new(Cell::new(80));
        let mut terminal = Terminal::new(
            Vec::new(),
            Mode::Interactive,
            Box::new({
                let columns = Rc::clone(&columns);
                move || Some(columns.get())
            }),
        );
        let mut screen = Screen::new(80);
        let text = "0123456789".repeat(10);
        terminal
            .redraw_prompt(Some(LABEL), (&text, text.len()))
            .unwrap();
        replay(&mut terminal, &mut screen);
        screen.draft(&format!("{PROMPT}{text}"), 1, 32);
        screen.reflow_draft(40);
        columns.set(40);
        terminal
            .redraw_prompt(Some(LABEL), (&text, text.len()))
            .unwrap();
        replay(&mut terminal, &mut screen);
        screen.draft(&format!("{PROMPT}{text}"), 2, 32);
    }

    #[test]
    fn wide_and_combining_characters_use_their_display_width() {
        let mut terminal = terminal_at(15);
        let mut screen = Screen::new(15);
        let text = "ab界e\u{301}界";
        terminal.redraw_prompt(Some(LABEL), (text, 5)).unwrap();
        replay(&mut terminal, &mut screen);
        assert_eq!(screen.row(0), format!("{PROMPT}ab "));
        assert_eq!(screen.row(1).trim_end(), "界e\u{301}界");
        assert!(screen.row(2).trim_end().is_empty());
        assert_eq!(screen.cursor, (1, 2));
        terminal.redraw_prompt(Some(LABEL), (text, 8)).unwrap();
        replay(&mut terminal, &mut screen);
        assert_eq!(screen.cursor, (1, 3));
    }

    #[test]
    fn display_width_counts_columns_instead_of_chars_or_bytes() {
        for (ch, width) in [
            ('a', 1),
            ('Я', 1),
            ('界', 2),
            ('🙂', 2),
            ('\u{301}', 0),
            ('\u{200d}', 0),
        ] {
            assert_eq!(display_columns(ch), width, "{ch:?}");
        }
        assert_eq!(display_width("aЯ界🙂e\u{301}\u{200d}"), 7);
    }

    #[test]
    fn prompt_layout_wraps_a_wide_char_that_does_not_fit() {
        assert_eq!(
            prompt_layout("> ", "a界", "a界".len(), 4),
            Layout {
                rows: 2,
                cursor_row: 1,
                cursor_col: 2,
                end_col: 2,
                ends_at_margin: false,
            },
        );
        assert_eq!(
            prompt_layout("> ", "界\u{301}", "界".len(), 4),
            Layout {
                rows: 2,
                cursor_row: 1,
                cursor_col: 0,
                end_col: 0,
                ends_at_margin: true,
            },
        );
        assert_eq!(
            prompt_layout("> ", "界a", "界".len(), 1),
            Layout {
                rows: 5,
                cursor_row: 3,
                cursor_col: 0,
                end_col: 0,
                ends_at_margin: true,
            },
        );
    }

    #[test]
    fn an_unavailable_terminal_width_defaults_to_eighty_columns() {
        for fallback in [None, Some(0)] {
            let mut terminal =
                Terminal::new(Vec::new(), Mode::Interactive, Box::new(move || fallback));
            let mut screen = Screen::new(80);
            let text = "X".repeat(70);
            terminal
                .redraw_prompt(Some(LABEL), (&text, text.len()))
                .unwrap();
            replay(&mut terminal, &mut screen);
            screen.draft(&format!("{PROMPT}{text}"), 1, 2);
        }
    }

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
        message(
            &mut lines,
            Mode::Plain,
            "12:00",
            "Friend: A",
            true,
            true,
            "hello",
        )
        .unwrap();
        message(
            &mut lines,
            Mode::Plain,
            "12:00",
            "Friend",
            false,
            false,
            "A: hello\r\n\x1b",
        )
        .unwrap();
        let mut terminal = Terminal::new(
            Spy::default(),
            Mode::Plain,
            Box::new(|| panic!("plain output must not measure the terminal")),
        );
        terminal.show(b"", Some("Friend")).unwrap();
        terminal.show(&lines, Some("Friend")).unwrap();
        #[cfg(not(windows))]
        let Output::Vt(out) = &terminal.out;
        #[cfg(windows)]
        let out = match &terminal.out {
            Output::Vt(out) => out,
            #[cfg(windows)]
            Output::LegacyWin32(_) => unreachable!(),
        };
        assert_eq!(out.flushes, 1);
        assert_eq!(
            out.bytes,
            b"[12:00] \"Friend: A\": hello\n[12:00] Friend: A: hello\\r\\n \n"
        );
    }

    #[test]
    fn interactive_notice_reprints_the_active_prompt() {
        let mut terminal = terminal_at(80);
        let mut screen = Screen::new(80);
        terminal.show(b"Connecting...\n", Some("ark")).unwrap();
        let mut lines = Vec::new();
        message(
            &mut lines,
            Mode::Interactive,
            "12:00",
            "bob",
            true,
            true,
            "hi",
        )
        .unwrap();
        terminal.show(&lines, Some("ark")).unwrap();
        replay(&mut terminal, &mut screen);
        assert_eq!(screen.row(0).trim_end(), "Connecting...");
        assert_eq!(
            screen.row(1).trim_end(),
            "[12:00] [new in bob] bob (earlier message, arrived late): hi"
        );
        assert_eq!(screen.row(2).trim_end(), "[ark]>");
        assert_eq!(screen.cursor, (2, 7));
    }

    #[test]
    fn interactive_message_reprints_the_draft_at_its_cursor() {
        let mut terminal = terminal_at(80);
        let mut screen = Screen::new(80);
        terminal.show(b"", Some("ark")).unwrap();
        terminal.redraw_prompt(Some("ark"), ("hélo", 3)).unwrap();
        let mut lines = Vec::new();
        message(
            &mut lines,
            Mode::Interactive,
            "12:00",
            "bob",
            true,
            false,
            "hi",
        )
        .unwrap();
        terminal
            .show_with_edit(&lines, Some("ark"), Some(("hélo", 3)))
            .unwrap();
        replay(&mut terminal, &mut screen);
        assert_eq!(screen.row(0).trim_end(), "[12:00] [new in bob] bob: hi");
        assert_eq!(screen.row(1).trim_end(), "[ark]> hélo");
        assert_eq!(screen.cursor, (1, 9));
        terminal.commit_input().unwrap();
        replay(&mut terminal, &mut screen);
        assert_eq!(screen.row(1).trim_end(), "[ark]> hélo");
        assert_eq!(screen.cursor, (2, 0));
    }

    #[test]
    fn live_conversation_notice_redraws_the_new_active_prompt() {
        let mut terminal = terminal_at(80);
        let mut screen = Screen::new(80);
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
        replay(&mut terminal, &mut screen);
        assert_eq!(
            screen.row(0).trim_end(),
            "Conversation abababab [Bob]: Ready to chat; awaiting peer genesis."
        );
        assert_eq!(screen.row(1).trim_end(), "[Bob]>");
        assert_eq!(screen.cursor, (1, 7));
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
