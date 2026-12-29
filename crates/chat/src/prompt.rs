#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Backspace,
    Delete,
    Enter,
    Char(char),
    CtrlA,
    CtrlE,
    CtrlU,
    CtrlW,
    CtrlC,
    CtrlD,
}

pub enum InputEvent {
    Line(String),
    Key(Key),
    Eof,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EditAction {
    Redraw,
    Submit(String),
    Interrupt,
    Eof,
    Noop,
}

#[derive(Default)]
pub struct PromptEditor {
    buffer: String,
    cursor: usize,
    history: Vec<String>,
    history_index: Option<usize>,
    draft: String,
}

impl PromptEditor {
    pub fn edit(&self) -> (&str, usize) {
        (&self.buffer, self.cursor)
    }

    pub fn apply(&mut self, key: Key) -> EditAction {
        match key {
            Key::Up => self.older_history(),
            Key::Down => self.newer_history(),
            Key::Left => self.move_cursor(self.previous_char()),
            Key::Right => self.move_cursor(self.next_char()),
            Key::Home | Key::CtrlA => self.move_cursor(0),
            Key::End | Key::CtrlE => self.move_cursor(self.buffer.len()),
            Key::Char(ch) if !ch.is_control() => {
                self.buffer.insert(self.cursor, ch);
                self.cursor += ch.len_utf8();
                self.history_index = None;
                EditAction::Redraw
            }
            Key::Backspace => self.erase(self.previous_char(), self.cursor),
            Key::CtrlD if self.buffer.is_empty() => EditAction::Eof,
            Key::Delete | Key::CtrlD => self.erase(self.cursor, self.next_char()),
            Key::CtrlU => self.erase(0, self.cursor),
            Key::CtrlW => {
                let before = self.buffer[..self.cursor].trim_end();
                let start = before
                    .rfind(char::is_whitespace)
                    .map_or(0, |index| before.ceil_char_boundary(index + 1));
                self.erase(start, self.cursor)
            }
            Key::Enter => self.submit(),
            Key::CtrlC => EditAction::Interrupt,
            Key::Char(_) => EditAction::Noop,
        }
    }

    fn older_history(&mut self) -> EditAction {
        let index = match self.history_index {
            Some(0) => return EditAction::Noop,
            Some(index) => index - 1,
            None if self.history.is_empty() => return EditAction::Noop,
            None => {
                self.draft.clone_from(&self.buffer);
                self.history.len() - 1
            }
        };
        self.recall(index)
    }

    fn newer_history(&mut self) -> EditAction {
        match self.history_index {
            None => EditAction::Noop,
            Some(index) if index + 1 < self.history.len() => self.recall(index + 1),
            Some(_) => {
                self.history_index = None;
                self.buffer = std::mem::take(&mut self.draft);
                self.cursor = self.buffer.len();
                EditAction::Redraw
            }
        }
    }

    fn recall(&mut self, index: usize) -> EditAction {
        self.buffer.clone_from(&self.history[index]);
        self.history_index = Some(index);
        self.cursor = self.buffer.len();
        EditAction::Redraw
    }

    fn previous_char(&self) -> usize {
        self.buffer
            .floor_char_boundary(self.cursor.saturating_sub(1))
    }

    fn next_char(&self) -> usize {
        self.buffer.ceil_char_boundary(self.cursor + 1)
    }

    fn move_cursor(&mut self, cursor: usize) -> EditAction {
        if self.cursor == cursor {
            return EditAction::Noop;
        }
        self.cursor = cursor;
        EditAction::Redraw
    }

    fn erase(&mut self, start: usize, end: usize) -> EditAction {
        if start == end {
            return EditAction::Noop;
        }
        self.buffer.drain(start..end);
        self.cursor = start;
        self.history_index = None;
        EditAction::Redraw
    }

    fn submit(&mut self) -> EditAction {
        let line = std::mem::take(&mut self.buffer);
        self.cursor = 0;
        self.draft.clear();
        self.history_index = None;
        if !line.trim().is_empty() && self.history.last() != Some(&line) {
            self.history.push(line.clone());
        }
        EditAction::Submit(line)
    }
}

fn control_key(byte: u8) -> Option<Key> {
    match byte {
        b'\r' | b'\n' => Some(Key::Enter),
        0x08 | 0x7f => Some(Key::Backspace),
        0x01 => Some(Key::CtrlA),
        0x05 => Some(Key::CtrlE),
        0x15 => Some(Key::CtrlU),
        0x17 => Some(Key::CtrlW),
        0x03 => Some(Key::CtrlC),
        0x04 => Some(Key::CtrlD),
        _ => None,
    }
}

#[cfg(unix)]
#[derive(Default)]
enum Escape {
    #[default]
    Ground,
    Start,
    Csi(Option<u8>),
    Ss3,
    SkipSequence,
    Intermediate,
    String {
        bell: bool,
        escaped: bool,
    },
}

#[cfg(unix)]
#[derive(Default)]
struct KeyParser {
    escape: Escape,
    utf8: [u8; 4],
    utf8_len: usize,
}

#[cfg(unix)]
impl KeyParser {
    fn feed(&mut self, byte: u8) -> Option<Key> {
        let state = std::mem::take(&mut self.escape);
        if matches!(state, Escape::Ground) {
            return self.text(byte);
        }
        if byte == 0x03 {
            return Some(Key::CtrlC);
        }
        if let Escape::String { bell, escaped } = state {
            if !(escaped && byte == b'\\' || bell && byte == 0x07) {
                self.escape = Escape::String {
                    bell,
                    escaped: byte == 0x1b,
                };
            }
            return None;
        }
        if byte == 0x1b {
            self.escape = Escape::Start;
            return None;
        }
        if byte.is_ascii_control() {
            return control_key(byte);
        }
        match state {
            Escape::Start => {
                self.escape = match byte {
                    b'[' => Escape::Csi(None),
                    b'O' => Escape::Ss3,
                    b']' | b'P' | b'X' | b'^' | b'_' => Escape::String {
                        bell: byte == b']',
                        escaped: false,
                    },
                    0x20..=0x2f => Escape::Intermediate,
                    _ => Escape::Ground,
                };
            }
            // The Linux console encodes F1-F5 as ESC [ [ A through E.
            Escape::Csi(None) if byte == b'[' => self.escape = Escape::SkipSequence,
            Escape::Csi(parameter) if (0x40..=0x7e).contains(&byte) => {
                return Self::sequence(parameter, byte);
            }
            Escape::Ss3 if (0x40..=0x7e).contains(&byte) => {
                return Self::sequence(None, byte);
            }
            Escape::Csi(None) if byte.is_ascii_digit() => {
                self.escape = Escape::Csi(Some(byte));
            }
            Escape::Csi(_) | Escape::Ss3 | Escape::SkipSequence
                if (0x20..=0x3f).contains(&byte) =>
            {
                self.escape = Escape::SkipSequence;
            }
            Escape::Intermediate if (0x20..=0x2f).contains(&byte) => {
                self.escape = Escape::Intermediate;
            }
            _ => {}
        }
        None
    }

    fn sequence(parameter: Option<u8>, byte: u8) -> Option<Key> {
        match (parameter, byte) {
            (None, b'A') => Some(Key::Up),
            (None, b'B') => Some(Key::Down),
            (None, b'C') => Some(Key::Right),
            (None, b'D') => Some(Key::Left),
            (None, b'H') | (Some(b'1'), b'~') => Some(Key::Home),
            (None, b'F') | (Some(b'4'), b'~') => Some(Key::End),
            (Some(b'3'), b'~') => Some(Key::Delete),
            _ => None,
        }
    }

    fn text(&mut self, byte: u8) -> Option<Key> {
        if byte & 0xc0 != 0x80 {
            self.utf8_len = 0;
        }
        match byte {
            0x1b => {
                self.escape = Escape::Start;
                return None;
            }
            0x00..=0x1f | 0x7f => return control_key(byte),
            0x20..=0x7e => return Some(Key::Char(char::from(byte))),
            _ => {}
        }
        self.utf8[self.utf8_len] = byte;
        self.utf8_len += 1;
        let key = match std::str::from_utf8(&self.utf8[..self.utf8_len]) {
            Ok(text) => text.chars().next().map(Key::Char),
            Err(error) if error.error_len().is_none() => return None,
            Err(_) => None,
        };
        self.utf8_len = 0;
        key
    }
}

#[cfg(unix)]
pub use unix::TerminalInput;
#[cfg(unix)]
pub use unix::terminal_columns;

#[cfg(unix)]
mod unix {
    use super::{InputEvent, Key, KeyParser};
    use std::collections::VecDeque;
    use std::io;

    pub fn terminal_columns() -> Option<usize> {
        // SAFETY: ioctl writes to the live winsize storage with TIOCGWINSZ.
        unsafe {
            let mut size = std::mem::zeroed::<libc::winsize>();
            (libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) == 0)
                .then_some(usize::from(size.ws_col))
        }
    }

    struct RawMode(libc::termios);

    impl RawMode {
        fn enter() -> io::Result<Self> {
            // SAFETY: stdin is a terminal; both termios pointers refer to
            // initialized, live storage for the duration of these calls.
            unsafe {
                let mut original = std::mem::zeroed::<libc::termios>();
                if libc::tcgetattr(libc::STDIN_FILENO, &mut original) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut raw = original;
                raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
                raw.c_iflag &= !libc::IXON;
                raw.c_cc[libc::VMIN] = 1;
                raw.c_cc[libc::VTIME] = 0;
                if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self(original))
            }
        }
    }

    impl Drop for RawMode {
        fn drop(&mut self) {
            // SAFETY: The saved settings came from this same descriptor.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0);
            }
        }
    }

    pub struct TerminalInput {
        _raw_mode: RawMode,
        parser: KeyParser,
        pending: VecDeque<Key>,
    }

    impl TerminalInput {
        pub fn uses_legacy_console(&self) -> bool {
            false
        }

        pub fn open() -> io::Result<Self> {
            Ok(Self {
                _raw_mode: RawMode::enter()?,
                parser: KeyParser::default(),
                pending: VecDeque::new(),
            })
        }

        pub fn next(&mut self) -> io::Result<Option<InputEvent>> {
            if let Some(key) = self.pending.pop_front() {
                return Ok(Some(InputEvent::Key(key)));
            }
            let mut fd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: The pointer describes one live pollfd. Only this reader
            // consumes stdin, so a ready descriptor can be read immediately.
            let ready = unsafe { libc::poll(&mut fd, 1, 0) };
            if ready == 0 {
                return Ok(None);
            }
            if ready < 0 {
                return interrupted_read();
            }
            let mut bytes = [0; 128];
            // SAFETY: bytes is writable for its given length.
            let count =
                unsafe { libc::read(libc::STDIN_FILENO, bytes.as_mut_ptr().cast(), bytes.len()) };
            if count < 0 {
                return interrupted_read();
            }
            if count == 0 {
                return Ok(Some(InputEvent::Eof));
            }
            self.pending.extend(
                bytes[..count as usize]
                    .iter()
                    .filter_map(|&byte| self.parser.feed(byte)),
            );
            Ok(self.pending.pop_front().map(InputEvent::Key))
        }
    }

    fn interrupted_read() -> io::Result<Option<InputEvent>> {
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => Ok(None),
            _ => Err(error),
        }
    }
}

#[cfg(windows)]
pub use windows::TerminalInput;
#[cfg(windows)]
pub use windows::terminal_columns;

#[cfg(windows)]
mod windows {
    use super::{InputEvent, Key, control_key};
    use std::io;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, DISABLE_NEWLINE_AUTO_RETURN, ENABLE_ECHO_INPUT,
        ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_PROCESSED_OUTPUT,
        ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        ENABLE_WRAP_AT_EOL_OUTPUT, GetConsoleMode, GetConsoleScreenBufferInfo,
        GetNumberOfConsoleInputEvents, GetStdHandle, INPUT_RECORD, KEY_EVENT, KEY_EVENT_RECORD,
        LEFT_ALT_PRESSED, LEFT_CTRL_PRESSED, RIGHT_ALT_PRESSED, RIGHT_CTRL_PRESSED,
        ReadConsoleInputW, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode,
    };

    pub fn terminal_columns() -> Option<usize> {
        // SAFETY: the standard output handle is borrowed, and the API writes
        // into live storage for the screen buffer information.
        unsafe {
            let mut info = std::mem::zeroed::<CONSOLE_SCREEN_BUFFER_INFO>();
            if GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) == 0 {
                return None;
            }
            // The console wraps at the buffer edge, even if the window is narrower.
            usize::try_from(info.dwSize.X).ok()
        }
    }

    // Virtual-key codes from WinUser.h; the console records carry these even
    // without the windows-sys keyboard API feature.
    const VK_BACK: u16 = 0x08;
    const VK_RETURN: u16 = 0x0d;
    const VK_END: u16 = 0x23;
    const VK_HOME: u16 = 0x24;
    const VK_LEFT: u16 = 0x25;
    const VK_UP: u16 = 0x26;
    const VK_RIGHT: u16 = 0x27;
    const VK_DOWN: u16 = 0x28;
    const VK_DELETE: u16 = 0x2e;

    struct ConsoleMode {
        handle: HANDLE,
        original: u32,
    }

    impl ConsoleMode {
        fn change(std_handle: u32, enabled: u32, disabled: u32) -> io::Result<Self> {
            // SAFETY: A standard console handle is borrowed, not closed;
            // GetConsoleMode checks it and writes to the supplied u32.
            unsafe {
                let handle = GetStdHandle(std_handle);
                let mut original = 0;
                if GetConsoleMode(handle, &mut original) == 0
                    || SetConsoleMode(handle, (original | enabled) & !disabled) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self { handle, original })
            }
        }
    }

    impl Drop for ConsoleMode {
        fn drop(&mut self) {
            // SAFETY: Restore the original mode of the borrowed console handle.
            unsafe {
                SetConsoleMode(self.handle, self.original);
            }
        }
    }

    pub struct TerminalInput {
        input: ConsoleMode,
        _output: ConsoleMode,
        vt_output: bool,
        repeated: Option<(Key, u16)>,
        high_surrogate: Option<u16>,
    }

    impl TerminalInput {
        pub fn open() -> io::Result<Self> {
            let input = ConsoleMode::change(
                STD_INPUT_HANDLE,
                0,
                ENABLE_LINE_INPUT
                    | ENABLE_ECHO_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_VIRTUAL_TERMINAL_INPUT,
            )
            .or_else(|_| {
                ConsoleMode::change(
                    STD_INPUT_HANDLE,
                    0,
                    ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT,
                )
            })?;
            let output = ConsoleMode::change(
                STD_OUTPUT_HANDLE,
                ENABLE_PROCESSED_OUTPUT
                    | ENABLE_VIRTUAL_TERMINAL_PROCESSING
                    | DISABLE_NEWLINE_AUTO_RETURN,
                0,
            );
            let vt_output = output.is_ok();
            let output = output.or_else(|_| {
                ConsoleMode::change(
                    STD_OUTPUT_HANDLE,
                    ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT,
                    ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN,
                )
            })?;
            Ok(Self {
                input,
                _output: output,
                vt_output,
                repeated: None,
                high_surrogate: None,
            })
        }

        pub fn uses_legacy_console(&self) -> bool {
            !self.vt_output
        }

        pub fn next(&mut self) -> io::Result<Option<InputEvent>> {
            if let Some((key, remaining)) = self.repeated.take() {
                self.repeated = (remaining > 1).then(|| (key, remaining - 1));
                return Ok(Some(InputEvent::Key(key)));
            }
            let mut available = 0;
            // SAFETY: The handle belongs to the validated input console and
            // available is writable. Only this reader consumes its records.
            if unsafe { GetNumberOfConsoleInputEvents(self.input.handle, &mut available) } == 0 {
                return Err(io::Error::last_os_error());
            }
            for _ in 0..available.min(64) {
                let mut record = INPUT_RECORD::default();
                let mut read = 0;
                // SAFETY: Read into one allocated INPUT_RECORD with a count of one.
                if unsafe { ReadConsoleInputW(self.input.handle, &mut record, 1, &mut read) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                if read != 0 && u32::from(record.EventType) == KEY_EVENT {
                    // SAFETY: EventType identifies the initialized union member.
                    let event = unsafe { record.Event.KeyEvent };
                    if event.bKeyDown != 0
                        && let Some(key) = self.decode(event)
                    {
                        self.repeated =
                            (event.wRepeatCount > 1).then(|| (key, event.wRepeatCount - 1));
                        return Ok(Some(InputEvent::Key(key)));
                    }
                }
            }
            Ok(None)
        }

        fn decode(&mut self, event: KEY_EVENT_RECORD) -> Option<Key> {
            let special = match event.wVirtualKeyCode {
                VK_UP => Some(Key::Up),
                VK_DOWN => Some(Key::Down),
                VK_LEFT => Some(Key::Left),
                VK_RIGHT => Some(Key::Right),
                VK_HOME => Some(Key::Home),
                VK_END => Some(Key::End),
                VK_BACK => Some(Key::Backspace),
                VK_DELETE => Some(Key::Delete),
                VK_RETURN => Some(Key::Enter),
                code if event.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED) != 0
                    && event.dwControlKeyState & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED) == 0
                    && (0x41..=0x5a).contains(&code) =>
                {
                    control_key((code & 0x1f) as u8)
                }
                _ => None,
            };
            if special.is_some() {
                self.high_surrogate = None;
                return special;
            }
            // SAFETY: ReadConsoleInputW fills the UnicodeChar union member.
            let unit = unsafe { event.uChar.UnicodeChar };
            if (0xd800..=0xdbff).contains(&unit) {
                self.high_surrogate = Some(unit);
                return None;
            }
            let high = self.high_surrogate.take();
            if (0xdc00..=0xdfff).contains(&unit) {
                return char::decode_utf16([high?, unit])
                    .next()?
                    .ok()
                    .map(Key::Char);
            }
            char::from_u32(u32::from(unit))
                .filter(|ch| !ch.is_control())
                .map(Key::Char)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_text(editor: &mut PromptEditor, text: &str) {
        for ch in text.chars() {
            assert_eq!(editor.apply(Key::Char(ch)), EditAction::Redraw);
        }
    }

    #[test]
    fn history_walk_restores_draft_and_skips_blank_and_duplicate_entries() {
        let mut editor = PromptEditor::default();
        assert_eq!(editor.apply(Key::Up), EditAction::Noop);
        for text in ["/list", "/help", "/help", " "] {
            type_text(&mut editor, text);
            assert_eq!(editor.apply(Key::Enter), EditAction::Submit(text.into()));
        }
        type_text(&mut editor, "draft");
        assert_eq!(editor.apply(Key::Up), EditAction::Redraw);
        assert_eq!(editor.edit(), ("/help", 5));
        assert_eq!(editor.apply(Key::Up), EditAction::Redraw);
        assert_eq!(editor.edit(), ("/list", 5));
        assert_eq!(editor.apply(Key::Up), EditAction::Noop);
        assert_eq!(editor.apply(Key::Down), EditAction::Redraw);
        assert_eq!(editor.edit(), ("/help", 5));
        assert_eq!(editor.apply(Key::Down), EditAction::Redraw);
        assert_eq!(editor.edit(), ("draft", 5));
        assert_eq!(editor.apply(Key::Down), EditAction::Noop);
    }

    #[test]
    fn edits_move_and_delete_at_utf8_boundaries() {
        let mut editor = PromptEditor::default();
        type_text(&mut editor, "aé🙂x");
        editor.apply(Key::Left);
        assert_eq!(editor.edit(), ("aé🙂x", 7));
        editor.apply(Key::Backspace);
        assert_eq!(editor.edit(), ("aéx", 3));
        editor.apply(Key::Home);
        editor.apply(Key::Right);
        editor.apply(Key::Delete);
        assert_eq!(editor.edit(), ("ax", 1));
        editor.apply(Key::End);
        assert_eq!(editor.apply(Key::Char('\t')), EditAction::Noop);
        assert_eq!(editor.edit(), ("ax", 2));
    }

    #[test]
    fn control_keys_edit_or_end_input() {
        let mut editor = PromptEditor::default();
        type_text(&mut editor, "héllo 世界  !?");
        editor.apply(Key::Left);
        editor.apply(Key::Left);
        editor.apply(Key::CtrlW);
        assert_eq!(editor.edit(), ("héllo !?", 7));
        editor.apply(Key::CtrlU);
        assert_eq!(editor.edit(), ("!?", 0));
        editor.apply(Key::CtrlD);
        assert_eq!(editor.edit(), ("?", 0));
        editor.apply(Key::CtrlE);
        assert_eq!(editor.edit(), ("?", 1));
        editor.apply(Key::CtrlA);
        assert_eq!(editor.edit(), ("?", 0));
        assert_eq!(editor.apply(Key::CtrlC), EditAction::Interrupt);
        editor.apply(Key::Delete);
        assert_eq!(editor.apply(Key::CtrlD), EditAction::Eof);
    }

    #[test]
    fn editing_recalled_line_detaches_from_history() {
        let mut editor = PromptEditor::default();
        type_text(&mut editor, "previous");
        editor.apply(Key::Enter);
        editor.apply(Key::Up);
        editor.apply(Key::Backspace);
        assert_eq!(editor.apply(Key::Down), EditAction::Noop);
        assert_eq!(editor.edit(), ("previou", 7));
        editor.apply(Key::Up);
        editor.apply(Key::Down);
        assert_eq!(editor.edit(), ("previou", 7));
    }

    #[cfg(unix)]
    #[test]
    fn parser_decodes_control_and_terminal_sequences() {
        for (bytes, expected) in [
            (&b"\x1b[A\x1bOA"[..], Key::Up),
            (b"\x1b[B\x1bOB", Key::Down),
            (b"\x1b[C\x1bOC", Key::Right),
            (b"\x1b[D\x1bOD", Key::Left),
            (b"\x1b[H\x1bOH\x1b[1~", Key::Home),
            (b"\x1b[F\x1bOF\x1b[4~", Key::End),
            (b"\x1b[3~", Key::Delete),
            (b"\x08\x7f", Key::Backspace),
            (b"\r\n", Key::Enter),
            (b"\x01", Key::CtrlA),
            (b"\x05", Key::CtrlE),
            (b"\x15", Key::CtrlU),
            (b"\x17", Key::CtrlW),
            (b"\x03", Key::CtrlC),
            (b"\x04", Key::CtrlD),
        ] {
            let mut parser = KeyParser::default();
            let keys: Vec<_> = bytes.iter().filter_map(|&byte| parser.feed(byte)).collect();
            assert!(!keys.is_empty(), "{bytes:?}");
            assert!(keys.iter().all(|&key| key == expected), "{bytes:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn parser_consumes_unknown_sequences_and_resynchronizes_utf8() {
        let mut parser = KeyParser::default();
        let bytes = b"\x1b[1;5D\x1b[[A\x1bOP\x1b]ignored\x07\x1bPignored\x1b\\\x1b(0\xe2";
        assert!(bytes.iter().all(|&byte| parser.feed(byte).is_none()));
        assert_eq!(parser.feed(b'/'), Some(Key::Char('/')));
        let keys: Vec<_> = "é🙂x"
            .bytes()
            .filter_map(|byte| parser.feed(byte))
            .collect();
        assert_eq!(keys, [Key::Char('é'), Key::Char('🙂'), Key::Char('x')]);
    }

    #[cfg(unix)]
    #[test]
    fn parser_keeps_ctrl_c_available_during_an_incomplete_escape() {
        let mut parser = KeyParser::default();
        assert_eq!(parser.feed(0x1b), None);
        assert_eq!(parser.feed(b']'), None);
        assert_eq!(parser.feed(0x03), Some(Key::CtrlC));
        assert_eq!(parser.feed(b'x'), Some(Key::Char('x')));
    }
}
