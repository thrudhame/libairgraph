use std::io::{self, IsTerminal};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Plain,
    Interactive,
}

impl Mode {
    pub fn detect(plain: bool, interactive: bool) -> Self {
        Self::select(
            plain,
            interactive,
            io::stdin().is_terminal(),
            io::stdout().is_terminal(),
        )
    }

    fn select(plain: bool, interactive: bool, stdin_terminal: bool, stdout_terminal: bool) -> Self {
        if interactive || (!plain && stdin_terminal && stdout_terminal) {
            Self::Interactive
        } else {
            Self::Plain
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_mode_requires_two_terminals_and_flags_override_it() {
        for (stdin, stdout) in [(false, false), (true, false), (false, true), (true, true)] {
            let automatic = if stdin && stdout {
                Mode::Interactive
            } else {
                Mode::Plain
            };
            assert_eq!(Mode::select(false, false, stdin, stdout), automatic);
            assert_eq!(Mode::select(true, false, stdin, stdout), Mode::Plain);
            assert_eq!(Mode::select(false, true, stdin, stdout), Mode::Interactive);
        }
    }
}
