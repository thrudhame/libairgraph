//! Developer-only fixture executable. S0 cannot provision a writer.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("airgraph-m1-fixture: writer provisioning is not implemented in this scaffold");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::main;
    use std::process::ExitCode;

    #[test]
    fn scaffold_never_reports_provisioning_success() {
        assert_eq!(main(), ExitCode::FAILURE);
    }
}
