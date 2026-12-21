use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::OnceLock;

fn empty_nameserver() -> SocketAddr {
    static SERVER: OnceLock<SocketAddr> = OnceLock::new();
    *SERVER.get_or_init(|| {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        // The fixture is shared until this integration test process exits.
        std::thread::spawn(move || {
            let mut packet = [0; 512];
            loop {
                let (length, client) = socket.recv_from(&mut packet).unwrap();
                if length >= 12 {
                    packet[2..4].copy_from_slice(&[0x81, 0x83]); // NXDOMAIN
                    packet[6..12].fill(0);
                    socket.send_to(&packet[..length], client).unwrap();
                }
            }
        });
        address
    })
}

pub(super) fn chat_command(dns: Option<SocketAddr>) -> Command {
    let dns = dns.unwrap_or_else(empty_nameserver);
    assert!(
        dns.ip().is_loopback() && dns.port() != 0,
        "chat tests must use a loopback DNS resolver"
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_airgraph-chat"));
    command.args(["--dns", &dns.to_string()]);
    command
}
