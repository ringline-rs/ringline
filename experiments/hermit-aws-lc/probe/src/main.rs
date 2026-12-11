//! RINGLINE-80 probe: rustls with the aws-lc-rs provider.
//!
//! `server [N]` (the default, and what the Hermit image runs) first runs an
//! in-memory TLS 1.3 handshake between a client and a server in this process,
//! then serves N TLS connections on port 4433, echoing one line on each, and
//! exits. `client ADDR` connects, sends a line and prints what was negotiated.
//! Every result line starts with "probe:".

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

#[cfg(target_os = "hermit")]
use hermit as _;

#[cfg(all(target_os = "hermit", feature = "shim-pthread"))]
mod pthread_shim;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};

const CA: &[u8] = include_bytes!("../certs/ca.der");
const LEAF: &[u8] = include_bytes!("../certs/leaf.der");
const KEY: &[u8] = include_bytes!("../certs/leaf.key.der");

#[cfg(feature = "shim-getentropy")]
#[unsafe(no_mangle)]
pub extern "C" fn getentropy(buf: *mut u8, len: usize) -> i32 {
    if len > 256 {
        return -1;
    }
    let mut done = 0;
    while done < len {
        let n = unsafe { hermit_abi::read_entropy(buf.add(done), len - done, 0) };
        if n <= 0 {
            return -1;
        }
        done += n as usize;
    }
    0
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn server_config() -> Arc<ServerConfig> {
    let chain = vec![CertificateDer::from(LEAF.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec()));
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("cert");
    Arc::new(cfg)
}

fn client_config() -> Arc<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA.to_vec())).expect("root");
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

fn describe(side: &str, c: &rustls::CommonState) {
    println!(
        "probe: {side} version={:?} suite={:?} group={:?}",
        c.protocol_version(),
        c.negotiated_cipher_suite().map(|s| s.suite()),
        c.negotiated_key_exchange_group().map(|g| g.name()),
    );
}

fn selftest() {
    let p = provider();
    println!(
        "probe: provider kx_groups={:?}",
        p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>()
    );
    let mut rnd = [0u8; 16];
    aws_lc_rs::rand::fill(&mut rnd).expect("aws-lc-rs rand::fill");
    println!("probe: rand::fill ok {:02x?}", &rnd[..4]);

    let mut client = ClientConnection::new(
        client_config(),
        ServerName::try_from("probe.test").unwrap().to_owned(),
    )
    .unwrap();
    let mut server = ServerConnection::new(server_config()).unwrap();
    let mut buf = Vec::new();
    for _ in 0..10 {
        buf.clear();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        let mut r = &buf[..];
        while !r.is_empty() {
            server.read_tls(&mut r).unwrap();
        }
        server.process_new_packets().expect("server process");
        buf.clear();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        let mut r = &buf[..];
        while !r.is_empty() {
            client.read_tls(&mut r).unwrap();
        }
        client.process_new_packets().expect("client process");
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    client.writer().write_all(b"ping").unwrap();
    buf.clear();
    client.write_tls(&mut buf).unwrap();
    server.read_tls(&mut &buf[..]).unwrap();
    server.process_new_packets().unwrap();
    let mut got = [0u8; 4];
    server.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");
    describe("selftest-client", &client);
    describe("selftest-server", &server);
    println!("probe: selftest PASS");
}

fn server(n: usize) {
    selftest();
    let cfg = server_config();
    let l = TcpListener::bind("0.0.0.0:4433").expect("bind");
    println!("probe: listening on 4433 for {n} connections");
    for i in 0..n {
        let (sock, peer) = l.accept().expect("accept");
        let mut conn = ServerConnection::new(cfg.clone()).unwrap();
        let mut sock = sock;
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        let mut line = String::new();
        let res = BufReader::new(&mut tls).read_line(&mut line);
        match res {
            Ok(_) => {
                let _ = tls.write_all(format!("echo {}", line).as_bytes());
                let _ = tls.flush();
                describe(&format!("server conn={i} peer={peer}"), &conn);
                println!("probe: server conn={i} got {:?}", line.trim_end());
            }
            Err(e) => println!("probe: server conn={i} peer={peer} error {e}"),
        }
        conn.send_close_notify();
        let _ = conn.complete_io(&mut sock);
    }
    println!("probe: server done");
}

fn client(addr: &str) {
    let name = ServerName::try_from("probe.test").unwrap().to_owned();
    let mut conn = ClientConnection::new(client_config(), name).unwrap();
    let mut sock = TcpStream::connect(addr).expect("connect");
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"hello from linux\n").unwrap();
    let mut reply = String::new();
    BufReader::new(&mut tls).read_line(&mut reply).unwrap();
    describe("client", &conn);
    println!("probe: client got {:?}", reply.trim_end());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    println!("probe: start args={:?} os={}", args, std::env::consts::OS);
    match args.get(1).map(String::as_str) {
        Some("client") => client(&args[2]),
        Some("selftest") => selftest(),
        Some("server") => server(args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3)),
        Some(n) if n.parse::<usize>().is_ok() => server(n.parse().unwrap()),
        _ => server(3),
    }
}
