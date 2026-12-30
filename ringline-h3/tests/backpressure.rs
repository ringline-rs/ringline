//! Flow-control backpressure tests for [`H3Connection::send_data`] and
//! [`H3Connection::send_data_bytes`].
//!
//! Regression against the silent-data-loss bug where `send_data` ignored
//! partial writes from quinn-proto. We shrink the client's per-stream
//! receive window far below the response body size, force the server to
//! write in chunks across many `StreamWritable` events, and assert the
//! client ultimately receives every byte. Parameterised so both the
//! `&[u8]` and the zero-copy `Bytes` send paths get the same treatment.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn_proto::{ClientConfig, ServerConfig, TransportConfig};
use ringline_h3::{H3Connection, H3Event, HeaderField, Settings};
use ringline_quic::{QuicConfig, QuicConnId, QuicEndpoint, QuicEvent, StreamId};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    (vec![CertificateDer::from(cert.cert)], key.into())
}

/// Server with permissive receive windows — we're not testing client→server.
fn server_config(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> QuicConfig {
    let mut sc = ServerConfig::with_single_cert(certs, key).unwrap();
    let transport = Arc::get_mut(&mut sc.transport).unwrap();
    transport.max_concurrent_bidi_streams(16u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    QuicConfig::server(Arc::new(sc))
}

/// Client with a *tight* per-stream receive window. The server, when sending
/// a response body larger than this window, will hit `WriteError::Blocked`
/// and exercise the queue-and-drain path we're regression-testing.
fn client_config(certs: &[CertificateDer<'static>], stream_window: u64) -> QuicConfig {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert.clone()).unwrap();
    }
    let rustls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut cc = ClientConfig::new(Arc::new(
        quinn_proto::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap(),
    ));
    let mut transport = TransportConfig::default();
    transport.stream_receive_window(stream_window.try_into().unwrap());
    transport.receive_window((stream_window * 4).try_into().unwrap());
    transport.max_concurrent_bidi_streams(16u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    cc.transport_config(Arc::new(transport));
    QuicConfig::client(cc)
}

/// The time the test hands to the endpoints.
///
/// Counting rounds is not a measure of protocol time: quinn-proto paces
/// sends and delays ACKs on timers, so a loop that passes `Instant::now()`
/// and gives up after N rounds fails whenever the rounds run out before a
/// pending timer comes due. On a busy host that happens often: inflated RTT
/// samples stretch the pacing interval to milliseconds while 256 rounds take
/// about as long (RINGLINE-184). This clock instead jumps to the endpoints'
/// next timer deadline whenever nothing is moving, so every timer fires
/// without a sleep, and the loop is bounded by simulated time.
///
/// Never behind the real clock or an earlier value. Some `QuicEndpoint`
/// methods on this release line read `Instant::now()` themselves
/// (`stream_recv_into` when it sends a window update, `stream_finish`).
/// After a jump those reads are earlier than the test's time, by at most the
/// time jumped; quinn-proto tolerates that.
struct Clock {
    start: Instant,
    now: Instant,
}

impl Clock {
    fn new() -> Self {
        let now = Instant::now();
        Self { start: now, now }
    }

    fn now(&mut self) -> Instant {
        self.now = self.now.max(Instant::now());
        self.now
    }

    fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    /// Jump to the earliest timer deadline of either endpoint. Leaves the
    /// clock alone if either endpoint has packets queued. Returns `false` if
    /// neither has a timer due within [`SIM_BUDGET`], which with nothing
    /// moving means the connection can make no more progress.
    fn advance_to_next_timer(&mut self, a: &mut QuicEndpoint, b: &mut QuicEndpoint) -> bool {
        // Packets are waiting to be ferried: the next round moves them, so the
        // clock must not pass them.
        if a.send_queue_len() > 0 || b.send_queue_len() > 0 {
            return true;
        }
        let next = match (a.next_timer_deadline(), b.next_timer_deadline()) {
            (Some(x), Some(y)) => x.min(y),
            (Some(x), None) | (None, Some(x)) => x,
            (None, None) => return false,
        };
        if next > self.start + SIM_BUDGET {
            return false;
        }
        self.now = self.now.max(next);
        true
    }
}

/// Simulated time after which a drive loop gives up. Far beyond what a
/// passing run uses, and below quinn-proto's default 30 s idle timeout so a
/// stalled test fails on its own assertion rather than on a closed
/// connection.
const SIM_BUDGET: Duration = Duration::from_secs(10);

/// Loop guard against a bug that makes progress forever without finishing.
const MAX_STEPS: usize = 100_000;

/// Pump packets between two endpoints until neither has anything queued.
/// Repeatedly flushes, swaps datagrams, drives timers. Returns whether any
/// datagram moved.
fn shuffle(
    client: &mut QuicEndpoint,
    server: &mut QuicEndpoint,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    clock: &mut Clock,
) -> bool {
    let mut any = false;
    for _ in 0..128 {
        let now = clock.now();
        client.flush(now);
        server.flush(now);
        let mut moved = false;
        while let Some(pkt) = client.poll_send() {
            for dgram in pkt.datagrams() {
                server.handle_datagram(now, dgram, client_addr);
            }
            moved = true;
        }
        while let Some(pkt) = server.poll_send() {
            for dgram in pkt.datagrams() {
                client.handle_datagram(now, dgram, server_addr);
            }
            moved = true;
        }
        client.drive_timers(now);
        server.drive_timers(now);
        if !moved {
            break;
        }
        any = true;
    }
    any
}

fn handshake(
    client: &mut QuicEndpoint,
    server: &mut QuicEndpoint,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    clock: &mut Clock,
) -> (QuicConnId, QuicConnId) {
    let client_conn = client
        .connect(clock.now(), server_addr, "localhost")
        .expect("connect");
    let mut server_conn = None;
    let mut client_connected = false;
    for _ in 0..MAX_STEPS {
        let moved = shuffle(client, server, client_addr, server_addr, clock);
        while let Some(ev) = server.poll_event() {
            if let QuicEvent::NewConnection(c) = ev {
                server_conn = Some(c);
            }
        }
        while let Some(ev) = client.poll_event() {
            if matches!(ev, QuicEvent::Connected(c) if c == client_conn) {
                client_connected = true;
            }
        }
        if server_conn.is_some() && client_connected {
            break;
        }
        if !moved && (clock.elapsed() >= SIM_BUDGET || !clock.advance_to_next_timer(client, server))
        {
            break;
        }
    }
    assert!(client_connected, "client did not emit Connected");
    (
        client_conn,
        server_conn.expect("server did not emit NewConnection"),
    )
}

/// Feed every queued QUIC event on `ep` into `h3` and clear the QUIC event
/// queue. Pending H3 events stay on the H3 connection for the caller to
/// drain. Returns whether there was any QUIC event.
fn pump_h3(ep: &mut QuicEndpoint, h3: &mut H3Connection) -> bool {
    let mut events = Vec::new();
    while let Some(ev) = ep.poll_event() {
        events.push(ev);
    }
    let any = !events.is_empty();
    for ev in events {
        h3.handle_quic_event(ep, &ev).expect("h3 event");
    }
    any
}

#[derive(Clone, Copy)]
enum SendApi {
    Slice,
    Bytes,
}

/// Whether the server ends the response stream. `Withhold` is the control:
/// the client must then not see end-of-stream, and the drive loop must stop
/// on its simulated-time budget rather than spin.
#[derive(Clone, Copy, PartialEq)]
enum Fin {
    Send,
    Withhold,
}

fn run_backpressure_test(api: SendApi, fin: Fin, client_port: u16, server_port: u16) {
    let (certs, key) = self_signed();
    let client_addr: SocketAddr = format!("127.0.0.1:{client_port}").parse().unwrap();
    let server_addr: SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();

    // Client's per-stream receive window — the ceiling the server must write
    // under. Deliberately far smaller than the response body so the server
    // blocks several times over.
    const STREAM_WINDOW: u64 = 4 * 1024;
    // Response body: large enough to guarantee multiple write/block cycles.
    const BODY_LEN: usize = 128 * 1024;

    let mut client_ep = QuicEndpoint::new(client_config(&certs, STREAM_WINDOW), client_addr);
    let mut server_ep = QuicEndpoint::new(server_config(certs, key), server_addr);

    let mut clock = Clock::new();
    let (client_conn, server_conn) = handshake(
        &mut client_ep,
        &mut server_ep,
        client_addr,
        server_addr,
        &mut clock,
    );

    let mut client_h3 = H3Connection::new(Settings::default());
    let mut server_h3 = H3Connection::new(Settings::default());

    // Hand each H3 its QUIC connection by synthesising the handshake events
    // that `handshake()` already drained.
    client_h3
        .handle_quic_event(&mut client_ep, &QuicEvent::Connected(client_conn))
        .expect("client initiate");
    server_h3
        .handle_quic_event(&mut server_ep, &QuicEvent::NewConnection(server_conn))
        .expect("server accept");

    // Exchange SETTINGS.
    for _ in 0..2 {
        shuffle(
            &mut client_ep,
            &mut server_ep,
            client_addr,
            server_addr,
            &mut clock,
        );
        pump_h3(&mut client_ep, &mut client_h3);
        pump_h3(&mut server_ep, &mut server_h3);
    }

    // Client sends a request.
    let req_stream = client_h3
        .send_request(
            &mut client_ep,
            &[
                HeaderField {
                    name: b":method".to_vec(),
                    value: b"GET".to_vec(),
                },
                HeaderField {
                    name: b":path".to_vec(),
                    value: b"/big".to_vec(),
                },
                HeaderField {
                    name: b":scheme".to_vec(),
                    value: b"https".to_vec(),
                },
                HeaderField {
                    name: b":authority".to_vec(),
                    value: b"localhost".to_vec(),
                },
            ],
            true,
        )
        .expect("send_request");

    // Server pumps events → observes the request → sends response + large body.
    let mut request_stream: Option<StreamId> = None;
    for _ in 0..MAX_STEPS {
        let moved = shuffle(
            &mut client_ep,
            &mut server_ep,
            client_addr,
            server_addr,
            &mut clock,
        );
        let mut progressed = pump_h3(&mut server_ep, &mut server_h3);
        progressed |= pump_h3(&mut client_ep, &mut client_h3);
        while let Some(ev) = server_h3.poll_event() {
            if let H3Event::Request { stream_id, .. } = ev {
                request_stream = Some(stream_id);
            }
        }
        if request_stream.is_some() {
            break;
        }
        if !moved
            && !progressed
            && (clock.elapsed() >= SIM_BUDGET
                || !clock.advance_to_next_timer(&mut client_ep, &mut server_ep))
        {
            break;
        }
    }
    let resp_stream = request_stream.expect("server never saw Request");
    assert_eq!(u64::from(resp_stream), u64::from(req_stream));

    server_h3
        .send_response(
            &mut server_ep,
            resp_stream,
            &[HeaderField {
                name: b":status".to_vec(),
                value: b"200".to_vec(),
            }],
            false,
        )
        .expect("send_response");

    let body: Vec<u8> = (0u8..=255).cycle().take(BODY_LEN).collect();
    match api {
        SendApi::Slice => {
            server_h3
                .send_data(&mut server_ep, resp_stream, &body, fin == Fin::Send)
                .expect("send_data");
        }
        SendApi::Bytes => {
            server_h3
                .send_data_bytes(
                    &mut server_ep,
                    resp_stream,
                    Bytes::from(body.clone()),
                    fin == Fin::Send,
                )
                .expect("send_data_bytes");
        }
    }

    // The first send couldn't possibly have flushed the whole 128 KB body
    // through a 4 KB window. If queue_send is working, this is true.
    assert!(
        server_h3.has_pending_writes(resp_stream),
        "expected backpressure on 128 KB body through 4 KB window",
    );

    // Drive the endpoints until the server's pending queue drains. When
    // nothing moves, jump the clock to the next timer (pacing, ACK delay,
    // loss detection) instead of spending a round on it; give up only once
    // no timer is due within the simulated-time budget.
    let mut received = Vec::new();
    let mut response_seen = false;
    let mut end_stream_seen = false;
    for _ in 0..MAX_STEPS {
        let moved = shuffle(
            &mut client_ep,
            &mut server_ep,
            client_addr,
            server_addr,
            &mut clock,
        );
        let mut progressed = pump_h3(&mut server_ep, &mut server_h3);
        progressed |= pump_h3(&mut client_ep, &mut client_h3);
        while let Some(ev) = client_h3.poll_event() {
            progressed = true;
            match ev {
                H3Event::Response { .. } => response_seen = true,
                H3Event::Data {
                    data, end_stream, ..
                } => {
                    received.extend_from_slice(&data);
                    if end_stream {
                        end_stream_seen = true;
                    }
                }
                H3Event::Error(e) => panic!("client H3 error: {e:?}"),
                _ => {}
            }
        }
        if end_stream_seen && !server_h3.has_pending_writes(resp_stream) {
            break;
        }
        if !moved
            && !progressed
            && (clock.elapsed() >= SIM_BUDGET
                || !clock.advance_to_next_timer(&mut client_ep, &mut server_ep))
        {
            break;
        }
    }

    assert!(response_seen, "client never saw response headers");
    assert!(
        !server_h3.has_pending_writes(resp_stream),
        "server still has pending writes after drain",
    );
    assert_eq!(received.len(), body.len(), "body length mismatch");
    assert_eq!(received, body, "body payload mismatch");
    // Last, so that the controls below, which expect this message, also
    // require the whole body.
    assert!(end_stream_seen, "client never saw end-of-stream");
}

#[test]
fn send_data_is_resilient_to_flow_control_backpressure() {
    run_backpressure_test(SendApi::Slice, Fin::Send, 50001, 50002);
}

#[test]
fn send_data_bytes_is_resilient_to_flow_control_backpressure() {
    run_backpressure_test(SendApi::Bytes, Fin::Send, 50003, 50004);
}

/// Control for the two tests above: with the FIN withheld they must fail on
/// the end-of-stream assertion, after receiving the whole body, and must
/// reach it by running out of timers rather than by hanging.
#[test]
#[should_panic(expected = "client never saw end-of-stream")]
fn send_data_without_fin_fails_end_of_stream_check() {
    run_backpressure_test(SendApi::Slice, Fin::Withhold, 50005, 50006);
}

#[test]
#[should_panic(expected = "client never saw end-of-stream")]
fn send_data_bytes_without_fin_fails_end_of_stream_check() {
    run_backpressure_test(SendApi::Bytes, Fin::Withhold, 50007, 50008);
}
