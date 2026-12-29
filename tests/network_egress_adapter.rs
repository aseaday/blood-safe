use aegis::{
    Grant, Manifest, Order,
    defense::EgressGuard,
    network::{
        GuardedDialer, GuardedHttpConfig, GuardedHttpNetworkAdapter, HostResolver,
        PeerTlsCertificate, SystemHostResolver,
    },
};
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

const EGRESS_ADAPTER_MANIFEST: &str = r#"
application: egress_adapter_test
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  network:
    max_calls: 6
    operations:
      - name: allowed_api
        recipient: { kind: service, name: partner }
        destination: "https://api.allowed.example/v1/hook"
        operation: notify
        purpose: webhook
        max_response_bytes: 256
        allow_sources: [public]
      - name: rebind_api
        recipient: { kind: service, name: partner }
        destination: "https://rebind.allowed.example/v1/hook"
        operation: notify
        purpose: webhook
        max_response_bytes: 256
        allow_sources: [public]
      - name: redirect_to_denied
        recipient: { kind: service, name: partner }
        destination: "https://redir.allowed.example/v1/start"
        operation: notify
        purpose: webhook
        max_response_bytes: 256
        allow_sources: [public]
      - name: bad_tls_api
        recipient: { kind: service, name: partner }
        destination: "https://badtls.allowed.example/v1/hook"
        operation: notify
        purpose: webhook
        max_response_bytes: 256
        allow_sources: [public]
      - name: slow_api
        recipient: { kind: service, name: partner }
        destination: "https://slow.allowed.example/v1/hook"
        operation: notify
        purpose: webhook
        max_response_bytes: 256
        allow_sources: [public]
      - name: huge_api
        recipient: { kind: service, name: partner }
        destination: "https://huge.allowed.example/v1/hook"
        operation: notify
        purpose: webhook
        max_response_bytes: 256
        allow_sources: [public]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 20
    timeout_ms: 5000
"#;

struct MapResolver(BTreeMap<String, Vec<IpAddr>>);
impl HostResolver for MapResolver {
    fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>> {
        self.0
            .get(host)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown host {host}"))
    }
}

struct ControlledDialer {
    /// Maps validated public IP -> local test TcpListener address + peer TLS certificate.
    routes: BTreeMap<IpAddr, (SocketAddr, PeerTlsCertificate)>,
}

impl GuardedDialer for ControlledDialer {
    fn connect_and_verify_tls(
        &self,
        addr: SocketAddr,
        _expected_host: &str,
        timeout: Duration,
    ) -> Result<(Box<dyn aegis::network::ReadWriteStream>, PeerTlsCertificate)> {
        let Some((local_addr, cert)) = self.routes.get(&addr.ip()) else {
            bail!("unexpected dial to unrouted ip {}", addr.ip());
        };
        let stream = TcpStream::connect_timeout(local_addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok((Box::new(stream), cert.clone()))
    }
}

fn spawn_single_response_server(
    response_raw: Vec<u8>,
    delay: Duration,
) -> (SocketAddr, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        listener.set_nonblocking(false).unwrap();
        if let Ok((mut s, _)) = listener.accept() {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
            let _ = s.read(&mut buf);
            if !delay.is_zero() {
                thread::sleep(delay);
            }
            let _ = s.write_all(&response_raw);
        }
    });
    (addr, hits, handle)
}

#[test]
fn guarded_network_adapter_enforces_egress_tls_redirects_timeout_size_and_budget() {
    let policy = Manifest::parse(EGRESS_ADAPTER_MANIFEST).unwrap();
    let orders = vec![Order {
        tenant: "t1".into(),
        id: 1,
        cents: 500,
    }];

    // Controlled servers
    let (ok_addr, ok_hits, ok_h) = spawn_single_response_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_vec(),
        Duration::ZERO,
    );
    let (redir_addr, redir_hits, redir_h) = spawn_single_response_server(
        b"HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
        Duration::ZERO,
    );
    let (slow_addr, _slow_hits, slow_h) = spawn_single_response_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        Duration::from_millis(400),
    );
    let huge_body = vec![b'A'; 512];
    let mut huge_raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        huge_body.len()
    )
    .into_bytes();
    huge_raw.extend_from_slice(&huge_body);
    let (huge_addr, _huge_hits, huge_h) = spawn_single_response_server(huge_raw, Duration::ZERO);

    // Server for bad-TLS host: accepts TCP, must NEVER receive HTTP request bytes because TLS check fails first!
    let bad_tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_tls_addr = bad_tls_listener.local_addr().unwrap();
    let (bad_tls_tx, bad_tls_rx) = mpsc::channel::<usize>();
    let bad_tls_h = thread::spawn(move || {
        if let Ok((mut s, _)) = bad_tls_listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap_or(0);
            let _ = bad_tls_tx.send(n);
        }
    });

    // Denied server (should NEVER be dialed!)
    let denied_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    denied_listener.set_nonblocking(true).unwrap();

    let ip_ok = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let ip_redir = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35));
    let ip_badtls = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 36));
    let ip_slow = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 37));
    let ip_huge = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 38));

    let mut dns = BTreeMap::new();
    dns.insert("api.allowed.example".into(), vec![ip_ok]);
    dns.insert(
        "rebind.allowed.example".into(),
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
    );
    dns.insert("redir.allowed.example".into(), vec![ip_redir]);
    dns.insert("badtls.allowed.example".into(), vec![ip_badtls]);
    dns.insert("slow.allowed.example".into(), vec![ip_slow]);
    dns.insert("huge.allowed.example".into(), vec![ip_huge]);

    let mut routes = BTreeMap::new();
    routes.insert(
        ip_ok,
        (
            ok_addr,
            PeerTlsCertificate {
                chain_valid: true,
                not_expired: true,
                san_dns_names: vec!["*.allowed.example".into()],
            },
        ),
    );
    routes.insert(
        ip_redir,
        (
            redir_addr,
            PeerTlsCertificate {
                chain_valid: true,
                not_expired: true,
                san_dns_names: vec!["redir.allowed.example".into()],
            },
        ),
    );
    routes.insert(
        ip_badtls,
        (
            bad_tls_addr,
            PeerTlsCertificate {
                chain_valid: true,
                not_expired: true,
                san_dns_names: vec!["wrong-host.example".into()],
            },
        ),
    );
    routes.insert(
        ip_slow,
        (
            slow_addr,
            PeerTlsCertificate {
                chain_valid: true,
                not_expired: true,
                san_dns_names: vec!["slow.allowed.example".into()],
            },
        ),
    );
    routes.insert(
        ip_huge,
        (
            huge_addr,
            PeerTlsCertificate {
                chain_valid: true,
                not_expired: true,
                san_dns_names: vec!["huge.allowed.example".into()],
            },
        ),
    );

    let guard = EgressGuard::new(
        [
            "api.allowed.example".into(),
            "rebind.allowed.example".into(),
            "redir.allowed.example".into(),
            "badtls.allowed.example".into(),
            "slow.allowed.example".into(),
            "huge.allowed.example".into(),
        ],
        1, // allow at most 1 hop so we prove the redirect target itself is validated & blocked!
    );
    let adapter = GuardedHttpNetworkAdapter::new(
        guard,
        GuardedHttpConfig {
            timeout: Duration::from_millis(150),
            max_response_bytes: 256,
            max_redirects: 1,
        },
        Box::new(MapResolver(dns)),
        Box::new(ControlledDialer { routes }),
    );

    let grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_network(&adapter);

    // 1. Allowed request reaches server and returns response.
    let resp = grant.network_call("allowed_api", b"hello").unwrap();
    assert_eq!(resp, br#"{"ok":true}"#);
    assert_eq!(ok_hits.load(Ordering::SeqCst), 1);
    assert_eq!(grant.host_calls_used(), 1);

    // 2. DNS rebinding to 127.0.0.1 blocked BEFORE connect; failure STILL consumes 1 budget (anti-probe).
    let err = grant.network_call("rebind_api", b"probe").unwrap_err();
    assert!(err.to_string().contains("SSRF"));
    assert_eq!(grant.host_calls_used(), 2);

    // 3. Redirect to cloud metadata (169.254.169.254) blocked on hop 1; denied server never contacted.
    let err = grant.network_call("redirect_to_denied", b"go").unwrap_err();
    assert!(
        err.to_string().contains("allowlist")
            || err.to_string().contains("SSRF")
            || err.to_string().contains("unknown host"),
        "unexpected redirect error: {err}"
    );
    assert_eq!(redir_hits.load(Ordering::SeqCst), 1);
    assert!(denied_listener.accept().is_err());
    assert_eq!(grant.host_calls_used(), 3);

    // 4. TLS hostname mismatch rejected BEFORE sending HTTP request bytes!
    let err = grant
        .network_call("bad_tls_api", b"secret-body")
        .unwrap_err();
    assert!(err.to_string().contains("hostname mismatch"));
    assert_eq!(
        bad_tls_rx.recv().unwrap(),
        0,
        "zero HTTP request bytes may be sent when TLS verification fails"
    );
    assert_eq!(grant.host_calls_used(), 4);

    // 5. Slow upstream exceeds timeout -> rejected on deadline.
    let err = grant.network_call("slow_api", b"wait").unwrap_err();
    assert!(
        err.to_string().contains("timed out")
            || err.to_string().contains("Resource temporarily unavailable")
            || err.to_string().contains("WouldBlock"),
        "unexpected timeout error: {err}"
    );
    assert_eq!(grant.host_calls_used(), 5);

    // 6. Oversized upstream response exceeds max_response_bytes -> rejected.
    let err = grant.network_call("huge_api", b"big").unwrap_err();
    assert!(err.to_string().contains("max_response_bytes"));
    assert_eq!(grant.host_calls_used(), 6);

    // 7. M1 information flow rejection happens BEFORE reserving budget (0 host_calls_used delta).
    let grant_flow = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_network(&adapter);
    assert_eq!(grant_flow.read_order(1).unwrap(), 500);
    let calls_before = grant_flow.host_calls_used();
    let flow_err = grant_flow
        .network_call("allowed_api", b"exfil")
        .unwrap_err();
    assert!(flow_err.to_string().contains("information flow policy"));
    assert_eq!(
        grant_flow.host_calls_used(),
        calls_before,
        "M1 flow denial happens before reserving network/host budget"
    );

    // Sanity check SystemHostResolver resolves localhost cleanly so EgressGuard blocks it.
    let sys_ips = SystemHostResolver.resolve("localhost", 443).unwrap();
    assert!(
        EgressGuard::new(["localhost".into()], 0)
            .validate_hop("https://localhost/", &sys_ips, 0)
            .is_err()
    );

    ok_h.join().unwrap();
    redir_h.join().unwrap();
    bad_tls_h.join().unwrap();
    slow_h.join().unwrap();
    huge_h.join().unwrap();
}
