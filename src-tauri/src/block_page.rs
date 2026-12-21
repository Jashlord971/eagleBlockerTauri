use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_REQUEST: usize = 8192;
const MAX_IN_FLIGHT: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HOST: usize = 253;

pub fn clean_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.starts_with('[') {
        return None;
    }
    let name = raw.split(':').next().unwrap_or("").trim_end_matches('.').to_lowercase();
    let valid = !name.is_empty()
        && name.len() <= MAX_HOST
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    valid.then_some(name)
}

fn escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            other => other.to_string(),
        })
        .collect()
}

pub fn page(host: Option<&str>) -> String {
    let subject = match host {
        Some(host) => format!("<strong>{}</strong> is", escape(host)),
        None => "This site is".to_string(),
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Blocked by Eagle Blocker</title>\n\
         <style>body{{font-family:system-ui,sans-serif;background:#10151c;color:#e8edf2;display:flex;\
         align-items:center;justify-content:center;min-height:100vh;margin:0}}\
         main{{max-width:34rem;padding:2rem;text-align:center}}\
         h1{{font-size:1.8rem;margin:0 0 1rem}}p{{line-height:1.5;color:#b8c2cc}}\
         strong{{color:#fff;word-break:break-all}}</style>\n</head>\n<body>\n<main>\n\
         <h1>Blocked by Eagle Blocker</h1>\n\
         <p>{subject} blocked on this device.</p>\n\
         <p>If you think this is a mistake, change your block list in Eagle Blocker.</p>\n\
         </main>\n</body>\n</html>\n"
    )
}

enum Head {
    Complete(String),
    TooLarge,
    Closed,
}

fn read_head<S: Read>(stream: &mut S) -> Head {
    let mut collected: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = collected.windows(4).position(|window| window == b"\r\n\r\n") {
            return Head::Complete(String::from_utf8_lossy(&collected[..end]).into_owned());
        }
        if collected.len() > MAX_REQUEST {
            return Head::TooLarge;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return Head::Closed,
            Ok(read) => collected.extend_from_slice(&chunk[..read]),
        }
    }
}

fn host_header(head: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case("host").then(|| value.trim().to_string())
    })
}

fn response(status: &str, extra: &[(&str, &str)], body: &str, head_only: bool) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n",
        body.len()
    );
    for (name, value) in extra {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    if !head_only {
        out.push_str(body);
    }
    out.into_bytes()
}

pub fn respond<S: Read + Write>(stream: &mut S) {
    let head = match read_head(stream) {
        Head::Complete(head) => head,
        Head::TooLarge => {
            let _ = stream.write_all(&response("431 Request Header Fields Too Large", &[], &page(None), false));
            return;
        }
        Head::Closed => return,
    };
    let method = head.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
    let host = host_header(&head).and_then(|raw| clean_host(&raw));
    let body = page(host.as_deref());
    let reply = match method.as_str() {
        "GET" => response("403 Forbidden", &[], &body, false),
        "HEAD" => response("403 Forbidden", &[], &body, true),
        _ => response("405 Method Not Allowed", &[("Allow", "GET, HEAD")], &body, false),
    };
    let _ = stream.write_all(&reply);
    let _ = stream.flush();
}

pub struct BlockPageServer {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    pub addrs: Vec<SocketAddr>,
}

impl BlockPageServer {
    pub fn start(binds: &[SocketAddr]) -> Result<BlockPageServer, String> {
        let mut listeners = Vec::new();
        let mut failures = Vec::new();
        for bind in binds {
            let claimed = crate::port_claim::tcp(*bind)
                .and_then(|listener| listener.set_nonblocking(true).map(|_| listener).map_err(|e| e.to_string()));
            match claimed {
                Ok(listener) => listeners.push(listener),
                Err(error) => failures.push(format!("{bind}: {error}")),
            }
        }
        if listeners.is_empty() {
            return Err(format!("could not listen for the block page ({})", failures.join("; ")));
        }
        let addrs: Vec<SocketAddr> = listeners.iter().filter_map(|listener| listener.local_addr().ok()).collect();
        let stop = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let threads = listeners
            .into_iter()
            .map(|listener| {
                let (stop, in_flight) = (Arc::clone(&stop), Arc::clone(&in_flight));
                thread::spawn(move || accept_loop(listener, stop, in_flight))
            })
            .collect();
        Ok(BlockPageServer { stop, threads, addrs })
    }

    pub fn alive(&self) -> bool {
        self.threads.iter().all(|handle| !handle.is_finished())
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

fn accept_loop(listener: TcpListener, stop: Arc<AtomicBool>, in_flight: Arc<AtomicUsize>) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let in_flight = Arc::clone(&in_flight);
                thread::spawn(move || {
                    if stream.set_nonblocking(false).is_ok()
                        && stream.set_read_timeout(Some(IO_TIMEOUT)).is_ok()
                        && stream.set_write_timeout(Some(IO_TIMEOUT)).is_ok()
                    {
                        respond(&mut stream);
                    }
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MemoryStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl MemoryStream {
        fn new(request: &[u8]) -> MemoryStream {
            MemoryStream { input: Cursor::new(request.to_vec()), output: Vec::new() }
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.output).into_owned()
        }
    }

    impl Read for MemoryStream {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for MemoryStream {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn ask(request: &str) -> String {
        let mut stream = MemoryStream::new(request.as_bytes());
        respond(&mut stream);
        stream.text()
    }

    fn split(reply: &str) -> (&str, &str) {
        reply.split_once("\r\n\r\n").unwrap_or((reply, ""))
    }

    fn content_length(head: &str) -> usize {
        head.lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .and_then(|value| value.trim().parse().ok())
            .expect("content length present")
    }

    #[test]
    fn host_names_are_cleaned_or_refused() {
        assert_eq!(clean_host("Www.Example.com"), Some("www.example.com".to_string()));
        assert_eq!(clean_host("deep.sub.example.com:80"), Some("deep.sub.example.com".to_string()));
        assert_eq!(clean_host(" example.com. "), Some("example.com".to_string()));
        assert_eq!(clean_host("my_site-1.example.com"), Some("my_site-1.example.com".to_string()));
        for bad in ["", " ", ":80", "[::1]:80", "evil<script>.com", "a b.com", "x\"y.com", "a/b.com", "é.com"] {
            assert_eq!(clean_host(bad), None, "{bad:?}");
        }
        assert_eq!(clean_host(&"a".repeat(254)), None);
    }

    #[test]
    fn text_is_escaped_in_the_page() {
        assert_eq!(escape("<a href=\"x\">&'</a>"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;");
        let html = page(Some("<script>alert(1)</script>"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn a_get_for_a_blocked_site_gets_the_page_with_its_name() {
        let reply = ask("GET /some/path?q=1 HTTP/1.1\r\nHost: Deep.Sub.Example.com\r\nUser-Agent: x\r\n\r\n");
        let (head, body) = split(&reply);
        assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(body.contains("<strong>deep.sub.example.com</strong>"));
        assert!(body.contains("Blocked by Eagle Blocker"));
        assert_eq!(content_length(head), body.len());
        assert!(head.contains("Cache-Control: no-store"));
        assert!(head.contains("Connection: close"));
        assert!(head.contains("Content-Security-Policy: default-src 'none'"));
        assert!(head.contains("X-Content-Type-Options: nosniff"));
    }

    #[test]
    fn the_host_header_is_found_whatever_its_case_or_position() {
        let reply = ask("GET / HTTP/1.1\r\nAccept: */*\r\nhOsT:   shop.example.org:8080\r\n\r\n");
        assert!(reply.contains("<strong>shop.example.org</strong>"));
    }

    #[test]
    fn a_head_request_has_the_same_length_but_no_body() {
        let get = ask("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let head_reply = ask("HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let (get_head, get_body) = split(&get);
        let (head_head, head_body) = split(&head_reply);
        assert!(head_head.starts_with("HTTP/1.1 403 Forbidden"));
        assert_eq!(content_length(head_head), content_length(get_head));
        assert_eq!(content_length(get_head), get_body.len());
        assert!(head_body.is_empty());
    }

    #[test]
    fn other_methods_are_refused_with_an_allow_list() {
        for method in ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
            let reply = ask(&format!("{method} / HTTP/1.1\r\nHost: example.com\r\n\r\n"));
            let (head, _) = split(&reply);
            assert!(head.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"), "{method}");
            assert!(head.contains("Allow: GET, HEAD"), "{method}");
        }
    }

    #[test]
    fn a_missing_or_unsafe_host_shows_a_generic_page() {
        for request in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: <script>x</script>\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n",
            "GET / HTTP/1.0\r\nHost:\r\n\r\n",
        ] {
            let reply = ask(request);
            let (head, body) = split(&reply);
            assert!(head.starts_with("HTTP/1.1 403 Forbidden"), "{request:?}");
            assert!(body.contains("This site is"), "{request:?}");
            assert!(!body.contains("<script>"), "{request:?}");
        }
    }

    #[test]
    fn an_oversized_request_is_refused_without_reading_forever() {
        let mut request = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
        request.extend(std::iter::repeat(b'a').take(MAX_REQUEST * 3));
        let mut stream = MemoryStream::new(&request);
        respond(&mut stream);
        assert!(stream.text().starts_with("HTTP/1.1 431"));
    }

    #[test]
    fn a_cut_off_or_empty_request_gets_no_reply() {
        for request in ["", "GET / HTTP/1.1\r\nHost: exam", "\r\n"] {
            let mut stream = MemoryStream::new(request.as_bytes());
            respond(&mut stream);
            assert!(stream.output.is_empty() || stream.text().starts_with("HTTP/1.1"), "{request:?}");
        }
        let mut cut = MemoryStream::new(b"GET / HTTP/1.1\r\nHost: exam");
        respond(&mut cut);
        assert!(cut.output.is_empty());
    }

    #[test]
    fn garbage_never_panics() {
        let mut seed = 987654u32;
        for _ in 0..2000 {
            let bytes: Vec<u8> = (0..(seed % 300))
                .map(|_| {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    (seed >> 24) as u8
                })
                .collect();
            let mut stream = MemoryStream::new(&bytes);
            respond(&mut stream);
            let mut with_end = bytes.clone();
            with_end.extend_from_slice(b"\r\n\r\n");
            let mut stream = MemoryStream::new(&with_end);
            respond(&mut stream);
        }
    }

    #[test]
    #[ignore]
    fn live_a_real_socket_serves_the_page_and_stops() {
        use std::net::TcpStream;
        let bind: SocketAddr = std::env::var("EAGLE_BLOCKPAGE_BIND").unwrap_or_else(|_| "127.0.0.1:0".to_string()).parse().unwrap();
        let server = BlockPageServer::start(&[bind]).unwrap();
        println!("listening on {:?}", server.addrs);
        let mut stream = TcpStream::connect(server.addrs[0]).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nHost: deep.sub.example.com\r\n\r\n").unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(reply.contains("<strong>deep.sub.example.com</strong>"));
        let seconds: u64 = std::env::var("EAGLE_BLOCKPAGE_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        thread::sleep(Duration::from_secs(seconds));
        let addrs = server.addrs.clone();
        server.stop();
        assert!(BlockPageServer::start(&addrs).map(BlockPageServer::stop).is_ok());
    }
}
