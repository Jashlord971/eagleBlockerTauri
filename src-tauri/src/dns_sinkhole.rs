use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const HEADER_LEN: usize = 12;
const ANSWER_TTL: u32 = 30;
const MAX_UDP: usize = 4096;
const MAX_NAME_JUMPS: usize = 16;
const MAX_IN_FLIGHT: usize = 256;
const RCODE_SERVER_FAILURE: u8 = 2;
const FLAG_RESPONSE: u16 = 0x8000;
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
const FLAG_RECURSION_AVAILABLE: u16 = 0x0080;

#[derive(Debug, PartialEq, Clone)]
pub enum Verdict {
    Block,
    SafeSearch(String),
    Forward,
}

#[derive(Default)]
pub struct Rules {
    blocked: HashSet<String>,
    allowed: HashSet<String>,
    safe_search: HashMap<String, String>,
    listed: Option<Arc<crate::bundled_lists::Lists>>,
}

impl Rules {
    pub fn use_lists(&mut self, lists: Arc<crate::bundled_lists::Lists>) {
        self.listed = Some(lists);
    }

    fn is_listed(&self, name: &str) -> bool {
        name.contains('.') && self.listed.as_ref().map_or(false, |lists| lists.contains(name))
    }

    pub fn normalise(name: &str) -> String {
        name.trim().trim_end_matches('.').to_lowercase()
    }

    pub fn block(&mut self, domain: &str) {
        let domain = Self::normalise(domain);
        if !domain.is_empty() {
            self.blocked.insert(domain);
        }
    }

    pub fn allow(&mut self, domain: &str) {
        let domain = Self::normalise(domain);
        if !domain.is_empty() {
            self.allowed.insert(domain);
        }
    }

    pub fn safe_search(&mut self, name: &str, target: &str) {
        let (name, target) = (Self::normalise(name), Self::normalise(target));
        if !name.is_empty() && !target.is_empty() {
            self.safe_search.insert(name, target);
        }
    }

    pub fn verdict(&self, queried: &str) -> Verdict {
        let name = Self::normalise(queried);
        let mut rest = name.as_str();
        loop {
            if self.allowed.contains(rest) {
                break;
            }
            if self.blocked.contains(rest) || self.is_listed(rest) {
                return Verdict::Block;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => break,
            }
        }
        match self.safe_search.get(&name) {
            Some(target) => Verdict::SafeSearch(target.clone()),
            None => Verdict::Forward,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Question {
    pub id: u16,
    pub flags: u16,
    pub name: String,
    pub qtype: u16,
    pub end: usize,
}

fn read_u16(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]))
}

fn read_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut after = None;
    let mut jumps = 0;
    let mut total = 0;
    loop {
        let len = *packet.get(pos)? as usize;
        if len & 0xC0 == 0xC0 {
            let low = *packet.get(pos + 1)? as usize;
            if after.is_none() {
                after = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_NAME_JUMPS {
                return None;
            }
            pos = ((len & 0x3F) << 8) | low;
        } else if len == 0 {
            return Some((labels.join("."), after.unwrap_or(pos + 1)));
        } else if len > 63 {
            return None;
        } else {
            let label = packet.get(pos + 1..pos + 1 + len)?;
            total += len + 1;
            if total > 255 {
                return None;
            }
            labels.push(String::from_utf8_lossy(label).to_lowercase());
            pos += 1 + len;
        }
    }
}

pub fn parse_question(packet: &[u8]) -> Option<Question> {
    if packet.len() < HEADER_LEN {
        return None;
    }
    let flags = read_u16(packet, 2)?;
    if flags & FLAG_RESPONSE != 0 || (flags >> 11) & 0xF != 0 {
        return None;
    }
    if read_u16(packet, 4)? != 1 {
        return None;
    }
    let (name, after) = read_name(packet, HEADER_LEN)?;
    let qtype = read_u16(packet, after)?;
    if read_u16(packet, after + 2)? != CLASS_IN {
        return None;
    }
    Some(Question { id: read_u16(packet, 0)?, flags, name, qtype, end: after + 4 })
}

pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RECURSION_DESIRED.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

fn response_start(packet: &[u8], question: &Question, rcode: u8, answers: u16) -> Vec<u8> {
    let flags = FLAG_RESPONSE | (question.flags & FLAG_RECURSION_DESIRED) | FLAG_RECURSION_AVAILABLE | rcode as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&question.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&packet[HEADER_LEN..question.end]);
    out
}

pub fn failure_response(packet: &[u8], question: &Question) -> Vec<u8> {
    response_start(packet, question, RCODE_SERVER_FAILURE, 0)
}

pub fn address_response(packet: &[u8], question: &Question, addresses: &[IpAddr]) -> Vec<u8> {
    let wanted: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|address| matches!((address, question.qtype), (IpAddr::V4(_), TYPE_A) | (IpAddr::V6(_), TYPE_AAAA)))
        .collect();
    let mut out = response_start(packet, question, 0, wanted.len() as u16);
    for address in wanted {
        let (rtype, data): (u16, Vec<u8>) = match address {
            IpAddr::V4(v4) => (TYPE_A, v4.octets().to_vec()),
            IpAddr::V6(v6) => (TYPE_AAAA, v6.octets().to_vec()),
        };
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ANSWER_TTL.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    out
}

pub fn parse_answers(packet: &[u8]) -> Vec<IpAddr> {
    let mut found = Vec::new();
    let (Some(questions), Some(answers)) = (read_u16(packet, 4), read_u16(packet, 6)) else {
        return found;
    };
    let mut pos = HEADER_LEN;
    for _ in 0..questions {
        match read_name(packet, pos) {
            Some((_, after)) => pos = after + 4,
            None => return found,
        }
    }
    for _ in 0..answers {
        let Some((_, after)) = read_name(packet, pos) else { return found };
        let (Some(rtype), Some(length)) = (read_u16(packet, after), read_u16(packet, after + 8)) else { return found };
        let start = after + 10;
        let Some(data) = packet.get(start..start + length as usize) else { return found };
        match (rtype, data.len()) {
            (TYPE_A, 4) => found.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
            (TYPE_AAAA, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(data);
                found.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        pos = start + length as usize;
    }
    found
}

fn forward_udp(upstream: &SocketAddr, packet: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let local: SocketAddr = if upstream.is_ipv4() { "0.0.0.0:0".parse().ok()? } else { "[::]:0".parse().ok()? };
    let socket = UdpSocket::bind(local).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.connect(upstream).ok()?;
    socket.send(packet).ok()?;
    let mut buffer = vec![0u8; MAX_UDP];
    for _ in 0..3 {
        let received = socket.recv(&mut buffer).ok()?;
        if received >= 2 && buffer[..2] == packet[..2] {
            return Some(buffer[..received].to_vec());
        }
    }
    None
}

fn forward_tcp(upstream: &SocketAddr, packet: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(upstream, timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    stream.write_all(&(packet.len() as u16).to_be_bytes()).ok()?;
    stream.write_all(packet).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let mut body = vec![0u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).ok()?;
    Some(body)
}

pub trait Upstream: Send + Sync {
    fn exchange(&self, server: &SocketAddr, packet: &[u8], over_tcp: bool, timeout: Duration) -> Option<Vec<u8>>;
}

pub struct NetUpstream;

impl Upstream for NetUpstream {
    fn exchange(&self, server: &SocketAddr, packet: &[u8], over_tcp: bool, timeout: Duration) -> Option<Vec<u8>> {
        if over_tcp {
            forward_tcp(server, packet, timeout)
        } else {
            forward_udp(server, packet, timeout)
        }
    }
}

pub struct Resolver {
    rules: RwLock<Rules>,
    upstream: Vec<SocketAddr>,
    bypass: RwLock<Option<Vec<SocketAddr>>>,
    transport: Box<dyn Upstream>,
    sinkhole_v4: Ipv4Addr,
    sinkhole_v6: Ipv6Addr,
    timeout: Duration,
}

impl Resolver {
    pub fn new(upstream: Vec<SocketAddr>, sinkhole_v4: Ipv4Addr, sinkhole_v6: Ipv6Addr, timeout: Duration) -> Resolver {
        Resolver::with_transport(upstream, Box::new(NetUpstream), sinkhole_v4, sinkhole_v6, timeout)
    }

    pub fn with_transport(
        upstream: Vec<SocketAddr>,
        transport: Box<dyn Upstream>,
        sinkhole_v4: Ipv4Addr,
        sinkhole_v6: Ipv6Addr,
        timeout: Duration,
    ) -> Resolver {
        Resolver { rules: RwLock::new(Rules::default()), upstream, bypass: RwLock::new(None), transport, sinkhole_v4, sinkhole_v6, timeout }
    }

    pub fn set_bypass(&self, servers: Option<Vec<SocketAddr>>) {
        if let Ok(mut current) = self.bypass.write() {
            *current = servers;
        }
    }

    pub fn set_rules(&self, rules: Rules) {
        if let Ok(mut current) = self.rules.write() {
            *current = rules;
        }
    }

    fn verdict(&self, name: &str) -> Verdict {
        self.rules.read().map(|rules| rules.verdict(name)).unwrap_or(Verdict::Forward)
    }

    pub fn blocked_reply(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let question = parse_question(packet)?;
        match self.verdict(&question.name) {
            Verdict::Block => Some(address_response(
                packet,
                &question,
                &[IpAddr::V4(self.sinkhole_v4), IpAddr::V6(self.sinkhole_v6)],
            )),
            _ => None,
        }
    }

    pub fn handle(&self, packet: &[u8], over_tcp: bool) -> Option<Vec<u8>> {
        let Some(question) = parse_question(packet) else {
            return self.forward(packet, over_tcp);
        };
        match self.verdict(&question.name) {
            Verdict::Block => Some(address_response(
                packet,
                &question,
                &[IpAddr::V4(self.sinkhole_v4), IpAddr::V6(self.sinkhole_v6)],
            )),
            Verdict::SafeSearch(target) => Some(self.safe_search_answer(packet, &question, &target)),
            Verdict::Forward => self.forward(packet, over_tcp),
        }
    }

    fn forward(&self, packet: &[u8], over_tcp: bool) -> Option<Vec<u8>> {
        let bypass = self.bypass.read().ok().and_then(|servers| servers.clone());
        bypass
            .as_ref()
            .unwrap_or(&self.upstream)
            .iter()
            .find_map(|upstream| self.transport.exchange(upstream, packet, over_tcp, self.timeout))
    }

    fn safe_search_answer(&self, packet: &[u8], question: &Question, target: &str) -> Vec<u8> {
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return address_response(packet, question, &[]);
        }
        let lookup = build_query(question.id, target, question.qtype);
        match self.forward(&lookup, false) {
            Some(reply) => address_response(packet, question, &parse_answers(&reply)),
            None => failure_response(packet, question),
        }
    }
}

pub struct Server {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
}

impl Server {
    pub fn start(resolver: Arc<Resolver>, udp_bind: SocketAddr, tcp_bind: SocketAddr) -> Result<Server, String> {
        let udp = crate::port_claim::udp(udp_bind).map_err(|e| format!("could not listen on UDP {udp_bind}: {e}"))?;
        udp.set_read_timeout(Some(Duration::from_millis(250))).map_err(|e| e.to_string())?;
        let tcp = crate::port_claim::tcp(tcp_bind).map_err(|e| format!("could not listen on TCP {tcp_bind}: {e}"))?;
        tcp.set_nonblocking(true).map_err(|e| e.to_string())?;
        let udp_addr = udp.local_addr().map_err(|e| e.to_string())?;
        let tcp_addr = tcp.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicUsize::new(0));

        let udp_thread = {
            let (resolver, stop, in_flight) = (Arc::clone(&resolver), Arc::clone(&stop), Arc::clone(&in_flight));
            thread::spawn(move || serve_udp(udp, resolver, stop, in_flight))
        };
        let tcp_thread = {
            let (resolver, stop, in_flight) = (resolver, Arc::clone(&stop), in_flight);
            thread::spawn(move || serve_tcp(tcp, resolver, stop, in_flight))
        };
        Ok(Server { stop, threads: vec![udp_thread, tcp_thread], udp_addr, tcp_addr })
    }

    pub fn alive(&self) -> bool {
        self.threads.iter().all(|handle| !handle.is_finished())
    }

    #[cfg(test)]
    pub fn crash(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

struct InFlight(Arc<AtomicUsize>);

impl InFlight {
    fn enter(counter: &Arc<AtomicUsize>) -> Option<InFlight> {
        if counter.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(InFlight(Arc::clone(counter)))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_udp(socket: UdpSocket, resolver: Arc<Resolver>, stop: Arc<AtomicBool>, in_flight: Arc<AtomicUsize>) {
    let mut buffer = vec![0u8; MAX_UDP];
    while !stop.load(Ordering::SeqCst) {
        let Ok((received, from)) = socket.recv_from(&mut buffer) else { continue };
        if let Some(reply) = resolver.blocked_reply(&buffer[..received]) {
            let _ = socket.send_to(&reply, from);
            continue;
        }
        let Some(slot) = InFlight::enter(&in_flight) else { continue };
        let Ok(reply_socket) = socket.try_clone() else { continue };
        let packet = buffer[..received].to_vec();
        let resolver = Arc::clone(&resolver);
        thread::spawn(move || {
            let _slot = slot;
            if let Some(reply) = resolver.handle(&packet, false) {
                let _ = reply_socket.send_to(&reply, from);
            }
        });
    }
}

fn serve_tcp(listener: TcpListener, resolver: Arc<Resolver>, stop: Arc<AtomicBool>, in_flight: Arc<AtomicUsize>) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let Some(slot) = InFlight::enter(&in_flight) else { continue };
                if stream.set_nonblocking(false).is_err() || stream.set_read_timeout(Some(Duration::from_secs(5))).is_err() {
                    continue;
                }
                let resolver = Arc::clone(&resolver);
                thread::spawn(move || {
                    let _slot = slot;
                    serve_tcp_connection(stream, &resolver);
                });
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn serve_tcp_connection<S: Read + Write>(mut stream: S, resolver: &Resolver) {
    loop {
        let mut length = [0u8; 2];
        if stream.read_exact(&mut length).is_err() {
            return;
        }
        let mut packet = vec![0u8; u16::from_be_bytes(length) as usize];
        if stream.read_exact(&mut packet).is_err() {
            return;
        }
        let Some(reply) = resolver.handle(&packet, true) else { return };
        if stream.write_all(&(reply.len() as u16).to_be_bytes()).is_err() || stream.write_all(&reply).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Duration = Duration::from_millis(600);
    const LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);

    fn rules() -> Rules {
        let mut rules = Rules::default();
        rules.block("example.com");
        rules.allow("docs.example.com");
        rules.safe_search("www.google.com", "forcesafesearch.google.com");
        rules.safe_search("google.com", "forcesafesearch.google.com");
        rules
    }

    #[test]
    fn blocking_a_domain_blocks_every_subdomain() {
        let rules = rules();
        for name in ["example.com", "www.example.com", "a.b.c.example.com", "EXAMPLE.com.", " Www.Example.Com "] {
            assert_eq!(rules.verdict(name), Verdict::Block, "{name}");
        }
    }

    #[test]
    fn lookalike_names_are_not_blocked() {
        let rules = rules();
        for name in ["notexample.com", "example.com.evil.org", "example.org", "com", "", "xexample.com"] {
            assert_eq!(rules.verdict(name), Verdict::Forward, "{name}");
        }
    }

    #[test]
    fn the_most_specific_exception_wins() {
        let rules = rules();
        assert_eq!(rules.verdict("docs.example.com"), Verdict::Forward);
        assert_eq!(rules.verdict("www.docs.example.com"), Verdict::Forward);
        assert_eq!(rules.verdict("other.example.com"), Verdict::Block);
    }

    fn listed(names: &[&str]) -> Rules {
        use crate::bundled_lists::{HashedSet, Lists};
        let mut rules = Rules::default();
        rules.use_lists(Arc::new(Lists::new(vec![HashedSet::from_names(names.iter().copied())])));
        rules
    }

    #[test]
    fn a_listed_domain_blocks_itself_and_every_subdomain_but_not_its_parent() {
        let rules = listed(&["bad.example.com"]);
        for name in ["bad.example.com", "www.bad.example.com", "a.b.bad.example.com", "BAD.example.com."] {
            assert_eq!(rules.verdict(name), Verdict::Block, "{name}");
        }
        for name in ["example.com", "good.example.com", "xbad.example.com", "bad.example.org", "com"] {
            assert_eq!(rules.verdict(name), Verdict::Forward, "{name}");
        }
    }

    #[test]
    fn an_allowed_domain_beats_a_listed_one() {
        let mut rules = listed(&["shop.example"]);
        rules.allow("shop.example");
        assert_eq!(rules.verdict("shop.example"), Verdict::Forward);
        assert_eq!(rules.verdict("www.shop.example"), Verdict::Forward);
        let mut narrower = listed(&["shop.example"]);
        narrower.allow("help.shop.example");
        assert_eq!(narrower.verdict("help.shop.example"), Verdict::Forward);
        assert_eq!(narrower.verdict("pay.shop.example"), Verdict::Block);
    }

    #[test]
    fn the_users_own_sites_and_the_lists_both_block_and_neither_hides_the_other() {
        let mut rules = listed(&["listed.example"]);
        rules.block("mine.example");
        assert_eq!(rules.verdict("www.listed.example"), Verdict::Block);
        assert_eq!(rules.verdict("www.mine.example"), Verdict::Block);
        let without_mine = listed(&["listed.example"]);
        assert_eq!(without_mine.verdict("www.listed.example"), Verdict::Block);
        assert_eq!(without_mine.verdict("www.mine.example"), Verdict::Forward);
    }

    #[test]
    fn a_resolver_without_lists_blocks_only_what_it_was_told() {
        let rules = rules();
        assert_eq!(rules.verdict("anything.example"), Verdict::Forward);
    }

    #[test]
    fn safe_search_applies_to_the_listed_names_only() {
        let rules = rules();
        assert_eq!(rules.verdict("www.google.com"), Verdict::SafeSearch("forcesafesearch.google.com".to_string()));
        assert_eq!(rules.verdict("maps.google.com"), Verdict::Forward);
        let mut blocked = rules;
        blocked.block("google.com");
        assert_eq!(blocked.verdict("www.google.com"), Verdict::Block);
    }

    #[test]
    fn a_question_is_read_back_from_a_built_query() {
        let packet = build_query(0x1234, "Www.Example.com", TYPE_A);
        let question = parse_question(&packet).unwrap();
        assert_eq!((question.id, question.name.as_str(), question.qtype, question.end), (0x1234, "www.example.com", TYPE_A, packet.len()));
    }

    #[test]
    fn compressed_names_are_followed_but_loops_are_refused() {
        let mut packet = build_query(1, "example.com", TYPE_A);
        let at = packet.len();
        packet.extend_from_slice(&[3, b'w', b'w', b'w', 0xC0, 12]);
        assert_eq!(read_name(&packet, at).map(|(name, next)| (name, next)), Some(("www.example.com".to_string(), at + 6)));

        let mut looped = build_query(1, "a.com", TYPE_A);
        looped[12] = 0xC0;
        looped[13] = 12;
        assert!(parse_question(&looped).is_none());
    }

    #[test]
    fn damaged_packets_never_panic() {
        let valid = build_query(7, "www.example.com", TYPE_A);
        for cut in 0..valid.len() {
            let _ = parse_question(&valid[..cut]);
            let _ = parse_answers(&valid[..cut]);
        }
        let mut seed = 12345u32;
        for _ in 0..2000 {
            let packet: Vec<u8> = (0..(seed % 80)).map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 24) as u8
            }).collect();
            let _ = parse_question(&packet);
            let _ = parse_answers(&packet);
        }
    }

    #[test]
    fn responses_carry_the_right_records() {
        let packet = build_query(9, "x.example.com", TYPE_A);
        let question = parse_question(&packet).unwrap();
        let both = [IpAddr::V4(LOOPBACK), IpAddr::V6(Ipv6Addr::LOCALHOST)];
        assert_eq!(parse_answers(&address_response(&packet, &question, &both)), vec![IpAddr::V4(LOOPBACK)]);

        let packet6 = build_query(9, "x.example.com", TYPE_AAAA);
        let question6 = parse_question(&packet6).unwrap();
        assert_eq!(parse_answers(&address_response(&packet6, &question6, &both)), vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);

        let https = build_query(9, "x.example.com", 65);
        let question_https = parse_question(&https).unwrap();
        let reply = address_response(&https, &question_https, &both);
        assert_eq!((read_u16(&reply, 6), reply[3] & 0x0F), (Some(0), 0));
        assert_eq!(failure_response(&packet, &question)[3] & 0x0F, RCODE_SERVER_FAILURE);
    }

    fn fake_upstream(known: HashMap<String, IpAddr>) -> (SocketAddr, Arc<AtomicBool>) {
        let (udp, tcp) = (0..100)
            .find_map(|_| {
                let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
                let tcp = TcpListener::bind(udp.local_addr().ok()?).ok()?;
                Some((udp, tcp))
            })
            .expect("no port free for both UDP and TCP");
        udp.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let address = udp.local_addr().unwrap();
        tcp.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let answer = move |packet: &[u8]| -> Option<Vec<u8>> {
            let question = parse_question(packet)?;
            Some(match known.get(&question.name) {
                Some(address) => address_response(packet, &question, &[*address]),
                None => address_response(packet, &question, &[]),
            })
        };
        let (answer_udp, stop_udp) = (answer.clone(), Arc::clone(&stop));
        thread::spawn(move || {
            let mut buffer = vec![0u8; MAX_UDP];
            while !stop_udp.load(Ordering::SeqCst) {
                if let Ok((received, from)) = udp.recv_from(&mut buffer) {
                    if let Some(reply) = answer_udp(&buffer[..received]) {
                        let _ = udp.send_to(&reply, from);
                    }
                }
            }
        });
        let stop_tcp = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop_tcp.load(Ordering::SeqCst) {
                match tcp.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let mut length = [0u8; 2];
                        if stream.read_exact(&mut length).is_ok() {
                            let mut packet = vec![0u8; u16::from_be_bytes(length) as usize];
                            if stream.read_exact(&mut packet).is_ok() {
                                if let Some(reply) = answer(&packet) {
                                    let _ = stream.write_all(&(reply.len() as u16).to_be_bytes());
                                    let _ = stream.write_all(&reply);
                                }
                            }
                        }
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        (address, stop)
    }

    fn udp_ask(server: SocketAddr, name: &str, qtype: u16) -> Vec<u8> {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        socket.send_to(&build_query(0x4242, name, qtype), server).unwrap();
        let mut buffer = vec![0u8; MAX_UDP];
        let received = socket.recv(&mut buffer).unwrap();
        buffer[..received].to_vec()
    }

    fn tcp_ask(server: SocketAddr, name: &str, qtype: u16) -> Vec<u8> {
        let packet = build_query(0x4343, name, qtype);
        let mut stream = TcpStream::connect(server).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.write_all(&(packet.len() as u16).to_be_bytes()).unwrap();
        stream.write_all(&packet).unwrap();
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut body).unwrap();
        body
    }

    fn running(upstream: SocketAddr) -> Server {
        let resolver = Arc::new(Resolver::new(vec![upstream], LOOPBACK, Ipv6Addr::LOCALHOST, SHORT));
        resolver.set_rules(rules());
        Server::start(resolver, "127.0.0.1:0".parse().unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    fn known() -> HashMap<String, IpAddr> {
        HashMap::from([
            ("allowed.org".to_string(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))),
            ("docs.example.com".to_string(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))),
            ("forcesafesearch.google.com".to_string(), IpAddr::V4(Ipv4Addr::new(216, 239, 38, 120))),
        ])
    }

    #[test]
    #[ignore]
    fn live_loopback_udp_server_blocks_forwards_and_rewrites() {
        let (upstream, stop_upstream) = fake_upstream(known());
        let server = running(upstream);

        let blocked = udp_ask(server.udp_addr, "deep.sub.example.com", TYPE_A);
        assert_eq!(parse_answers(&blocked), vec![IpAddr::V4(LOOPBACK)]);
        assert_eq!(parse_answers(&udp_ask(server.udp_addr, "deep.sub.example.com", TYPE_AAAA)), vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);

        assert_eq!(parse_answers(&udp_ask(server.udp_addr, "allowed.org", TYPE_A)), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        assert_eq!(parse_answers(&udp_ask(server.udp_addr, "docs.example.com", TYPE_A)), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))]);

        let safe = udp_ask(server.udp_addr, "www.google.com", TYPE_A);
        assert_eq!(parse_answers(&safe), vec![IpAddr::V4(Ipv4Addr::new(216, 239, 38, 120))]);
        assert_eq!(read_name(&safe, HEADER_LEN).unwrap().0, "www.google.com");

        let garbage = UdpSocket::bind("127.0.0.1:0").unwrap();
        garbage.send_to(&[1, 2, 3], server.udp_addr).unwrap();
        assert_eq!(parse_answers(&udp_ask(server.udp_addr, "allowed.org", TYPE_A)).len(), 1);

        server.stop();
        stop_upstream.store(true, Ordering::SeqCst);
    }

    #[test]
    #[ignore]
    fn live_loopback_tcp_server_blocks_and_forwards() {
        let (upstream, stop_upstream) = fake_upstream(known());
        let server = running(upstream);
        assert_eq!(parse_answers(&tcp_ask(server.tcp_addr, "x.example.com", TYPE_A)), vec![IpAddr::V4(LOOPBACK)]);
        assert_eq!(parse_answers(&tcp_ask(server.tcp_addr, "allowed.org", TYPE_A)), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        server.stop();
        stop_upstream.store(true, Ordering::SeqCst);
    }

    struct FakeUpstream {
        known: HashMap<String, IpAddr>,
        down: HashSet<SocketAddr>,
        calls: std::sync::Mutex<Vec<(SocketAddr, bool)>>,
    }

    impl FakeUpstream {
        fn new(known: HashMap<String, IpAddr>, down: &[SocketAddr]) -> Arc<FakeUpstream> {
            Arc::new(FakeUpstream { known, down: down.iter().copied().collect(), calls: Default::default() })
        }

        fn calls(&self) -> Vec<(SocketAddr, bool)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Upstream for Arc<FakeUpstream> {
        fn exchange(&self, server: &SocketAddr, packet: &[u8], over_tcp: bool, _timeout: Duration) -> Option<Vec<u8>> {
            self.calls.lock().unwrap().push((*server, over_tcp));
            if self.down.contains(server) {
                return None;
            }
            let question = parse_question(packet)?;
            let found: Vec<IpAddr> = self.known.get(&question.name).copied().into_iter().collect();
            Some(address_response(packet, &question, &found))
        }
    }

    struct MemoryStream {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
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

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn fake_resolver(servers: &[&str], down: &[&str]) -> (Resolver, Arc<FakeUpstream>) {
        let down: Vec<SocketAddr> = down.iter().map(|text| addr(text)).collect();
        let fake = FakeUpstream::new(known(), &down);
        let resolver = Resolver::with_transport(
            servers.iter().map(|text| addr(text)).collect(),
            Box::new(Arc::clone(&fake)),
            LOOPBACK,
            Ipv6Addr::LOCALHOST,
            SHORT,
        );
        resolver.set_rules(rules());
        (resolver, fake)
    }

    fn frame(packet: &[u8]) -> Vec<u8> {
        let mut out = (packet.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(packet);
        out
    }

    fn unframe(mut bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        while bytes.len() >= 2 {
            let length = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
            packets.push(bytes[2..2 + length].to_vec());
            bytes = &bytes[2 + length..];
        }
        packets
    }

    #[test]
    fn the_resolver_blocks_forwards_and_rewrites_without_any_sockets() {
        let (resolver, fake) = fake_resolver(&["192.0.2.1:53"], &[]);
        let ask = |name: &str, qtype: u16| parse_answers(&resolver.handle(&build_query(0x4242, name, qtype), false).unwrap());

        assert_eq!(ask("deep.sub.example.com", TYPE_A), vec![IpAddr::V4(LOOPBACK)]);
        assert_eq!(ask("deep.sub.example.com", TYPE_AAAA), vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        assert!(fake.calls().is_empty());

        assert_eq!(ask("allowed.org", TYPE_A), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        assert_eq!(ask("docs.example.com", TYPE_A), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))]);
        assert_eq!(fake.calls().len(), 2);

        let safe = resolver.handle(&build_query(0x4242, "www.google.com", TYPE_A), false).unwrap();
        assert_eq!(parse_answers(&safe), vec![IpAddr::V4(Ipv4Addr::new(216, 239, 38, 120))]);
        assert_eq!(read_name(&safe, HEADER_LEN).unwrap().0, "www.google.com");
        assert_eq!(read_u16(&safe, 0), Some(0x4242));

        assert!(resolver.handle(&[1, 2, 3], false).is_none());
        assert_eq!(ask("allowed.org", TYPE_A).len(), 1);
    }

    #[test]
    fn blocked_names_are_answered_without_any_lookup_and_everything_else_is_left_alone() {
        let (resolver, fake) = fake_resolver(&["192.0.2.1:53"], &[]);
        let reply = resolver.blocked_reply(&build_query(7, "deep.sub.example.com", TYPE_A)).unwrap();
        assert_eq!(parse_answers(&reply), vec![IpAddr::V4(LOOPBACK)]);
        assert_eq!(read_u16(&reply, 0), Some(7));

        let reply = resolver.blocked_reply(&build_query(8, "example.com", TYPE_AAAA)).unwrap();
        assert_eq!(parse_answers(&reply), vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);

        assert!(resolver.blocked_reply(&build_query(9, "allowed.org", TYPE_A)).is_none());
        assert!(resolver.blocked_reply(&build_query(10, "docs.example.com", TYPE_A)).is_none());
        assert!(resolver.blocked_reply(&build_query(11, "www.google.com", TYPE_A)).is_none());
        assert!(resolver.blocked_reply(&[1, 2, 3]).is_none());
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn the_transport_used_follows_how_the_question_arrived() {
        let (resolver, fake) = fake_resolver(&["192.0.2.1:53"], &[]);
        resolver.handle(&build_query(1, "allowed.org", TYPE_A), false).unwrap();
        resolver.handle(&build_query(2, "allowed.org", TYPE_A), true).unwrap();
        assert_eq!(fake.calls(), vec![(addr("192.0.2.1:53"), false), (addr("192.0.2.1:53"), true)]);
    }

    #[test]
    fn the_second_upstream_answers_when_the_first_is_down() {
        let (resolver, fake) = fake_resolver(&["192.0.2.1:53", "192.0.2.2:53"], &["192.0.2.1:53"]);
        let reply = resolver.handle(&build_query(3, "allowed.org", TYPE_A), false).unwrap();
        assert_eq!(parse_answers(&reply), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        assert_eq!(fake.calls(), vec![(addr("192.0.2.1:53"), false), (addr("192.0.2.2:53"), false)]);
    }

    #[test]
    fn with_every_upstream_down_lookups_get_no_answer_and_safe_search_fails_closed() {
        let (resolver, _) = fake_resolver(&["192.0.2.1:53", "192.0.2.2:53"], &["192.0.2.1:53", "192.0.2.2:53"]);
        assert!(resolver.handle(&build_query(5, "allowed.org", TYPE_A), false).is_none());
        let reply = resolver.handle(&build_query(5, "www.google.com", TYPE_A), false).unwrap();
        assert_eq!(reply[3] & 0x0F, RCODE_SERVER_FAILURE);
        let blocked = resolver.handle(&build_query(5, "x.example.com", TYPE_A), false).unwrap();
        assert!(parse_answers(&blocked).contains(&IpAddr::V4(LOOPBACK)));
    }

    #[test]
    fn new_rules_apply_to_the_next_lookup() {
        let (resolver, _) = fake_resolver(&["192.0.2.1:53"], &[]);
        let before = resolver.handle(&build_query(6, "allowed.org", TYPE_A), false).unwrap();
        assert_eq!(parse_answers(&before), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        let mut updated = Rules::default();
        updated.block("allowed.org");
        resolver.set_rules(updated);
        let after = resolver.handle(&build_query(6, "www.allowed.org", TYPE_A), false).unwrap();
        assert_eq!(parse_answers(&after), vec![IpAddr::V4(LOOPBACK)]);
    }

    #[test]
    fn a_tcp_connection_serves_several_framed_questions_in_order_from_memory() {
        let (resolver, fake) = fake_resolver(&["192.0.2.1:53"], &[]);
        let mut input = frame(&build_query(10, "x.example.com", TYPE_A));
        input.extend(frame(&build_query(11, "allowed.org", TYPE_A)));
        let mut stream = MemoryStream { input: std::io::Cursor::new(input), output: Vec::new() };
        serve_tcp_connection(&mut stream, &resolver);

        let replies = unframe(&stream.output);
        assert_eq!(replies.len(), 2);
        assert_eq!((read_u16(&replies[0], 0), parse_answers(&replies[0])), (Some(10), vec![IpAddr::V4(LOOPBACK)]));
        assert_eq!(
            (read_u16(&replies[1], 0), parse_answers(&replies[1])),
            (Some(11), vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))])
        );
        assert_eq!(fake.calls(), vec![(addr("192.0.2.1:53"), true)]);
    }

    #[test]
    fn a_tcp_connection_ends_quietly_on_a_cut_off_question() {
        let (resolver, _) = fake_resolver(&["192.0.2.1:53"], &[]);
        let mut input = frame(&build_query(10, "x.example.com", TYPE_A));
        input.extend_from_slice(&[0, 40, 1, 2, 3]);
        let mut stream = MemoryStream { input: std::io::Cursor::new(input), output: Vec::new() };
        serve_tcp_connection(&mut stream, &resolver);
        assert_eq!(unframe(&stream.output).len(), 1);
    }

    #[test]
    fn a_tcp_connection_closes_when_no_upstream_answers() {
        let (resolver, _) = fake_resolver(&["192.0.2.1:53"], &["192.0.2.1:53"]);
        let mut stream = MemoryStream { input: std::io::Cursor::new(frame(&build_query(12, "allowed.org", TYPE_A))), output: Vec::new() };
        serve_tcp_connection(&mut stream, &resolver);
        assert!(stream.output.is_empty());
    }

    #[test]
    #[ignore]
    fn live_check_against_the_real_family_filter() {
        let upstream: Vec<SocketAddr> = vec!["185.228.168.168:53".parse().unwrap(), "185.228.169.168:53".parse().unwrap()];
        let resolver = Arc::new(Resolver::new(upstream, LOOPBACK, Ipv6Addr::LOCALHOST, Duration::from_secs(2)));
        let mut live_rules = Rules::default();
        live_rules.block("example.com");
        live_rules.safe_search("www.google.com", "forcesafesearch.google.com");
        resolver.set_rules(live_rules);
        let bind: SocketAddr = std::env::var("EAGLE_DNS_LIVE_BIND").unwrap_or_else(|_| "127.0.0.1:0".to_string()).parse().unwrap();
        let server = Server::start(resolver, bind, bind).unwrap();
        println!("listening on udp {} tcp {}", server.udp_addr, server.tcp_addr);

        assert!(!parse_answers(&udp_ask(server.udp_addr, "wikipedia.org", TYPE_A)).is_empty());
        assert_eq!(parse_answers(&udp_ask(server.udp_addr, "a.b.example.com", TYPE_A)), vec![IpAddr::V4(LOOPBACK)]);
        assert!(!parse_answers(&tcp_ask(server.tcp_addr, "wikipedia.org", TYPE_A)).is_empty());
        let safe = parse_answers(&udp_ask(server.udp_addr, "www.google.com", TYPE_A));
        println!("www.google.com answered with {:?}", safe);
        assert!(!safe.is_empty());

        let seconds: u64 = std::env::var("EAGLE_DNS_LIVE_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        thread::sleep(Duration::from_secs(seconds));
        server.stop();
    }

    #[test]
    #[ignore]
    fn live_a_server_can_be_stopped_and_the_port_reused() {
        let (upstream, stop_upstream) = fake_upstream(known());
        let first = running(upstream);
        let (udp, tcp) = (first.udp_addr, first.tcp_addr);
        first.stop();
        let resolver = Arc::new(Resolver::new(vec![upstream], LOOPBACK, Ipv6Addr::LOCALHOST, SHORT));
        let again = Server::start(resolver, udp, tcp).unwrap();
        again.stop();
        stop_upstream.store(true, Ordering::SeqCst);
    }
}
