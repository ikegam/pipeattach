//! Between the computer and the radio. The computer gets IP, but the band is
//! narrow: what can be answered here is, and the rest goes out as short as the
//! other side understands.
//!
//! - A normal `ping` becomes a ping of ours, 16 bytes instead of 91. While
//!   one is out, more wait for the same answer.
//! - The answer to a CoAP GET is kept for as long as CoAP allows.
//! - A station that has been silent is said to be unreachable, with a look
//!   every now and then.
//! - Packets lose their headers, for stations that can put them back.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::{vec, vec::Vec};

use coap_lite::{CoapOption, MessageClass, MessageType, Packet as Coap, RequestType, ResponseType};

use super::ip::{self, datagram, echo_reply, is_connect, is_echo_request, udp_packet, unreachable};
use super::ping::{Packet, EVERYONE, EVERYONE_MS, SHORT_KNOWN, SIX_KNOWN};
use super::{sixlowpan, KEEP};

/// CoAP.
const PORT: u16 = 5683;
/// How long to wait for the answer to our ping.
const WAIT_MS: u64 = 3000;
/// A larger ping is a test of large packets.
const SMALL_PING: usize = 84;
/// For an answer to a ping that went out as IP.
const IP_WAIT_MS: u64 = 5000;
/// So many attempts without any sign of life, and a station counts as absent.
const TRIES: u32 = 3;
/// How often to look whether it is back, when someone asks.
const LOOK_MS: u64 = 20_000;
/// How long to believe that a station doesn't answer our pings.
const NO_L2_MS: u64 = 600_000;
/// CoAP's default for how long an answer is good.
const MAX_AGE_S: u32 = 60;
const MAX_WAITING: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// To the computer.
    Answer(Vec<u8>),
    /// To this station.
    Send(u8, Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Knows {
    Unknown,
    /// Doesn't answer our pings; ask again after this time.
    Nothing(u64),
    Pings,
    /// Also what `short` makes.
    Short,
    /// And IPv6.
    Six,
}

/// What the count in a ping or its answer says.
fn mark(p: &Packet) -> Option<Knows> {
    match p.home_count {
        SHORT_KNOWN => Some(Knows::Short),
        SIX_KNOWN => Some(Knows::Six),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    No,
    /// Our ping, once it was sent.
    Ping(u16, Option<u64>),
    /// A ping as IP.
    Ip(u64),
}

struct Peer {
    knows: Knows,
    out: Out,
    /// Pings from the computer that wait for the answer.
    pings: Vec<Vec<u8>>,
    /// Other packets, until we know what the station understands.
    parked: Vec<Vec<u8>>,
    /// Attempts since it was last heard, and when the last one failed.
    failed: u32,
    failed_at: u64,
}

impl Peer {
    fn new() -> Self {
        Self { knows: Knows::Unknown, out: Out::No, pings: vec![], parked: vec![], failed: 0, failed_at: 0 }
    }

    fn unknown(&self, t: u64) -> bool {
        matches!(self.knows, Knows::Unknown) || matches!(self.knows, Knows::Nothing(until) if t >= until)
    }

    fn absent(&self, t: u64) -> bool {
        self.failed >= TRIES && t < self.failed_at + LOOK_MS
    }

    fn fail(&mut self, t: u64) {
        self.failed += 1;
        self.failed_at = t;
    }
}

/// Station, and all of a GET but its number and token.
type Question = (u8, Vec<(u16, Vec<u8>)>);

pub struct Shaper {
    peers: BTreeMap<u8, Peer>,
    seq: u16,
    ready: VecDeque<Action>,
    /// GETs on their way: message number and port of the program.
    asked: VecDeque<(u16, u16, Question)>,
    cache: VecDeque<(Question, Coap, u64)>,
    /// Pings to all stations: those that wait for their round, and the round
    /// that is out: number, when, and its pings.
    all: Vec<Vec<u8>>,
    round: Option<(u16, u64, Vec<Vec<u8>>)>,
    /// Most packets that wait for all stations together, and most answers.
    keep: usize,
}

fn options(p: &Coap) -> Vec<(u16, Vec<u8>)> {
    p.options().flat_map(|(&n, values)| values.iter().map(move |v| (n, v.clone()))).collect()
}

fn path(options: &[(u16, Vec<u8>)]) -> Vec<&[u8]> {
    options.iter().filter(|o| o.0 == u16::from(CoapOption::UriPath)).map(|o| &o.1[..]).collect()
}

impl Shaper {
    pub fn new(seq: u16) -> Self {
        Self {
            peers: BTreeMap::new(),
            seq,
            ready: VecDeque::new(),
            asked: VecDeque::new(),
            cache: VecDeque::new(),
            all: vec![],
            round: None,
            keep: KEEP,
        }
    }

    pub fn keep(&mut self, n: usize) {
        self.keep = n;
    }

    /// Whether too much waits already.
    fn full(&self) -> bool {
        let waiting = self.peers.values().map(|p| p.pings.len() + p.parked.len()).sum::<usize>();
        waiting + self.ready.len() >= self.keep
    }

    fn peer(&mut self, station: u8) -> &mut Peer {
        self.peers.entry(station).or_insert_with(Peer::new)
    }

    /// Something to do that came up by itself.
    pub fn next(&mut self) -> Option<Action> {
        self.ready.pop_front()
    }

    /// What to do with a packet from the computer to station `to`. Nothing for
    /// now, if None.
    pub fn outgoing(&mut self, t: u64, to: u8, packet: Vec<u8>) -> Option<Action> {
        if let Some(answer) = self.cached(t, to, &packet) {
            return Some(Action::Answer(answer));
        }
        self.forget(to, &packet);
        let (seq, full) = (self.seq, self.full());
        let peer = self.peer(to);
        let six = ip::is_ipv6(&packet);
        let ping = is_echo_request(&packet) == Some(true) && packet.len() <= if six { SMALL_PING + 20 } else { SMALL_PING };
        if six && peer.knows != Knows::Six && !peer.unknown(t) {
            return unreachable(&packet, false).map(Action::Answer);
        }
        if (ping || is_connect(&packet)) && peer.absent(t) && peer.out == Out::No {
            return unreachable(&packet, false).map(Action::Answer);
        }
        if ping {
            if full {
                return None;
            }
            if peer.pings.len() < MAX_WAITING {
                peer.pings.push(packet);
            }
            if peer.out == Out::No {
                if !matches!(peer.knows, Knows::Nothing(until) if t < until) {
                    peer.out = Out::Ping(seq, None);
                    self.seq = seq.wrapping_add(1);
                } else {
                    peer.out = Out::Ip(t);
                    return Some(Action::Send(to, peer.pings[0].clone()));
                }
            }
            return None;
        }
        // Ask first what it understands.
        if peer.unknown(t) && (peer.failed == 0 || six) {
            if full {
                return None;
            }
            if peer.out == Out::No {
                peer.out = Out::Ping(seq, None);
                self.seq = seq.wrapping_add(1);
            }
            let peer = self.peer(to);
            if peer.parked.len() < MAX_WAITING {
                peer.parked.push(packet);
            }
            return None;
        }
        Some(Action::Send(to, packet))
    }

    /// A ping from the computer to all stations. One of ours goes out for it,
    /// and each station that answers gives an answer.
    pub fn ping_all(&mut self, packet: Vec<u8>) {
        if self.all.len() < MAX_WAITING {
            self.all.push(packet);
        }
    }

    /// Our next ping: to whom, and its number.
    pub fn ping(&self) -> Option<(u8, u16)> {
        if !self.all.is_empty() && self.round.is_none() {
            return Some((EVERYONE, self.seq));
        }
        self.peers.iter().find_map(|(&to, p)| match p.out {
            Out::Ping(seq, None) => Some((to, seq)),
            _ => None,
        })
    }

    pub fn ping_sent(&mut self, to: u8, t: u64) {
        if to == EVERYONE {
            self.round = Some((self.seq, t, core::mem::take(&mut self.all)));
            self.seq = self.seq.wrapping_add(1);
            return;
        }
        if let Out::Ping(_, at) = &mut self.peer(to).out {
            *at = Some(t);
        }
    }

    pub fn knows_short(&self, station: u8) -> bool {
        self.peers.get(&station).is_some_and(|p| matches!(p.knows, Knows::Short | Knows::Six))
    }

    pub fn knows_six(&self, station: u8) -> bool {
        self.peers.get(&station).is_some_and(|p| p.knows == Knows::Six)
    }

    /// Any packet of ours from this station.
    pub fn heard(&mut self, from: u8) {
        self.peer(from).failed = 0;
    }

    /// A ping from it, which says what it knows.
    pub fn pinged(&mut self, p: &Packet) {
        self.heard(p.from);
        if let Some(knows) = mark(p) {
            self.peer(p.from).knows = knows;
        }
    }

    pub fn pong(&mut self, p: &Packet) {
        self.heard(p.from);
        let peer = self.peer(p.from);
        peer.knows = mark(p).unwrap_or(Knows::Pings);
        let six = peer.knows == Knows::Six;
        if matches!(peer.out, Out::Ping(seq, Some(_)) if seq == p.seq) {
            peer.out = Out::No;
            let answers: Vec<_> = peer
                .pings
                .drain(..)
                // That it answers our ping says nothing about IPv6.
                .filter_map(|r| if ip::is_ipv6(&r) && !six { unreachable(&r, false) } else { echo_reply(&r) })
                .map(Action::Answer)
                .collect();
            let parked: Vec<_> = peer.parked.drain(..).map(|b| Action::Send(p.from, b)).collect();
            self.ready.extend(answers.into_iter().chain(parked));
        }
        if let Some((_, _, pings)) = self.round.as_ref().filter(|r| six && r.0 == p.seq) {
            self.ready.extend(pings.iter().filter_map(|b| sixlowpan::answer_to_all(b, p.from)).map(Action::Answer));
        }
    }

    /// An IP packet that goes to the computer.
    pub fn incoming(&mut self, t: u64, from: u8, packet: &[u8]) {
        self.heard(from);
        let peer = self.peer(from);
        if ip::is_ipv6(packet) {
            peer.knows = Knows::Six;
        }
        if matches!(peer.out, Out::Ip(_)) && is_echo_request(packet) == Some(false) {
            peer.out = Out::No;
            // The first is answered by the packet itself.
            let waiting: Vec<_> =
                peer.pings.drain(..).skip(1).filter_map(|r| echo_reply(&r)).map(Action::Answer).collect();
            self.ready.extend(waiting);
        }
        self.remember(t, from, packet);
    }

    /// Gives up what has waited too long.
    pub fn tick(&mut self, t: u64) {
        self.round.take_if(|r| t >= r.1 + EVERYONE_MS);
        for (&to, peer) in &mut self.peers {
            match peer.out {
                Out::Ping(_, Some(at)) if t >= at + WAIT_MS => {
                    peer.out = Out::No;
                    if matches!(peer.knows, Knows::Pings | Knows::Short | Knows::Six) {
                        peer.fail(t);
                        peer.pings.clear();
                        // Perhaps it has another program now: next time also as IP.
                        if peer.failed + 1 >= TRIES {
                            peer.knows = Knows::Unknown;
                        }
                    } else {
                        peer.knows = Knows::Nothing(t + NO_L2_MS);
                        let (six, four) = peer.pings.drain(..).partition(|p| ip::is_ipv6(p));
                        peer.pings = four;
                        let no = |p: Vec<u8>| unreachable(&p, false).map(Action::Answer);
                        self.ready.extend(Vec::into_iter(six).filter_map(no));
                        // Then as IP, once.
                        if let Some(first) = peer.pings.first() {
                            peer.out = Out::Ip(t);
                            self.ready.push_back(Action::Send(to, first.clone()));
                        }
                    }
                    self.ready.extend(peer.parked.drain(..).map(|b| Action::Send(to, b)));
                }
                Out::Ip(at) if t >= at + IP_WAIT_MS => {
                    peer.out = Out::No;
                    peer.pings.clear();
                    peer.fail(t);
                    // It may just have been away.
                    if peer.failed >= TRIES {
                        peer.knows = Knows::Unknown;
                    }
                }
                _ => {}
            }
        }
    }

    pub fn wake(&self) -> Option<u64> {
        if !self.ready.is_empty() {
            return Some(0);
        }
        let of = |p: &Peer| match p.out {
            Out::No => None,
            Out::Ping(_, None) => Some(0),
            Out::Ping(_, Some(at)) => Some(at + WAIT_MS),
            Out::Ip(at) => Some(at + IP_WAIT_MS),
        };
        let all = match &self.round {
            Some(r) => Some(r.1 + EVERYONE_MS),
            None => (!self.all.is_empty()).then_some(0),
        };
        self.peers.values().filter_map(of).chain(all).min()
    }

    /// A request other than GET may change what it names: no old answers after.
    fn forget(&mut self, to: u8, packet: &[u8]) {
        let four = datagram(packet).filter(|d| d.destination.1 == PORT).map(|d| d.data);
        let six = || sixlowpan::datagram(packet).filter(|d| d.1 == PORT).map(|d| d.2);
        let Some(Ok(request)) = four.or_else(six).map(Coap::from_bytes) else { return };
        let MessageClass::Request(kind) = request.header.code else { return };
        if kind == RequestType::Get {
            return;
        }
        let options = options(&request);
        let path = path(&options);
        self.cache.retain(|c| c.0 .0 != to || self::path(&c.0 .1) != path);
        self.asked.retain(|a| a.2 .0 != to || self::path(&a.2 .1) != path);
    }

    fn cached(&mut self, t: u64, to: u8, packet: &[u8]) -> Option<Vec<u8>> {
        let d = datagram(packet).filter(|d| d.destination.1 == PORT)?;
        let request = Coap::from_bytes(d.data).ok()?;
        if request.header.code != MessageClass::Request(RequestType::Get)
            || request.header.get_type() != MessageType::Confirmable
            // The station has to know who wants news.
            || request.get_option(CoapOption::Observe).is_some()
        {
            return None;
        }
        self.cache.retain(|c| t < c.2);
        let question = (to, options(&request));
        if let Some((_, answer, until)) = self.cache.iter().find(|c| c.0 == question) {
            let mut answer = answer.clone();
            // It has aged here.
            let left = ((until - t) / 1000) as u32;
            let left = left.to_be_bytes().into_iter().skip_while(|&b| b == 0).collect();
            answer.clear_option(CoapOption::MaxAge);
            answer.add_option(CoapOption::MaxAge, left);
            answer.header.message_id = request.header.message_id;
            answer.set_token(request.get_token().to_vec());
            return udp_packet(d.destination, d.source, &answer.to_bytes().ok()?);
        }
        if self.asked.len() >= MAX_WAITING {
            self.asked.pop_front();
        }
        self.asked.push_back((request.header.message_id, d.source.1, question));
        None
    }

    fn remember(&mut self, t: u64, from: u8, packet: &[u8]) {
        let Some(d) = datagram(packet).filter(|d| d.source.1 == PORT) else { return };
        let Ok(answer) = Coap::from_bytes(d.data) else { return };
        let is = |a: &(u16, u16, Question)| a.0 == answer.header.message_id && a.1 == d.destination.1 && a.2 .0 == from;
        let Some(i) = self.asked.iter().position(is) else { return };
        let Some((_, _, question)) = self.asked.remove(i) else { return };
        let good = answer.header.code == MessageClass::Response(ResponseType::Content)
            && answer.header.get_type() == MessageType::Acknowledgement;
        let age = answer.get_first_option(CoapOption::MaxAge);
        let age = age.map_or(MAX_AGE_S, |b| b.iter().fold(0u32, |n, &b| n << 8 | b as u32));
        if good && age > 0 {
            self.cache.retain(|c| c.0 != question);
            if self.cache.len() >= self.keep {
                self.cache.pop_front();
            }
            self.cache.push_back((question, answer, t + age as u64 * 1000));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::short;

    /// A GET, or a POST with a text.
    fn request(path: &str, text: Option<&str>, mid: u16) -> Vec<u8> {
        let mut p = Coap::new();
        p.header.set_type(MessageType::Confirmable);
        p.header.code = MessageClass::Request(if text.is_some() { RequestType::Post } else { RequestType::Get });
        p.header.message_id = mid;
        p.add_option(CoapOption::UriPath, path.as_bytes().to_vec());
        p.payload.extend(text.unwrap_or_default().as_bytes());
        p.to_bytes().unwrap()
    }
    use super::super::ping::Kind;

    const ME: [u8; 4] = [10, 220, 0, 2];
    const IT: [u8; 4] = [10, 220, 0, 1];

    fn ip(protocol: u8, data: &[u8]) -> Vec<u8> {
        short::lengthen(&[&[0x80, 2, 1, protocol], data].concat(), [10, 220, 0]).unwrap()[4..].to_vec()
    }

    fn echo(n: u8) -> Vec<u8> {
        let mut d = vec![8, 0, 0, 0, 0, 1, 0, n];
        let sum = !(0x0800u16 + 1 + n as u16);
        d[2..4].copy_from_slice(&sum.to_be_bytes());
        ip(1, &d)
    }

    fn syn() -> Vec<u8> {
        ip(6, &[1, 2, 0x13, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0])
    }

    fn pong(seq: u16, home_count: u16) -> Packet {
        Packet { kind: Kind::Pong, from: 1, to: 2, seq, unix: 0, home_rssi: None, home_count }
    }

    fn all(s: &mut Shaper) -> Vec<Action> {
        std::iter::from_fn(|| s.next()).collect()
    }

    #[test]
    fn pings_share_one_of_ours() {
        let mut s = Shaper::new(7);
        for n in 0..3 {
            assert_eq!(s.outgoing(n as u64 * 1000, 1, echo(n)), None);
        }
        assert_eq!(s.ping(), Some((1, 7)));
        s.ping_sent(1, 0);
        assert_eq!(s.ping(), None);
        s.pong(&pong(6, 1));
        assert!(all(&mut s).is_empty(), "to an earlier one");
        s.pong(&pong(7, 1));
        let answers: Vec<_> = (0..3).map(|n| Action::Answer(echo_reply(&echo(n)).unwrap())).collect();
        assert_eq!(all(&mut s), answers);
        assert!(!s.knows_short(1));
        s.pong(&pong(0, SHORT_KNOWN));
        assert!(s.knows_short(1));
        let large = ip(1, &[&[8, 0][..], &[0; 100]].concat());
        assert_eq!(s.outgoing(5000, 1, large.clone()), Some(Action::Send(1, large)));
    }

    #[test]
    fn a_station_that_only_knows_ip() {
        let mut s = Shaper::new(0);
        assert_eq!(s.outgoing(0, 1, echo(1)), None);
        assert_eq!(s.outgoing(0, 1, syn()), None);
        s.ping_sent(1, 100);
        s.tick(100 + WAIT_MS);
        assert_eq!(all(&mut s), [Action::Send(1, echo(1)), Action::Send(1, syn())]);
        assert_eq!(s.outgoing(4000, 1, echo(2)), None);
        s.incoming(5000, 1, &echo_reply(&echo(1)).unwrap());
        assert_eq!(all(&mut s), [Action::Answer(echo_reply(&echo(2)).unwrap())]);
        // From now on without asking.
        assert_eq!(s.outgoing(6000, 1, echo(3)), Some(Action::Send(1, echo(3))));
        assert_eq!(s.outgoing(6000, 1, syn()), Some(Action::Send(1, syn())));
    }

    #[test]
    fn an_absent_station_is_not_called_all_the_time() {
        let mut s = Shaper::new(0);
        s.pong(&pong(9, SHORT_KNOWN));
        let mut t = 0;
        for n in 0..TRIES {
            assert_eq!(s.outgoing(t, 1, echo(n as u8)), None);
            s.ping_sent(1, t);
            t += WAIT_MS;
            s.tick(t);
        }
        assert_eq!(all(&mut s), [Action::Send(1, echo(2))], "the last one as IP, too");
        t += IP_WAIT_MS;
        s.tick(t);
        for p in [echo(9), syn()] {
            assert_eq!(s.outgoing(t + 1000, 1, p.clone()), Some(Action::Answer(unreachable(&p, false).unwrap())));
        }
        // It looks again after a while, or when the station is heard.
        assert_eq!(s.outgoing(t + LOOK_MS, 1, echo(9)), None);
        assert!(s.ping().is_some());
        s.ping_sent(1, t + LOOK_MS);
        t += LOOK_MS + WAIT_MS;
        s.tick(t);
        t += IP_WAIT_MS;
        s.tick(t);
        assert!(matches!(s.outgoing(t, 1, echo(9)), Some(Action::Answer(_))));
        s.heard(1);
        assert_eq!(s.outgoing(t, 1, echo(9)), None);
        assert!(s.ping().is_some());
    }

    #[test]
    fn answers_are_kept_for_a_minute() {
        let mut s = Shaper::new(0);
        s.pong(&pong(9, SHORT_KNOWN));
        let get = |mid, path| udp_packet((ME, 40000), (IT, PORT), &request(path, None, mid)).unwrap();
        assert!(matches!(s.outgoing(0, 1, get(1, "status")), Some(Action::Send(..))));
        let mut answer = Coap::new();
        answer.header.message_id = 1;
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.code = MessageClass::Response(ResponseType::Content);
        answer.payload = b"rssi=-32".to_vec();
        let reply = |a: &Coap| udp_packet((IT, PORT), (ME, 40000), &a.to_bytes().unwrap()).unwrap();
        s.incoming(1000, 1, &reply(&answer));
        answer.header.message_id = 2;
        // 60 s, of which 59 are over.
        answer.add_option(CoapOption::MaxAge, vec![1]);
        assert_eq!(s.outgoing(60_000, 1, get(2, "status")), Some(Action::Answer(reply(&answer))));
        assert!(matches!(s.outgoing(60_000, 1, get(3, "other")), Some(Action::Send(..))));
        assert!(matches!(s.outgoing(61_000, 1, get(4, "status")), Some(Action::Send(..))));
        // A message is never answered from here.
        let post = udp_packet((ME, 40000), (IT, PORT), &request("msg", Some("a"), 5)).unwrap();
        assert_eq!(s.outgoing(61_000, 1, post.clone()), Some(Action::Send(1, post)));
    }

    #[test]
    fn ipv6_only_to_those_who_know_it() {
        use super::super::sixlowpan::{address, build, udp_packet as udp6, ICMP};
        let udp = udp6((address(2), 40000), (address(1), 5000), b"x").unwrap();
        // Checksum by way of the answer: it is only given to a correct one.
        let ping = build(ICMP, address(2), address(1), &[128, 0, 0, 0, 0, 1, 0, 1]);
        let ping = ping.map(|mut p| {
            let sum = (0..=0xFFFFu16).find(|n| {
                p[42..44].copy_from_slice(&n.to_be_bytes());
                echo_reply(&p).is_some()
            });
            assert!(sum.is_some());
            p
        });
        let ping = ping.unwrap();
        let refused = |p: &[u8]| Action::Answer(unreachable(p, false).unwrap());

        let mut s = Shaper::new(0);
        assert_eq!((s.outgoing(0, 1, udp.clone()), s.outgoing(0, 1, ping.clone())), (None, None));
        s.ping_sent(1, 0);
        s.pong(&pong(0, SIX_KNOWN));
        assert!(s.knows_six(1) && s.knows_short(1));
        assert_eq!(all(&mut s), [Action::Answer(echo_reply(&ping).unwrap()), Action::Send(1, udp.clone())]);

        // Answers our pings, but has no IPv6.
        let mut s = Shaper::new(0);
        s.outgoing(0, 1, ping.clone());
        s.ping_sent(1, 0);
        s.pong(&pong(0, SHORT_KNOWN));
        assert_eq!(all(&mut s), [refused(&ping)]);
        assert_eq!(s.outgoing(1, 1, udp.clone()), Some(refused(&udp)));

        // Doesn't answer at all.
        let mut s = Shaper::new(0);
        s.outgoing(0, 1, ping.clone());
        s.outgoing(0, 1, echo(1));
        s.ping_sent(1, 0);
        s.tick(WAIT_MS);
        assert_eq!(all(&mut s), [refused(&ping), Action::Send(1, echo(1))]);
        // Its own IPv6 packet says enough.
        s.incoming(WAIT_MS, 1, &udp6((address(1), 1), (address(2), 5000), b"").unwrap());
        assert_eq!(s.outgoing(WAIT_MS, 1, udp.clone()), Some(Action::Send(1, udp)));
    }

    #[test]
    fn a_ping_to_all_stations() {
        let ping = |n: u8| {
            let mut all = [0; 16];
            (all[0], all[1], all[15]) = (0xFF, 2, 1);
            sixlowpan::build(sixlowpan::ICMP, sixlowpan::link_local(2), all, &[128, 0, 0, 0, 0, 1, 0, n]).unwrap()
        };
        // A wrong checksum gets no answer, so put in the right one.
        let good = |n| {
            let mut p = ping(n);
            (0..=0xFFFFu16).find(|c| {
                p[42..44].copy_from_slice(&c.to_be_bytes());
                sixlowpan::answer_to_all(&p, 1).is_some()
            });
            p
        };
        let from = |station, seq| Packet { from: station, ..pong(seq, SIX_KNOWN) };
        let answer = |n, station| Action::Answer(sixlowpan::answer_to_all(&good(n), station).unwrap());
        let mut s = Shaper::new(7);
        s.ping_all(good(1));
        assert_eq!((s.ping(), s.wake()), (Some((EVERYONE, 7)), Some(0)));
        s.ping_sent(EVERYONE, 0);
        s.ping_all(good(2));
        assert_eq!((s.ping(), s.wake()), (None, Some(EVERYONE_MS)));
        s.pong(&from(1, 7));
        s.pong(&from(3, 7));
        assert_eq!(all(&mut s), [answer(1, 1), answer(1, 3)]);
        s.pong(&Packet { from: 4, ..pong(7, 0) });
        assert_eq!(all(&mut s), [], "has no IPv6");
        s.tick(EVERYONE_MS);
        assert_eq!(s.ping(), Some((EVERYONE, 8)));
        s.pong(&from(1, 7));
        assert_eq!(all(&mut s), [], "too late");
    }

    #[test]
    fn no_old_answers_after_a_change() {
        let mut s = Shaper::new(0);
        s.pong(&pong(9, SHORT_KNOWN));
        let ask = |mid, kind, path: &str, observe: bool| {
            let mut c = Coap::from_bytes(&request(path, None, mid)).unwrap();
            c.header.code = MessageClass::Request(kind);
            if observe {
                c.add_option(CoapOption::Observe, vec![]);
            }
            udp_packet((ME, 40000), (IT, PORT), &c.to_bytes().unwrap()).unwrap()
        };
        let sent = |a: Option<Action>| matches!(a, Some(Action::Send(..)));
        let answer = |s: &mut Shaper, mid| {
            let mut a = Coap::new();
            a.header.message_id = mid;
            a.header.set_type(MessageType::Acknowledgement);
            a.header.code = MessageClass::Response(ResponseType::Content);
            s.incoming(0, 1, &udp_packet((IT, PORT), (ME, 40000), &a.to_bytes().unwrap()).unwrap());
        };
        for (mid, path) in [(1, "led"), (2, "status")] {
            assert!(sent(s.outgoing(0, 1, ask(mid, RequestType::Get, path, false))));
            answer(&mut s, mid);
            assert!(!sent(s.outgoing(0, 1, ask(mid, RequestType::Get, path, false))));
        }
        assert!(sent(s.outgoing(0, 1, ask(3, RequestType::Get, "led", true))), "wants news");
        assert!(sent(s.outgoing(0, 1, ask(4, RequestType::Put, "led", false))));
        assert!(sent(s.outgoing(0, 1, ask(5, RequestType::Get, "led", false))));
        assert!(!sent(s.outgoing(0, 1, ask(6, RequestType::Get, "status", false))), "something else");
    }

}
