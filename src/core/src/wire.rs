// SPDX-License-Identifier: GPL-2.0
//! What goes over the wire. Everything here works on plain byte slices.
//!
//! ```text
//! IP | TCP (20) | shim (12) | WireGuard message without its first 4 bytes
//! ```
//!
//! The first word of a WireGuard message is its type and three zero bytes; the
//! shim stands in for it, so the cost over the original message is 8 bytes and
//! the default WireGuard MTU of 1420 still makes 1500 byte packets over IPv4.

/// Bumped with every incompatible change.
pub const PROTO: u8 = 2;
pub const SHIM: usize = 12;
pub const TYPELEN: usize = 4;
pub const TCP_HLEN: usize = 20;
pub const UDP_HLEN: usize = 8;
/// Largest message length the FEC header can describe.
pub const MAX_LEN: usize = 0x3fff;

/// Data packets per FEC group, parity packets per group.
pub const KMAX: usize = 128;
pub const MMAX: usize = 16;

pub const NOGRP: u8 = 0xff;
/// DATA flag: this is a retransmission.
pub const F_RETX: u8 = 0x01;
/// DATA flags: log2 of the distance between packets of a FEC group.
pub const F_STRIDE: u8 = 0x30;
pub const LANES: usize = 8;

pub const TH_SYN: u8 = 0x02;
pub const TH_RST: u8 = 0x04;
pub const TH_PSH: u8 = 0x08;
pub const TH_ACK: u8 = 0x10;
pub const TH_FIN: u8 = 0x01;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// WireGuard message of this type (1..=4)
    Data(u8),
    /// FEC row
    Parity(u8),
    Ack,
    Hello,
    Fwd,
}

impl Kind {
    pub const fn encode(self) -> u8 {
        match self {
            Kind::Data(t) => 0xd0 | t,
            Kind::Parity(r) => 0xe0 | r,
            Kind::Ack => 0xa0,
            Kind::Hello => 0xc0,
            Kind::Fwd => 0xf0,
        }
    }

    pub const fn decode(b: u8) -> Option<Kind> {
        match b {
            0xd1 | 0xd2 | 0xd3 | 0xd4 => Some(Kind::Data(b & 15)),
            0xe0..=0xef => Some(Kind::Parity(b & 15)),
            0xa0 => Some(Kind::Ack),
            0xc0 => Some(Kind::Hello),
            0xf0 => Some(Kind::Fwd),
            _ => None,
        }
    }
}

/// The shim header. `tn` numbers transmissions and is unique per packet on the
/// wire; `dn` numbers data and is kept by retransmissions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Shim {
    pub kind: Kind,
    /// DATA: position in the FEC group or `NOGRP`. PARITY: group size - 1.
    pub a: u8,
    pub tn: u32,
    /// DATA: data number. PARITY: data number of the group's first packet.
    pub dn: u32,
    /// DATA: `DataExt`. PARITY: coded `Coded` of the group.
    pub c: [u8; 4],
}

impl Shim {
    pub fn control(kind: Kind) -> Shim {
        Shim { kind, a: 0, tn: 0, dn: 0, c: [0; 4] }
    }

    pub fn write(&self, p: &mut [u8; SHIM]) {
        let (t, d) = (self.tn.to_be_bytes(), self.dn.to_be_bytes());
        *p = [
            self.kind.encode(), self.a, t[1], t[2], t[3], d[1], d[2], d[3], self.c[0], self.c[1], self.c[2], self.c[3],
        ];
    }

    pub fn set_tn(p: &mut [u8; SHIM], tn: u32) {
        p[2..5].copy_from_slice(&tn.to_be_bytes()[1..]);
    }

    pub fn read(p: &[u8; SHIM]) -> Option<Shim> {
        Some(Shim {
            kind: Kind::decode(p[0])?,
            a: p[1],
            tn: u32::from_be_bytes([0, p[2], p[3], p[4]]),
            dn: u32::from_be_bytes([0, p[5], p[6], p[7]]),
            c: [p[8], p[9], p[10], p[11]],
        })
    }
}

/// Extension of a DATA shim.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DataExt {
    pub flags: u8,
    /// Sender's smoothed round trip time, us (coarse)
    pub rtt: u32,
    /// Distance to the previous packet of the same inner flow. The receiver
    /// keeps order only along these chains; 0: deliver at once.
    pub prev: u16,
}

impl DataExt {
    pub fn stride(&self) -> u8 {
        1 << ((self.flags & F_STRIDE) >> 4)
    }

    pub fn encode(&self) -> [u8; 4] {
        let p = self.prev.to_be_bytes();
        [self.flags, rtt_enc(self.rtt), p[0], p[1]]
    }

    pub fn decode(c: [u8; 4]) -> DataExt {
        DataExt { flags: c[0], rtt: rtt_dec(c[1]), prev: u16::from_be_bytes([c[2], c[3]]) }
    }
}

/// What parity restores besides the payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Coded {
    pub mtype: u8,
    pub len: u16,
    pub prev: u16,
}

impl Coded {
    pub fn encode(&self) -> [u8; 4] {
        let t = ((self.mtype as u16 - 1) << 14 | self.len).to_be_bytes();
        let p = self.prev.to_be_bytes();
        [t[0], t[1], p[0], p[1]]
    }

    pub fn decode(c: [u8; 4]) -> Coded {
        let t = u16::from_be_bytes([c[0], c[1]]);
        Coded { mtype: (t >> 14) as u8 + 1, len: t & MAX_LEN as u16, prev: u16::from_be_bytes([c[2], c[3]]) }
    }
}

/// Microseconds in one byte: 5 bit exponent, 3 bit mantissa.
pub const fn rtt_enc(us: u32) -> u8 {
    let v = us >> 3;
    let e = 32 - v.leading_zeros();
    if e == 0 {
        return (us & 7) as u8;
    }
    (e << 3 | (us >> (e - 1)) & 7) as u8
}

pub const fn rtt_dec(v: u8) -> u32 {
    let (e, m) = ((v >> 3) as u32, (v & 7) as u32);
    if e == 0 {
        m
    } else {
        (8 | m) << (e - 1)
    }
}

/// Feedback, sent for a few times per round trip and when something is missing.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct AckInfo {
    /// Highest transmission number seen, and the receiver's clock at that time
    pub tn_max: u32,
    pub rx_us: u32,
    /// Time from then until this ack was sent
    pub delay_us: u32,
    /// Cumulative bytes received, see `wire_len()`
    pub bytes: u32,
    /// Loss statistics: packets received among those up to `fin_tn`. That one
    /// trails `tn_max` by the reordering of the path.
    pub fin_tn: u32,
    pub fin_pkts: u32,
    /// Everything before this was received or given up
    pub dn_next: u32,
}

pub const ACK_FIXED: usize = 30;
pub const RANGE: usize = 6;
pub const MAX_RANGES: usize = 220;

impl AckInfo {
    pub fn write(&self, p: &mut [u8; ACK_FIXED], ranges: u16) {
        for (i, v) in [self.tn_max, self.rx_us, self.delay_us, self.bytes, self.fin_tn, self.fin_pkts, self.dn_next].iter().enumerate() {
            p[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        p[28..30].copy_from_slice(&ranges.to_be_bytes());
    }

    /// Returns the fixed part and the bytes that hold the ranges.
    pub fn read(p: &[u8]) -> Option<(AckInfo, &[u8])> {
        let (f, rest) = p.split_at_checked(ACK_FIXED)?;
        let w = |i: usize| u32::from_be_bytes([f[i * 4], f[i * 4 + 1], f[i * 4 + 2], f[i * 4 + 3]]);
        let n = u16::from_be_bytes([f[28], f[29]]) as usize;
        let info = AckInfo {
            tn_max: w(0),
            rx_us: w(1),
            delay_us: w(2),
            bytes: w(3),
            fin_tn: w(4),
            fin_pkts: w(5),
            dn_next: w(6),
        };
        Some((info, &rest[..(n * RANGE).min(rest.len() / RANGE * RANGE)]))
    }
}

pub fn put_range(p: &mut [u8], dn: u32, len: u16) {
    p[..4].copy_from_slice(&dn.to_be_bytes());
    p[4..6].copy_from_slice(&len.to_be_bytes());
}

pub fn ranges(p: &[u8]) -> impl Iterator<Item = (u32, u16)> + '_ {
    p.chunks_exact(RANGE).map(|r| (u32::from_be_bytes([r[0], r[1], r[2], r[3]]), u16::from_be_bytes([r[4], r[5]])))
}

/// Exchanged once per connection, repeated until acknowledged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hello {
    pub version: u8,
    pub flags: u8,
    pub mss: u16,
    /// Connection id, tells a restarted peer from the old one
    pub cid: u32,
    /// Sender's clock, echoed for a round trip sample (0: none)
    pub ts: u32,
    pub echo: u32,
}

/// I have your HELLO
pub const H_SEEN: u8 = 1;
/// I do not know whether you have mine
pub const H_WANT: u8 = 2;
pub const HELLO_LEN: usize = 16;

impl Hello {
    pub fn encode(&self) -> [u8; HELLO_LEN] {
        let mut p = [0; HELLO_LEN];
        p[0] = self.version;
        p[1] = self.flags;
        p[2..4].copy_from_slice(&self.mss.to_be_bytes());
        p[4..8].copy_from_slice(&self.cid.to_be_bytes());
        p[8..12].copy_from_slice(&self.ts.to_be_bytes());
        p[12..16].copy_from_slice(&self.echo.to_be_bytes());
        p
    }

    pub fn decode(p: &[u8]) -> Option<Hello> {
        let p: &[u8; HELLO_LEN] = p.get(..HELLO_LEN)?.try_into().ok()?;
        Some(Hello {
            version: p[0],
            flags: p[1],
            mss: u16::from_be_bytes([p[2], p[3]]),
            cid: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
            ts: u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
            echo: u32::from_be_bytes([p[12], p[13], p[14], p[15]]),
        })
    }
}

/// Type of a WireGuard message from its first word and length, 0 if it is none.
pub const fn msg_type(word: u32, len: usize) -> u8 {
    match (word, len) {
        (1, 148) => 1,
        (2, 92) => 2,
        (3, 64) => 3,
        (4, 32..) => 4,
        _ => 0,
    }
}

/* ---- addresses and headers -------------------------------------------------- */

/// One connection, seen from this host. IPv4 uses the first 4 address bytes.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Key {
    pub laddr: [u8; 16],
    pub raddr: [u8; 16],
    pub lport: [u8; 2],
    pub rport: [u8; 2],
    /// 4 or 6
    pub family: u8,
    pub pad: [u8; 3],
}

impl Key {
    pub const fn v4(&self) -> bool {
        self.family == 4
    }

    pub const fn ihl(&self) -> usize {
        if self.v4() {
            20
        } else {
            40
        }
    }

    /// Same peer, whatever our own address is.
    pub fn same_remote(&self, o: &Key) -> bool {
        self.family == o.family && self.raddr == o.raddr && self.rport == o.rport && self.lport == o.lport
    }

    /// What a segment occupies on an Ethernet; rates and windows count in this unit.
    pub const fn wire_len(&self, plen: usize) -> u32 {
        (plen + TCP_HLEN + 14 + self.ihl()) as u32
    }
}

pub const fn fold(mut s: u32) -> u16 {
    s = (s >> 16) + (s & 0xffff);
    s = (s >> 16) + (s & 0xffff);
    s as u16
}

pub fn sum(p: &[u8]) -> u32 {
    p.chunks(2).map(|c| (c[0] as u32) << 8 | *c.get(1).unwrap_or(&0) as u32).sum()
}

pub struct Tcp {
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    /// Length of options that follow the fixed header
    pub optlen: usize,
}

impl Tcp {
    /// `len` covers header, options and payload. The checksum field gets the
    /// pseudo header sum, ready for checksum offload.
    pub fn write(&self, p: &mut [u8; TCP_HLEN], k: &Key, len: usize) {
        let win: u16 = if self.flags & TH_RST != 0 { 0 } else { 0xffff };
        *p = [0; TCP_HLEN];
        p[0..2].copy_from_slice(&k.lport);
        p[2..4].copy_from_slice(&k.rport);
        p[4..8].copy_from_slice(&self.seq.to_be_bytes());
        p[8..12].copy_from_slice(&self.ack.to_be_bytes());
        p[12] = ((TCP_HLEN + self.optlen) / 4 << 4) as u8;
        p[13] = self.flags;
        p[14..16].copy_from_slice(&win.to_be_bytes());
        let n = if k.v4() { 4 } else { 16 };
        let s = sum(&k.laddr[..n]) + sum(&k.raddr[..n]) + 6 + len as u32;
        p[16..18].copy_from_slice(&fold(s).to_be_bytes());
    }
}

/// Fields of the IP header that are carried over from WireGuard's own packets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IpMeta {
    pub tos: u8,
    pub ttl: u8,
    /// IPv4 flags and fragment offset
    pub frag: u16,
    /// IPv6 flow label
    pub label: u32,
}

impl IpMeta {
    pub const DEFAULT: IpMeta = IpMeta { tos: 0, ttl: 64, frag: 0, label: 0 };

    pub fn read(ip: &[u8], v4: bool) -> IpMeta {
        if v4 {
            return IpMeta { tos: ip[1], ttl: ip[8], frag: u16::from_be_bytes([ip[6], ip[7]]), label: 0 };
        }
        let w = u32::from_be_bytes([ip[0], ip[1], ip[2], ip[3]]);
        IpMeta { tos: (w >> 20) as u8, ttl: ip[7], frag: 0, label: w & 0xfffff }
    }
}

/// `p` is exactly the IP header; `l4len` everything behind it.
pub fn write_ip(p: &mut [u8], k: &Key, outgoing: bool, m: &IpMeta, proto: u8, id: u16, l4len: usize) {
    let (src, dst) = if outgoing { (&k.laddr, &k.raddr) } else { (&k.raddr, &k.laddr) };
    if k.v4() {
        p[0] = 0x45;
        p[1] = m.tos;
        p[2..4].copy_from_slice(&((20 + l4len) as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6..8].copy_from_slice(&m.frag.to_be_bytes());
        p[8] = m.ttl;
        p[9] = proto;
        p[10..12].copy_from_slice(&[0, 0]);
        p[12..16].copy_from_slice(&src[..4]);
        p[16..20].copy_from_slice(&dst[..4]);
        let c = !fold(sum(&p[..20]));
        p[10..12].copy_from_slice(&c.to_be_bytes());
    } else {
        p[0..4].copy_from_slice(&(6 << 28 | (m.tos as u32) << 20 | m.label).to_be_bytes());
        p[4..6].copy_from_slice(&(l4len as u16).to_be_bytes());
        p[6] = proto;
        p[7] = m.ttl;
        p[8..24].copy_from_slice(src);
        p[24..40].copy_from_slice(dst);
    }
}

pub const SYN_OPTS: usize = 12;
pub const WSCALE: u8 = 14;

/// MSS, SACK permitted, window scale: what Linux sends without timestamps.
pub fn syn_opts(mss: u16) -> [u8; SYN_OPTS] {
    let m = mss.to_be_bytes();
    [2, 4, m[0], m[1], 1, 1, 4, 2, 1, 3, 3, WSCALE]
}

pub fn parse_mss(mut o: &[u8]) -> u16 {
    while let [kind, rest @ ..] = o {
        match (*kind, rest) {
            (0, _) => break,
            (1, _) => o = rest,
            (2, [4, a, b, ..]) => return u16::from_be_bytes([*a, *b]),
            (_, [n, ..]) if *n >= 2 && *n as usize <= o.len() => o = &o[*n as usize..],
            _ => break,
        }
    }
    536
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shim_roundtrip() {
        let mut b = [0u8; SHIM];
        for kind in [Kind::Data(1), Kind::Data(4), Kind::Parity(0), Kind::Parity(15), Kind::Ack, Kind::Hello, Kind::Fwd] {
            let s = Shim { kind, a: 77, tn: 0xabcdef, dn: 0x123456, c: [1, 2, 3, 4] };
            s.write(&mut b);
            assert_eq!(Shim::read(&b), Some(s));
        }
        for k in [0u8, 0xd0, 0xd5, 0x17, 0xff, 0xa1] {
            b[0] = k;
            assert_eq!(Shim::read(&b), None);
        }
        let c = Coded { mtype: 4, len: 1452, prev: 65535 };
        assert_eq!(Coded::decode(c.encode()), c);
    }

    #[test]
    fn rtt_byte() {
        for us in [0u32, 1, 7, 8, 9, 100, 500, 20_000, 50_001, 200_000, 3_000_000, u32::MAX] {
            let d = rtt_dec(rtt_enc(us)) as u64;
            assert!(d <= us as u64 && d * 9 / 8 + 1 >= us as u64, "{us} -> {d}");
        }
    }

    #[test]
    fn ack_is_bounded_by_its_buffer() {
        let a = AckInfo { tn_max: 1, rx_us: 2, delay_us: 3, bytes: 4, fin_tn: 5, fin_pkts: 6, dn_next: 7 };
        let mut p = [0u8; ACK_FIXED + 2 * RANGE + 3];
        a.write((&mut p[..ACK_FIXED]).try_into().unwrap(), 60000);
        put_range(&mut p[ACK_FIXED..], 9, 2);
        let (b, r) = AckInfo::read(&p).unwrap();
        assert_eq!((a, r.len()), (b, 2 * RANGE));
        assert_eq!(ranges(r).next(), Some((9, 2)));
        assert!(AckInfo::read(&p[..20]).is_none());
    }

    #[test]
    fn options() {
        assert_eq!(parse_mss(&syn_opts(1460)), 1460);
        assert_eq!(parse_mss(&[1, 1, 3, 3, 7, 2, 4, 5, 0]), 1280);
        for bad in [&[3u8][..], &[3, 0, 2, 4], &[3, 9, 1], &[2, 4, 5], &[0, 2, 4, 5, 5], &[]] {
            assert_eq!(parse_mss(bad), 536);
        }
    }

    #[test]
    fn headers_checksum() {
        let mut k = Key { laddr: [0; 16], raddr: [0; 16], lport: [1, 2], rport: [3, 4], family: 4, pad: [0; 3] };
        k.laddr[..4].copy_from_slice(&[10, 1, 0, 1]);
        k.raddr[..4].copy_from_slice(&[10, 3, 0, 1]);
        let mut ip = [0u8; 20];
        write_ip(&mut ip, &k, true, &IpMeta::DEFAULT, 6, 7, 100);
        assert_eq!(fold(sum(&ip)), 0xffff);
        assert_eq!(IpMeta::read(&ip, true), IpMeta::DEFAULT);
        k.family = 6;
        let mut ip = [0u8; 40];
        let m = IpMeta { tos: 0xb8, ttl: 55, frag: 0, label: 0x12345 };
        write_ip(&mut ip, &k, false, &m, 17, 0, 100);
        assert_eq!(IpMeta::read(&ip, false), m);
        assert_eq!(&ip[8..12], &[10, 3, 0, 1]);
    }
}
