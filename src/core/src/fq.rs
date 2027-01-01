// SPDX-License-Identifier: GPL-2.0
//! Queue in front of the pacer: flow queueing (DRR) with CoDel.
//!
//! WireGuard preserves the inner flow hash on the encrypted packet, so a bulk
//! download and a game session through the same tunnel get separate queues
//! here even though nobody can look inside. Dropping happens before a packet
//! gets a number: the peer never sees a hole, and the inner sender gets the
//! congestion signal that loss repair would otherwise hide from it.

use crate::sys::{Queue, Skb};
use crate::util::{before, isqrt};

const BUCKETS: usize = 256;
const QUANTUM: i32 = 1514;

/// Link to a bucket: index + 1, 0 is none.
type Link = u16;

struct Bucket {
    q: Queue,
    next: Link,
    listed: bool,
    deficit: i32,
    bytes: u32,
    /* CoDel */
    dropping: bool,
    first_above: u32,
    drop_next: u32,
    count: u32,
}

#[derive(Clone, Copy, Default)]
struct List {
    head: Link,
    tail: Link,
}

/// All zero bytes are a valid, empty queue.
pub struct Fq {
    b: [Bucket; BUCKETS],
    new: List,
    old: List,
    len: u32,
    bytes: u32,
}

impl Bucket {
    /// Waiting for too long, for long enough?
    fn over(&mut self, s: &Skb, now: u32, target: u32, interval: u32) -> bool {
        if now.wrapping_sub(s.cb_ref().enq) < target || self.bytes <= QUANTUM as u32 {
            self.first_above = 0;
            return false;
        }
        if self.first_above == 0 {
            self.first_above = now.wrapping_add(interval) | 1;
            return false;
        }
        !before(now, self.first_above)
    }

    fn next_drop(&self, t: u32, interval: u32) -> u32 {
        t.wrapping_add((interval as u64 * 16 / isqrt(self.count as u64 * 256).max(1) as u64) as u32)
    }
}

impl Fq {
    pub fn len(&self) -> u32 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        for b in &mut self.b {
            b.q.clear();
            b.bytes = 0;
            b.listed = false;
        }
        self.new = List::default();
        self.old = List::default();
        self.len = 0;
        self.bytes = 0;
    }

    fn append(&mut self, old: bool, i: usize) {
        let l = if old { &mut self.old } else { &mut self.new };
        let link = i as Link + 1;
        self.b[i].next = 0;
        if l.tail == 0 {
            l.head = link;
        } else {
            self.b[l.tail as usize - 1].next = link;
        }
        l.tail = link;
    }

    fn unlink_head(&mut self, old: bool) {
        let l = if old { &mut self.old } else { &mut self.new };
        if l.head != 0 {
            l.head = self.b[l.head as usize - 1].next;
            if l.head == 0 {
                l.tail = 0;
            }
        }
    }

    fn pop(&mut self, i: usize) -> Option<Skb> {
        let s = self.b[i].q.pop()?;
        self.b[i].bytes -= s.len() as u32;
        self.bytes -= s.len() as u32;
        self.len -= 1;
        Some(s)
    }

    /// Returns the number of packets dropped to respect the limit.
    pub fn push(&mut self, s: Skb, limit: u32) -> u64 {
        let i = (s.hash().wrapping_mul(0x9e37_79b1) >> 24) as usize % BUCKETS;
        let b = &mut self.b[i];
        b.bytes += s.len() as u32;
        self.bytes += s.len() as u32;
        self.len += 1;
        b.q.push(s);
        if !b.listed {
            b.listed = true;
            b.deficit = QUANTUM;
            self.append(false, i);
        }
        let mut dropped = 0;
        while self.bytes > limit {
            /* head drop from the fattest queue */
            let fat = if self.b[i].bytes > self.bytes / 2 {
                i
            } else {
                (0..BUCKETS).fold(i, |f, j| if self.b[j].bytes > self.b[f].bytes { j } else { f })
            };
            match self.pop(fat) {
                Some(s) => s.discard(),
                None => break,
            }
            dropped += 1;
        }
        dropped
    }

    fn codel(&mut self, i: usize, now: u32, target: u32, drops: &mut u64) -> Option<Skb> {
        let interval = (target * 5).max(100_000);
        let Some(mut s) = self.pop(i) else {
            self.b[i].dropping = false;
            return None;
        };
        let over = self.b[i].over(&s, now, target, interval);
        if self.b[i].dropping {
            if !over {
                self.b[i].dropping = false;
                return Some(s);
            }
            while self.b[i].dropping && !before(now, self.b[i].drop_next) {
                s.discard();
                *drops += 1;
                let next = self.pop(i);
                let b = &mut self.b[i];
                b.count += 1;
                match next {
                    Some(n) if b.over(&n, now, target, interval) => {
                        b.drop_next = b.next_drop(b.drop_next, interval);
                        s = n;
                    }
                    n => {
                        b.dropping = false;
                        return n;
                    }
                }
            }
        } else if over {
            s.discard();
            *drops += 1;
            let next = self.pop(i);
            let b = &mut self.b[i];
            b.dropping = true;
            let recent = b.count > 2 && now.wrapping_sub(b.drop_next) < 8 * interval;
            b.count = if recent { b.count - 2 } else { 1 };
            b.drop_next = b.next_drop(now, interval);
            return next;
        }
        Some(s)
    }

    pub fn next(&mut self, now: u32, target: u32, drops: &mut u64) -> Option<Skb> {
        loop {
            let old = self.new.head == 0;
            let head = if old { self.old.head } else { self.new.head };
            if head == 0 {
                return None;
            }
            let i = head as usize - 1;
            if self.b[i].deficit <= 0 {
                self.b[i].deficit += QUANTUM;
                self.unlink_head(old);
                self.append(true, i);
                continue;
            }
            match self.codel(i, now, target, drops) {
                Some(s) => {
                    self.b[i].deficit -= s.len() as i32;
                    return Some(s);
                }
                None => {
                    self.unlink_head(old);
                    if !old && self.old.head != 0 {
                        self.append(true, i);
                    } else {
                        self.b[i].listed = false;
                    }
                }
            }
        }
    }
}
