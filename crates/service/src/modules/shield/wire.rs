//! Just enough of the DNS wire format to judge a question where it lies, with
//! no allocation. Anything unusual is left to `hickory-proto`.

/// Room for any question over UDP. Fixed, so a label can be read eight bytes
/// at a time without running past the end.
pub const PACKET: usize = 4096;
pub type Packet = [u8; PACKET];

/// Where the question's name starts: right after the fixed header.
pub const NAME: usize = 12;
const MAX_NAME: usize = 255;

const SEED: u64 = 0x9E37_79B9_7F4A_7C15;
const CHUNK: u64 = 0xA076_1D64_78BD_642F;
const LABEL: u64 = 0xE703_7ED1_A0B4_28DB;

/// The labels of a name, by offset from [`NAME`].
pub struct Labels<const N: usize> {
    starts: [u8; N],
    count: usize,
    /// Just after the name's closing zero.
    pub end: usize,
}

/// `None` when the name is malformed, compressed or has more than `N` labels.
#[inline(always)]
pub fn labels<const N: usize>(packet: &Packet, len: usize) -> Option<Labels<N>> {
    let mut found = Labels { starts: [0; N], count: 0, end: 0 };
    let mut at = NAME;
    loop {
        let size = packet[at] as usize;
        if size == 0 {
            found.end = at + 1;
            return (found.count > 0 && found.end <= len).then_some(found);
        }
        if size > 63 || found.count == N || at + size + 2 > NAME + MAX_NAME {
            return None;
        }
        found.starts[found.count] = (at - NAME) as u8;
        found.count += 1;
        at += size + 1;
    }
}

impl<const N: usize> Labels<N> {
    /// Hashes the name from its last label to its first, and calls `each`
    /// with the hash of every parent of two labels or more, widest first.
    /// Returns the hash of the whole name. Letter case makes no difference.
    #[inline(always)]
    pub fn hash_parents(&self, packet: &Packet, mut each: impl FnMut(u64)) -> u64 {
        let mut hash = SEED;
        for (index, &start) in self.starts[..self.count].iter().enumerate().rev() {
            let mut at = NAME + start as usize;
            let size = packet[at] as usize;
            at += 1;
            let mut left = size;
            while left > 8 {
                hash = mix(hash ^ lower(packet, at), CHUNK);
                at += 8;
                left -= 8;
            }
            let word = lower(packet, at) & (u64::MAX >> (64 - 8 * left));
            hash = mix(hash ^ word, LABEL.wrapping_add((size as u64) << 1));
            if index + 1 < self.count {
                each(hash);
            }
        }
        hash
    }
}

/// Eight bytes with bit 5 set, which lowercases letters and leaves digits,
/// `-` and `.` alone.
#[inline(always)]
fn lower(packet: &Packet, at: usize) -> u64 {
    let bytes: [u8; 8] = packet[at..at + 8].try_into().expect("eight bytes");
    u64::from_le_bytes(bytes) | 0x2020_2020_2020_2020
}

#[inline(always)]
pub fn mix(a: u64, b: u64) -> u64 {
    let wide = u128::from(a) * u128::from(b);
    wide as u64 ^ (wide >> 64) as u64
}

/// Writes `name` (`a.example.com`) as the question's name. `None` when it is
/// not a possible DNS name.
pub fn write_name(packet: &mut Packet, name: &str) -> Option<usize> {
    if name.len() + 2 > MAX_NAME {
        return None;
    }
    let mut at = NAME;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        packet[at] = label.len() as u8;
        packet[at + 1..][..label.len()].copy_from_slice(label.as_bytes());
        at += label.len() + 1;
    }
    packet[at] = 0;
    Some(at + 1)
}

/// The hash [`Labels::hash_parents`] gives for the whole `name`.
pub fn hash_name(packet: &mut Packet, name: &str) -> Option<u64> {
    let end = write_name(packet, name)?;
    Some(labels::<128>(packet, end)?.hash_parents(packet, |_| {}))
}

/// Whether this is one ordinary question: a standard query with nothing but
/// an optional EDNS record after it.
#[inline(always)]
pub fn is_plain_question(packet: &Packet, len: usize) -> bool {
    // Not a reply, opcode 0, not truncated; one question, no answers, no
    // authorities, at most one additional record.
    len >= NAME + 5
        && packet[2] & 0b1111_1010 == 0
        && packet[4..10] == [0, 1, 0, 0, 0, 0]
        && packet[10] == 0
        && packet[11] <= 1
}

/// "No such site", for the question whose name ends at `end`.
#[inline(always)]
pub fn refuse(packet: &Packet, end: usize, reply: &mut Vec<u8>) {
    reply.clear();
    reply.extend_from_slice(&packet[..end + 4]);
    // A reply, keeping "recursion desired"; recursion available, NXDOMAIN.
    reply[2] = 0x80 | (packet[2] & 1);
    reply[3] = 0x83;
    reply[11] = 0;
}

/// The size of reply the asker takes over UDP.
pub fn udp_limit(query: &[u8], name_end: usize) -> usize {
    match query.get(name_end + 4..name_end + 9) {
        // An EDNS record: the root name, type 41, then the size.
        Some(&[0, 0, 41, high, low]) if query[11] == 1 => (u16::from_be_bytes([high, low]) as usize).max(512),
        _ => 512,
    }
}
