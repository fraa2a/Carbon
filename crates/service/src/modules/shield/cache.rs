//! Keeps the encrypted resolver's answers for as long as their owners allow,
//! so a site asked for again is answered on the spot.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use foldhash::fast::RandomState;

use super::wire::{self, NAME};

/// Answers kept, a few hundred bytes each.
const CAPACITY: usize = 4096;
const MAX_LIFE: u32 = 24 * 60 * 60;
/// Longer questions are unusual and not worth keeping.
const MAX_QUERY: usize = 512;

#[derive(Default)]
pub struct Cache {
    answers: Mutex<HashMap<Box<[u8]>, Answer, RandomState>>,
    /// Goes up when the answers are dropped, so one still on its way from the
    /// old resolver is not kept.
    round: AtomicU64,
}

struct Answer {
    reply: Box<[u8]>,
    /// Where each record's time to live is, as an offset in `reply`.
    ttls: Box<[u16]>,
    stored: Instant,
    /// Seconds.
    life: u32,
    refreshing: bool,
}

pub struct Hit {
    /// The answer is about to run out and nobody is fetching a new one yet.
    pub refresh: bool,
}

/// Everything after the id, with the name in lower case.
fn key(query: &[u8], name_end: usize) -> Option<([u8; MAX_QUERY], usize)> {
    let rest = query.get(2..)?;
    let mut key = [0; MAX_QUERY];
    key.get_mut(..rest.len())?.copy_from_slice(rest);
    key[NAME - 2..name_end - 2].make_ascii_lowercase();
    Some((key, rest.len()))
}

impl Cache {
    pub fn round(&self) -> u64 {
        self.round.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        let mut answers = self.answers.lock().expect("cache lock");
        self.round.fetch_add(1, Ordering::Release);
        answers.clear();
    }

    /// Writes the kept answer to `query` into `reply`, unless it is longer
    /// than `limit`.
    pub fn get(&self, query: &[u8], name_end: usize, limit: usize, reply: &mut Vec<u8>) -> Option<Hit> {
        let (key, len) = key(query, name_end)?;
        let mut answers = self.answers.lock().expect("cache lock");
        let answer = answers.get_mut(&key[..len])?;
        let age = answer.stored.elapsed().as_secs() as u32;
        if age >= answer.life || answer.reply.len() > limit {
            return None;
        }
        reply.clear();
        reply.extend_from_slice(&answer.reply);
        reply[..2].copy_from_slice(&query[..2]);
        // Some programs check that the letter case they used comes back.
        reply[NAME..name_end].copy_from_slice(&query[NAME..name_end]);
        for &at in &answer.ttls {
            let field = &mut reply[at as usize..][..4];
            let ttl = u32::from_be_bytes([field[0], field[1], field[2], field[3]]);
            field.copy_from_slice(&ttl.saturating_sub(age).to_be_bytes());
        }
        let refresh = !answer.refreshing && answer.life >= 10 && age >= answer.life - answer.life / 10;
        answer.refreshing |= refresh;
        Some(Hit { refresh })
    }

    /// Keeps `reply` if its owner allows it. `round`: [`Cache::round`] from
    /// before the question was sent.
    pub fn put(&self, query: &[u8], name_end: usize, reply: &[u8], round: u64) {
        let Some((life, ttls)) = lifetime(query, name_end, reply) else { return };
        let Some((key, len)) = key(query, name_end) else { return };
        let answer = Answer { reply: reply.into(), ttls: ttls.into(), stored: Instant::now(), life, refreshing: false };
        let mut answers = self.answers.lock().expect("cache lock");
        if self.round() != round {
            return;
        }
        if answers.len() >= CAPACITY {
            answers.retain(|_, a| a.stored.elapsed().as_secs() < u64::from(a.life));
            let mut keep = CAPACITY / 2;
            if answers.len() > keep {
                answers.retain(|_, _| {
                    keep = keep.saturating_sub(1);
                    keep > 0
                });
            }
        }
        answers.insert(key[..len].into(), answer);
    }
}

/// How long a reply may be kept, in seconds, and where its times to live are.
/// `None` when it must not be kept.
fn lifetime(query: &[u8], name_end: usize, reply: &[u8]) -> Option<(u32, Vec<u16>)> {
    const SOA: u16 = 6;
    const OPT: u16 = 41;
    let u16_at = |at: usize| Some(u16::from_be_bytes(reply.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_be_bytes(reply.get(at..at + 4)?.try_into().ok()?));

    let truncated = *reply.get(2)? & 2 != 0;
    let code = *reply.get(3)? & 15;
    let same_question = u16_at(4)? == 1
        && reply.get(NAME..name_end)?.eq_ignore_ascii_case(query.get(NAME..name_end)?)
        && reply.get(name_end..name_end + 4)? == query.get(name_end..name_end + 4)?;
    if truncated || !matches!(code, 0 | 3) || !same_question {
        return None;
    }
    let answers = usize::from(u16_at(6)?);
    let records = answers + usize::from(u16_at(8)?) + usize::from(u16_at(10)?);
    let mut life = MAX_LIFE;
    let mut has_soa = false;
    let mut ttls = Vec::new();
    let mut at = name_end + 4;
    for _ in 0..records {
        loop {
            match *reply.get(at)? {
                0 => break at += 1,
                size if size >= 0xC0 => break at += 2,
                size => at += usize::from(size) + 1,
            }
        }
        let kind = u16_at(at)?;
        let end = at + 10 + usize::from(u16_at(at + 8)?);
        if end > reply.len() {
            return None;
        }
        if kind != OPT {
            life = life.min(u32_at(at + 4)?);
            ttls.push(u16::try_from(at + 4).ok()?);
        }
        if kind == SOA {
            // Its last field is how long "there is nothing here" holds.
            has_soa = true;
            life = life.min(u32_at(end.checked_sub(4)?)?);
        }
        at = end;
    }
    let negative = code == 3 || answers == 0;
    (life > 0 && (!negative || has_soa)).then_some((life, ttls))
}

/// How much of `query` is its name, for a question taken apart elsewhere.
pub fn name_end(query: &[u8]) -> Option<usize> {
    let mut packet = [0; wire::PACKET];
    packet.get_mut(..query.len())?.copy_from_slice(query);
    if !wire::is_plain_question(&packet, query.len()) {
        return None;
    }
    let end = wire::labels::<128>(&packet, query.len())?.end;
    (end + 4 <= query.len()).then_some(end)
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, SOA};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    use super::*;

    fn reply(query: &Message, code: ResponseCode, answers: Vec<Record>, soa: Option<Record>) -> Vec<u8> {
        let mut reply = Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
        reply.metadata.response_code = code;
        reply.add_queries(query.queries.iter().cloned());
        reply.answers = answers;
        reply.authorities = soa.into_iter().collect();
        reply.to_vec().unwrap()
    }

    #[test]
    fn keeps_only_what_the_owner_allows() {
        let name = Name::from_ascii("www.example.com.").unwrap();
        let mut query = Message::query();
        query.add_query(Query::query(name.clone(), RecordType::A));
        let bytes = query.to_vec().unwrap();
        let end = name_end(&bytes).unwrap();
        let a = |ttl| Record::from_rdata(name.clone(), ttl, RData::A(A::new(1, 2, 3, 4)));
        let life = |reply: &[u8]| lifetime(&bytes, end, reply).map(|(life, _)| life);

        // The shortest record decides; zero means "do not keep".
        assert_eq!(life(&reply(&query, ResponseCode::NoError, vec![a(300), a(60)], None)), Some(60));
        assert_eq!(life(&reply(&query, ResponseCode::NoError, vec![a(0)], None)), None);
        assert_eq!(life(&reply(&query, ResponseCode::ServFail, vec![a(300)], None)), None);
        // "No such site" is kept only when it says for how long.
        let soa = Record::from_rdata(name.clone(), 900, RData::SOA(SOA::new(name.clone(), name.clone(), 1, 2, 3, 4, 30)));
        assert_eq!(life(&reply(&query, ResponseCode::NXDomain, vec![], None)), None);
        assert_eq!(life(&reply(&query, ResponseCode::NXDomain, vec![], Some(soa))), Some(30));
        // Any cut leaves it out instead of failing.
        let whole = reply(&query, ResponseCode::NoError, vec![a(300)], None);
        assert!((0..whole.len()).all(|n| life(&whole[..n]).is_none()));
    }

    #[test]
    fn answers_with_the_askers_id_and_letter_case() {
        let ask = |name: &str, id| {
            let mut query = Message::query();
            query.metadata.id = id;
            query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
            query
        };
        let (first, second) = (ask("www.example.com.", 1), ask("wWw.eXample.com.", 2));
        let record = Record::from_rdata(Name::from_ascii("www.example.com.").unwrap(), 300, RData::A(A::new(1, 2, 3, 4)));
        let (first_bytes, second_bytes) = (first.to_vec().unwrap(), second.to_vec().unwrap());
        let end = name_end(&first_bytes).unwrap();
        let cache = Cache::default();
        let old_round = cache.round();
        cache.put(&first_bytes, end, &reply(&first, ResponseCode::NoError, vec![record], None), old_round);

        let mut out = Vec::new();
        assert!(cache.get(&second_bytes, end, 512, &mut out).is_some());
        assert_eq!(out[..2], [0, 2]);
        assert_eq!(out[NAME..end], second_bytes[NAME..end]);
        assert_eq!(Message::from_vec(&out).unwrap().answers.len(), 1);
        assert!(cache.get(&second_bytes, end, 20, &mut out).is_none());

        // A reply asked for before the resolver changed is not kept.
        cache.clear();
        cache.put(&first_bytes, end, &out.clone(), old_round);
        assert!(cache.get(&first_bytes, end, 512, &mut out).is_none());
    }
}
