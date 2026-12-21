//! The turned-on blocklists compiled into one hash table, saved next to them
//! and mapped into memory. Windows only keeps the pages in use, and starting
//! again does not mean reading a million lines again.
//!
//! A site is stored as 56 bits of its hash plus one bit for each list it is
//! on. A small Bloom filter in front answers for the sites on no list.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{Context, ensure};
use memmap2::Mmap;

use super::lists::{self, ListSpec};
use super::wire::{self, PACKET};

/// Changes with the layout below or the hash in `wire.rs`.
const MAGIC: u64 = u64::from_le_bytes(*b"CARBIDX1");
/// One page, in words: magic, key, checksum, Bloom size, table size, then the
/// number of sites and one example site per list.
const HEADER: usize = 512;
const COUNTS: usize = 8;
const EXAMPLES: usize = 16;
const EXAMPLE_WORDS: usize = 32;
/// The low byte of an entry says which lists it is on.
const LIST_BITS: u64 = 0xFF;
const _: () = assert!(lists::ALL.len() <= 8 && EXAMPLES + 8 * EXAMPLE_WORDS <= HEADER);

enum Words {
    Mapped(Mmap),
    /// When the compiled file cannot be written.
    Owned(Vec<u64>),
}

impl Words {
    #[inline(always)]
    fn get(&self) -> &[u64] {
        match self {
            // SAFETY: any bytes are valid u64s. A mapping starts on a page, so
            // it is aligned and nothing is cut off at the front.
            Words::Mapped(map) => unsafe { map.align_to::<u64>().1 },
            Words::Owned(words) => words,
        }
    }
}

pub struct Index {
    words: Words,
    bloom: usize,
}

impl Index {
    /// The lists as one bit each, by position in the catalog. Bit 0 is the
    /// first list.
    #[inline(always)]
    pub fn find(&self, hash: u64) -> u8 {
        let (bloom, table) = self.words.get()[HEADER..].split_at(self.bloom);
        let bits = bloom_bits(hash);
        if bloom[slot(hash, bloom.len())] & bits != bits {
            return 0;
        }
        let mut at = slot(hash, table.len());
        loop {
            let entry = table[at];
            if (entry ^ hash) & !LIST_BITS == 0 && entry != 0 {
                return entry as u8;
            }
            if entry == 0 {
                return 0;
            }
            at = (at + 1) & (table.len() - 1);
        }
    }

    pub fn sites(&self, list: usize) -> usize {
        self.words.get()[COUNTS + list] as usize
    }

    /// One site of the list, to check with that lists really are applied.
    pub fn example(&self, list: usize) -> Option<String> {
        let words = &self.words.get()[EXAMPLES + list * EXAMPLE_WORDS..][..EXAMPLE_WORDS];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).take_while(|&b| b != 0).collect();
        String::from_utf8(bytes).ok().filter(|site| !site.is_empty())
    }

    /// Opens the compiled copy of `specs`, making it first when a list has
    /// changed since. Lists that were never downloaded are left out.
    pub fn open(specs: &[&'static ListSpec]) -> anyhow::Result<Index> {
        let key = sources_key(specs);
        let path = lists::folder().join(format!("compiled-{key:016x}.bin"));
        let index = match map(&path, key) {
            Ok(index) => index,
            Err(_) => {
                let words = compile(specs, key)?;
                match save(&path, &words).and_then(|()| map(&path, key)) {
                    Ok(index) => index,
                    Err(e) => {
                        tracing::warn!("keeping the compiled lists in memory only: {e:#}");
                        let bloom = words[3] as usize;
                        Index { words: Words::Owned(words), bloom }
                    }
                }
            }
        };
        remove_others(&path);
        Ok(index)
    }
}

#[inline(always)]
fn slot(hash: u64, len: usize) -> usize {
    // `len` is a power of two above one; the top bits choose the slot.
    (hash >> (len.leading_zeros() + 1)) as usize & (len - 1)
}

/// Leaves the low byte alone: in an entry it holds the lists, not the hash.
#[inline(always)]
fn bloom_bits(hash: u64) -> u64 {
    1 << (hash >> 8 & 63) | 1 << (hash >> 14 & 63) | 1 << (hash >> 20 & 63)
}

/// Differs whenever a list on disk, or the choice of lists, does.
fn sources_key(specs: &[&'static ListSpec]) -> u64 {
    specs.iter().filter_map(|spec| Some((spec, std::fs::metadata(spec.path()).ok()?))).fold(MAGIC, |key, (spec, meta)| {
        let modified = meta.modified().ok().and_then(|at| at.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
        let id = spec.id.bytes().fold(0, |id, byte| id << 8 | u64::from(byte));
        [id, meta.len(), modified as u64].iter().fold(key, |key, part| wire::mix(key ^ part, MAGIC | 1).wrapping_add(1))
    })
}

fn checksum(words: impl Iterator<Item = u64>) -> u64 {
    words.fold(MAGIC, |sum, word| sum.rotate_left(5).wrapping_add(word).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

fn compile(specs: &[&'static ListSpec], key: u64) -> anyhow::Result<Vec<u64>> {
    let mut packet = [0u8; PACKET];
    let mut header = [0u64; HEADER];
    let mut entries: Vec<u64> = Vec::new();
    for spec in specs {
        let list = lists::position(spec);
        let Ok(text) = std::fs::read_to_string(spec.path()) else { continue };
        for site in lists::sites(&text) {
            let Some(hash) = wire::hash_name(&mut packet, site) else { continue };
            if header[EXAMPLES + list * EXAMPLE_WORDS] == 0 {
                let example = &mut header[EXAMPLES + list * EXAMPLE_WORDS..][..EXAMPLE_WORDS];
                for (word, bytes) in example.iter_mut().zip(site.to_ascii_lowercase().as_bytes().chunks(8)) {
                    let mut padded = [0; 8];
                    padded[..bytes.len()].copy_from_slice(bytes);
                    *word = u64::from_le_bytes(padded);
                }
            }
            entries.push(hash & !LIST_BITS | 1 << list);
        }
    }

    // 12 Bloom bits per site let through about 1 in 50 unlisted names.
    let bloom_len = (entries.len() * 12 / 64).next_power_of_two().max(2);
    let table_len = (entries.len() * 3 / 2).next_power_of_two().max(2);
    let mut words = vec![0u64; HEADER + bloom_len + table_len];
    let (_, body) = words.split_at_mut(HEADER);
    let (bloom, table) = body.split_at_mut(bloom_len);
    for entry in entries {
        let mut at = slot(entry, table_len);
        while table[at] != 0 && (table[at] ^ entry) & !LIST_BITS != 0 {
            at = (at + 1) & (table_len - 1);
        }
        if table[at] & LIST_BITS & entry == 0 {
            header[COUNTS + (entry & LIST_BITS).trailing_zeros() as usize] += 1;
        }
        table[at] |= entry;
        bloom[slot(entry, bloom_len)] |= bloom_bits(entry);
    }
    header[0] = MAGIC;
    header[1] = key;
    header[3] = bloom_len as u64;
    header[4] = table_len as u64;
    words[..HEADER].copy_from_slice(&header);
    words[2] = checksum(words[3..].iter().copied());
    Ok(words)
}

fn save(path: &Path, words: &[u64]) -> anyhow::Result<()> {
    std::fs::create_dir_all(path.parent().context("no lists folder")?)?;
    let partial = path.with_extension("part");
    let mut file = std::io::BufWriter::new(File::create(&partial)?);
    for word in words {
        file.write_all(&word.to_le_bytes())?;
    }
    file.into_inner()?.sync_all()?;
    std::fs::rename(&partial, path)?;
    Ok(())
}

/// Maps a compiled file after reading it through once to check it is whole.
fn map(path: &Path, key: u64) -> anyhow::Result<Index> {
    let mut file = File::open(path)?;
    let mut start = [0u8; 40];
    file.read_exact(&mut start)?;
    let word = |i: usize| u64::from_le_bytes(start[i * 8..][..8].try_into().expect("eight bytes"));
    let (bloom, table) = (word(3) as usize, word(4) as usize);
    ensure!(word(0) == MAGIC && word(1) == key, "another version of the lists");
    ensure!(bloom.is_power_of_two() && table.is_power_of_two() && bloom > 1 && table > 1, "damaged sizes");
    let expected = HEADER.checked_add(bloom).and_then(|n| n.checked_add(table)).and_then(|n| n.checked_mul(8));
    ensure!(expected.map(|n| n as u64) == Some(file.metadata()?.len()), "cut short");

    let mut sum = checksum([word(3), word(4)].into_iter());
    let mut buffer = vec![0u8; 64 * 1024];
    let mut left = expected.unwrap_or(0) - start.len();
    while left > 0 {
        let size = left.min(buffer.len());
        file.read_exact(&mut buffer[..size])?;
        for bytes in buffer[..size].as_chunks::<8>().0 {
            sum = sum.rotate_left(5).wrapping_add(u64::from_le_bytes(*bytes)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        left -= size;
    }
    ensure!(sum == word(2), "damaged contents");

    // SAFETY: only this service and administrators can write to the lists
    // folder, and Windows refuses to shorten a file while it is mapped.
    let map = unsafe { Mmap::map(&file) }?;
    Ok(Index { words: Words::Mapped(map), bloom })
}

/// Deletes the compiled files of earlier lists. One still in use stays until
/// the next time.
fn remove_others(current: &Path) {
    let Ok(entries) = std::fs::read_dir(lists::folder()) else { return };
    let old = |path: &PathBuf| {
        path != current && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("compiled-"))
    };
    for path in entries.flatten().map(|entry| entry.path()).filter(old) {
        let _ = std::fs::remove_file(path);
    }
}
