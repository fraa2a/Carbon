//! Fake but believable contents. Every value is fresh randomness from the OS,
//! so no two PCs carry the same bait and a stealer cannot fingerprint Carbon's
//! files. Nothing here is real: no password, key or seed opens anything.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

const FIRST_NAMES: &[&str] = &[
    "marco", "giulia", "luca", "sara", "alex", "chiara", "davide", "elena", "matteo", "anna",
];
const SITES: &[&str] = &[
    "gmail.com", "paypal.com", "amazon.com", "binance.com", "coinbase.com", "outlook.com",
    "instagram.com", "steamcommunity.com", "github.com", "kraken.com", "revolut.com",
    "facebook.com", "netflix.com", "x.com", "discord.com",
];
const WORDS: &[&str] = &[
    "sole", "luna", "tigre", "rosso", "drago", "neve", "vento", "lupo", "stella", "mare",
];
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const UPPER_ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const DIGITS: &[u8] = b"0123456789";

pub fn bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    getrandom::fill(&mut out).expect("the OS random source is unavailable");
    out
}

/// A number in `0..n`. The tiny modulo bias does not matter for fake data.
pub fn below(n: u64) -> u64 {
    let raw = u64::from_le_bytes(bytes(8).try_into().expect("8 bytes"));
    raw % n.max(1)
}

pub fn pick<T>(items: &[T]) -> &T {
    &items[below(items.len() as u64) as usize]
}

pub fn chars(len: usize, set: &[u8]) -> String {
    (0..len).map(|_| *pick(set) as char).collect()
}

pub fn b64(len: usize) -> String {
    B64.encode(bytes(len))
}

pub fn email() -> String {
    format!("{}.{}{}@{}", pick(FIRST_NAMES), pick(FIRST_NAMES), below(99), pick(&["gmail.com", "outlook.com", "libero.it"]))
}

pub fn password() -> String {
    let word = pick(WORDS);
    let mut word = word.to_string();
    word[..1].make_ascii_uppercase();
    format!("{word}{}{}", below(9000) + 1000, pick(&["!", "?", "#", "$", ""]))
}

/// A recent timestamp, in seconds since the Unix epoch.
pub fn recent_unix() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_765_000_000);
    now - below(400 * 24 * 3600)
}

// ---- Text files --------------------------------------------------------

pub fn password_list() -> String {
    let mut out = String::from("passwords - DO NOT DELETE\r\n\r\n");
    let count = 8 + below(6) as usize;
    let mut sites: Vec<&str> = SITES.to_vec();
    for _ in 0..count.min(sites.len()) {
        let site = sites.remove(below(sites.len() as u64) as usize);
        out.push_str(&format!("{site}\r\n  user: {}\r\n  pass: {}\r\n\r\n", email(), password()));
    }
    out
}

pub fn recovery_phrase() -> String {
    // A checksum-valid 12-word phrase, so a stealer that validates seeds keeps it.
    let entropy: [u8; 16] = bytes(16).try_into().expect("16 bytes");
    let mnemonic = bip39::Mnemonic::from_entropy(&entropy).expect("16 bytes is valid entropy");
    format!(
        "wallet recovery phrase (metamask)\r\nwrite down and keep safe!!\r\n\r\n{mnemonic}\r\n\r\npassword: {}\r\n",
        password()
    )
}

pub fn backup_codes() -> String {
    let mut out = format!("Google account backup codes\r\n{}\r\n\r\n", email());
    for _ in 0..10 {
        out.push_str(&format!("{} {}\r\n", chars(4, DIGITS), chars(4, DIGITS)));
    }
    out.push_str("\r\nEach code can be used once.\r\n");
    out
}

pub fn aws_credentials() -> String {
    format!(
        "[default]\r\naws_access_key_id = AKIA{}\r\naws_secret_access_key = {}\r\nregion = eu-west-1\r\n",
        chars(16, UPPER_ALNUM),
        chars(40, ALNUM)
    )
}

pub fn git_credentials() -> String {
    format!("https://{}:ghp_{}@github.com\n", pick(FIRST_NAMES), chars(36, ALNUM))
}

pub fn ssh_private_key() -> String {
    let body = B64.encode(bytes(399));
    let mut out = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for line in body.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    out
}

pub fn filezilla_servers() -> String {
    let host = format!("ftp.{}{}.it", pick(WORDS), below(90));
    let pass = B64.encode(password());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\" ?>\r\n<FileZilla3 version=\"3.67.1\" platform=\"windows\">\r\n\t<RecentServers>\r\n\t\t<Server>\r\n\t\t\t<Host>{host}</Host>\r\n\t\t\t<Port>21</Port>\r\n\t\t\t<Protocol>0</Protocol>\r\n\t\t\t<Type>0</Type>\r\n\t\t\t<User>{}</User>\r\n\t\t\t<Pass encoding=\"base64\">{pass}</Pass>\r\n\t\t\t<Logontype>1</Logontype>\r\n\t\t</Server>\r\n\t</RecentServers>\r\n</FileZilla3>\r\n",
        pick(FIRST_NAMES)
    )
}

// ---- Binary and app formats --------------------------------------------

/// A LevelDB log as Chromium and Electron apps write it: a short record
/// header, then the key and value in the clear, which is what token
/// grabbers scan for.
pub fn leveldb_log(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in records {
        out.extend_from_slice(&bytes(7)); // checksum, length and type in a real log
        out.push(0x01);
        out.extend_from_slice(key.as_bytes());
        out.push(0x01);
        out.extend_from_slice(value.as_bytes());
    }
    out
}

pub fn discord_token() -> String {
    let user_id = format!("{}", 100_000_000_000_000_000u64 + below(900_000_000_000_000_000));
    format!(
        "{}.{}.{}",
        B64.encode(user_id).trim_end_matches('='),
        chars(6, ALNUM),
        chars(38, ALNUM)
    )
}

pub fn metamask_vault() -> String {
    format!(
        "{{\"data\":\"{}\",\"iv\":\"{}\",\"keyMetadata\":{{\"algorithm\":\"PBKDF2\",\"params\":{{\"iterations\":600000}}}},\"salt\":\"{}\"}}",
        b64(560),
        b64(16),
        b64(32)
    )
}

pub fn keepass_database() -> Vec<u8> {
    // KeePass 2.x signatures and version 4.1, then random "encrypted" content.
    let mut out = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x01, 0x00, 0x04, 0x00];
    out.extend_from_slice(&bytes(4096 + below(4096) as usize));
    out
}

pub fn exodus_seco() -> Vec<u8> {
    let mut out = b"SECO".to_vec();
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    out.extend_from_slice(&bytes(224 + below(64) as usize));
    out
}

pub fn electrum_wallet() -> String {
    // Electrum stores an encrypted wallet as base64 starting with "BIE1".
    B64.encode([b"BIE1".as_slice(), &bytes(1024)].concat())
}

/// Chromium encrypts saved passwords as `v10` + nonce + ciphertext + tag.
fn chromium_secret() -> Vec<u8> {
    [b"v10".as_slice(), &bytes(12 + 14 + below(10) as usize + 16)].concat()
}

/// Chromium time: microseconds since 1601-01-01.
fn chromium_time() -> i64 {
    ((recent_unix() + 11_644_473_600) * 1_000_000) as i64
}

pub fn chromium_login_data() -> anyhow::Result<Vec<u8>> {
    sqlite(|db| {
        db.execute_batch(
            "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
             INSERT INTO meta VALUES('version','43'),('last_compatible_version','40');
             CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR,
               username_element VARCHAR, username_value VARCHAR, password_element VARCHAR,
               password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL,
               date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL,
               scheme INTEGER NOT NULL, times_used INTEGER, date_last_used INTEGER NOT NULL DEFAULT 0,
               id INTEGER PRIMARY KEY AUTOINCREMENT);",
        )?;
        for _ in 0..(5 + below(8)) {
            let site = format!("https://{}/", pick(SITES));
            db.execute(
                "INSERT INTO logins (origin_url, action_url, username_element, username_value,
                   password_element, password_value, signon_realm, date_created,
                   blacklisted_by_user, scheme, times_used, date_last_used)
                 VALUES (?1, ?1, 'email', ?2, 'password', ?3, ?1, ?4, 0, 0, ?5, ?4)",
                rusqlite::params![site, email(), chromium_secret(), chromium_time(), below(40) as i64],
            )?;
        }
        Ok(())
    })
}

pub fn chromium_web_data() -> anyhow::Result<Vec<u8>> {
    sqlite(|db| {
        db.execute_batch(
            "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
             INSERT INTO meta VALUES('version','125');
             CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR,
               expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB,
               date_modified INTEGER NOT NULL DEFAULT 0, origin VARCHAR DEFAULT '');
             CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR,
               date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1);",
        )?;
        let name = format!("{} {}", pick(FIRST_NAMES), pick(FIRST_NAMES));
        db.execute(
            "INSERT INTO credit_cards VALUES (?1, ?2, ?3, ?4, ?5, ?6, '')",
            rusqlite::params![
                format!("{}-{}", chars(8, b"0123456789abcdef"), chars(12, b"0123456789abcdef")),
                name,
                (1 + below(12)) as i64,
                (2027 + below(4)) as i64,
                chromium_secret(),
                recent_unix() as i64
            ],
        )?;
        let address = email();
        db.execute(
            "INSERT INTO autofill VALUES ('email', ?1, ?1, ?2, ?2, ?3)",
            rusqlite::params![address, recent_unix() as i64, (1 + below(30)) as i64],
        )?;
        Ok(())
    })
}

pub fn chromium_preferences(profile_name: &str) -> String {
    format!(
        "{{\"profile\":{{\"name\":\"{profile_name}\",\"avatar_index\":{},\"created_by_version\":\"131.0.6778.86\"}},\"credentials_enable_service\":true,\"account_info\":[{{\"email\":\"{}\"}}]}}",
        below(20),
        email()
    )
}

pub fn firefox_logins() -> String {
    let mut entries = Vec::new();
    for id in 1..=(4 + below(6)) {
        entries.push(format!(
            "{{\"id\":{id},\"hostname\":\"https://{}\",\"httpRealm\":null,\"formSubmitURL\":\"\",\"usernameField\":\"email\",\"passwordField\":\"password\",\"encryptedUsername\":\"{}\",\"encryptedPassword\":\"{}\",\"guid\":\"{{{}}}\",\"encType\":1,\"timeCreated\":{},\"timesUsed\":{}}}",
            pick(SITES),
            b64(66),
            b64(74),
            chars(8, b"0123456789abcdef"),
            recent_unix() * 1000,
            1 + below(30)
        ));
    }
    format!("{{\"nextId\":{},\"logins\":[{}],\"version\":3}}", entries.len() + 1, entries.join(","))
}

pub fn firefox_key4() -> anyhow::Result<Vec<u8>> {
    sqlite(|db| {
        db.execute_batch(
            "CREATE TABLE metaData (id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2);
             CREATE TABLE nssPrivate (id PRIMARY KEY UNIQUE ON CONFLICT ABORT, a0, a1, a2, a3, a10, a11, a90, a102);",
        )?;
        db.execute(
            "INSERT INTO metaData VALUES ('password', ?1, ?2)",
            rusqlite::params![bytes(20), bytes(122)],
        )?;
        db.execute(
            "INSERT INTO nssPrivate (id, a0, a11, a102) VALUES (?1, 3, ?2, ?3)",
            rusqlite::params![below(1_000_000) as i64, bytes(140), bytes(16)],
        )?;
        Ok(())
    })
}

/// Builds an SQLite database in memory and returns its file bytes.
fn sqlite(fill: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<()>) -> anyhow::Result<Vec<u8>> {
    let mut db = rusqlite::Connection::open_in_memory()?;
    fill(&db)?;
    Ok(db.serialize(rusqlite::MAIN_DB)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_phrase_is_a_valid_bip39_seed() {
        let text = recovery_phrase();
        let phrase = text.lines().nth(3).unwrap();
        assert_eq!(phrase.split(' ').count(), 12);
        assert!(bip39::Mnemonic::parse(phrase).is_ok());
    }

    #[test]
    fn sqlite_baits_open_as_real_databases() {
        let bytes = chromium_login_data().unwrap();
        assert!(bytes.starts_with(b"SQLite format 3\0"));
        let path = std::env::temp_dir().join(format!("carbon-test-{}.db", chars(8, ALNUM)));
        std::fs::write(&path, &bytes).unwrap();
        let db = rusqlite::Connection::open(&path).unwrap();
        let rows: i64 = db.query_row("SELECT count(*) FROM logins", [], |r| r.get(0)).unwrap();
        drop(db);
        std::fs::remove_file(&path).unwrap();
        assert!(rows >= 5);
    }
}
