//! Offline diagnostics for a narrow set of Bitcoin mining byte formats.
//!
//! This crate checks supplied bytes only. It is not a node, does not decide
//! whether a block template is valid, and has no chainstate, UTXO set,
//! script engine, network access, or wallet code.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckError(pub String);

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CheckError {}

fn err<T>(message: impl Into<String>) -> Result<T, CheckError> {
    Err(CheckError(message.into()))
}

/// Decode hex strictly: an even number of ASCII hex digits, with no prefix,
/// spaces, or separators.
pub fn decode_hex(text: &str) -> Result<Vec<u8>, CheckError> {
    // Byte length is not character length once a non-ASCII character is
    // present, so name that case before any length or offset claim.
    if let Some((i, _)) = text.chars().enumerate().find(|(_, c)| !c.is_ascii()) {
        return err(format!("non-ASCII character at character offset {i}"));
    }
    if text.len() % 2 != 0 {
        return err(format!("odd hex length: {} characters", text.len()));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = nibble(pair[0]).ok_or_else(|| {
            CheckError(format!("non-hex character at character offset {}", i * 2))
        })?;
        let lo = nibble(pair[1]).ok_or_else(|| {
            CheckError(format!("non-hex character at character offset {}", i * 2 + 1))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

// ---- SHA-256 (FIPS 180-4), dependency-free ----

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

// ---- Block header ----

/// Byte offsets in the 80-byte serialized header.
pub const HEADER_OFFSETS: [(&str, usize, usize); 6] = [
    ("version", 0, 4),
    ("previous_block_hash_internal", 4, 32),
    ("merkle_root_internal", 36, 32),
    ("time", 68, 4),
    ("nbits", 72, 4),
    ("nonce", 76, 4),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub raw: [u8; 80],
    /// Version bits as serialized. Bitcoin Core's nVersion is signed;
    /// see `version_signed`.
    pub version: u32,
    /// Bytes as serialized (internal order, the reverse of display hex).
    pub previous_internal: [u8; 32],
    pub merkle_root_internal: [u8; 32],
    pub time: u32,
    pub nbits: u32,
    pub nonce: u32,
}

pub fn parse_header(bytes: &[u8]) -> Result<Header, CheckError> {
    if bytes.len() != 80 {
        return err(format!(
            "header must be exactly 80 bytes; supplied {} bytes",
            bytes.len()
        ));
    }
    let mut raw = [0u8; 80];
    raw.copy_from_slice(bytes);
    let le32 = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    let mut previous_internal = [0u8; 32];
    previous_internal.copy_from_slice(&raw[4..36]);
    let mut merkle_root_internal = [0u8; 32];
    merkle_root_internal.copy_from_slice(&raw[36..68]);
    Ok(Header {
        raw,
        version: le32(0),
        previous_internal,
        merkle_root_internal,
        time: le32(68),
        nbits: le32(72),
        nonce: le32(76),
    })
}

pub fn reversed(bytes: &[u8; 32]) -> [u8; 32] {
    let mut out = *bytes;
    out.reverse();
    out
}

impl Header {
    pub fn version_signed(&self) -> i32 { self.version as i32 }
    /// Double SHA-256 digest bytes (internal order).
    pub fn hash_internal(&self) -> [u8; 32] {
        double_sha256(&self.raw)
    }
    pub fn hash_display_hex(&self) -> String {
        encode_hex(&reversed(&self.hash_internal()))
    }
}

// ---- Compact target (Bitcoin Core SetCompact flag cases) ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactTarget {
    pub size: u32,
    /// Mantissa word after Core's size <= 3 right shift.
    pub word: u32,
    pub negative: bool,
    pub overflow: bool,
    pub zero: bool,
    /// Big-endian target. Absent for negative, overflow, and zero
    /// encodings, which this tool declines to present as a usable target.
    pub target_be: Option<[u8; 32]>,
}

impl CompactTarget {
    pub fn usable(&self) -> bool {
        !self.negative && !self.overflow && !self.zero && self.target_be.is_some()
    }
    pub fn rejection_reason(&self) -> Option<&'static str> {
        if self.negative {
            Some("negative target")
        } else if self.overflow {
            Some("target overflow")
        } else if self.zero {
            Some("zero target")
        } else {
            None
        }
    }
}

pub fn compact_target(nbits: u32) -> CompactTarget {
    let size = nbits >> 24;
    let mut word = nbits & 0x007f_ffff;
    if size <= 3 {
        word >>= 8 * (3 - size);
    }
    let negative = word != 0 && (nbits & 0x0080_0000) != 0;
    let overflow = word != 0
        && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    let zero = word == 0;
    let target_be = if negative || overflow || zero {
        None
    } else {
        let mut le = [0u8; 32];
        let shift_bytes = if size <= 3 { 0 } else { (size - 3) as usize };
        for (i, b) in word.to_le_bytes().iter().enumerate() {
            if shift_bytes + i < 32 {
                le[shift_bytes + i] = *b;
            }
        }
        Some(reversed(&le))
    };
    CompactTarget { size, word, negative, overflow, zero, target_be }
}

/// Proof of work against the header's own nBits only. This says nothing
/// about the difficulty a chain requires at a given height, and applies
/// no chain proof-of-work limit.
pub fn proof_of_work(header: &Header) -> Result<bool, CheckError> {
    let compact = compact_target(header.nbits);
    if let Some(reason) = compact.rejection_reason() {
        return err(format!("nbits {:#010x} rejected: {}", header.nbits, reason));
    }
    let target = compact.target_be.expect("usable target is present");
    // The digest read as a little-endian integer, compared in big-endian form.
    Ok(reversed(&header.hash_internal()) <= target)
}

// ---- BIP34 coinbase height ----

/// The first scriptSig item BIP34 requires for `height`: the minimal
/// CScript integer push. Heights 1 to 16 are OP_1 to OP_16 (0x51 to 0x60);
/// height 0 is OP_0; larger heights are a length byte plus the minimal
/// little-endian sign-magnitude encoding.
pub fn bip34_expected_prefix(height: u32) -> Vec<u8> {
    match height {
        0 => vec![0x00],
        1..=16 => vec![0x50 + height as u8],
        _ => {
            let mut encoded = Vec::new();
            let mut value = height;
            while value > 0 {
                encoded.push((value & 0xff) as u8);
                value >>= 8;
            }
            if encoded.last().map_or(false, |b| b & 0x80 != 0) {
                encoded.push(0x00);
            }
            let mut out = vec![encoded.len() as u8];
            out.extend(encoded);
            out
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bip34Report {
    pub expected_prefix: Vec<u8>,
    pub prefix_matches: bool,
    /// Coinbase scriptSig length rule used here: 2 to 100 bytes.
    pub length_in_range: bool,
    pub script_len: usize,
}

impl Bip34Report {
    pub fn passes(&self) -> bool {
        self.prefix_matches && self.length_in_range
    }
}

pub fn check_bip34(height: u32, script_sig: &[u8]) -> Bip34Report {
    let expected_prefix = bip34_expected_prefix(height);
    Bip34Report {
        prefix_matches: script_sig.starts_with(&expected_prefix),
        length_in_range: (2..=100).contains(&script_sig.len()),
        script_len: script_sig.len(),
        expected_prefix,
    }
}

// ---- BIP141 witness commitment ----

pub const COMMITMENT_MAGIC: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitment {
    pub output_index: usize,
    /// The 32 commitment bytes at script offsets 6..38.
    pub value: [u8; 32],
    pub script_len: usize,
}

/// One script's commitment bytes, when it has the BIP141 shape: at least
/// 38 bytes, beginning OP_RETURN, push-36, and the four magic bytes.
/// Bytes after offset 38 are allowed and ignored here.
pub fn commitment_in_script(script: &[u8]) -> Option<[u8; 32]> {
    if script.len() < 38 || script[..6] != COMMITMENT_MAGIC {
        return None;
    }
    let mut value = [0u8; 32];
    value.copy_from_slice(&script[6..38]);
    Some(value)
}

/// When several outputs match, BIP141 uses the highest output index.
pub fn find_commitment(scripts: &[Vec<u8>]) -> Option<Commitment> {
    scripts.iter().enumerate().rev().find_map(|(i, script)| {
        commitment_in_script(script).map(|value| Commitment {
            output_index: i,
            value,
            script_len: script.len(),
        })
    })
}

/// The coinbase witness must hold exactly one 32-byte reserved value.
pub fn reserved_witness_ok(items: &[Vec<u8>]) -> bool {
    items.len() == 1 && items[0].len() == 32
}

/// Verify a commitment value, only when the witness root is supplied:
/// double SHA-256 of the internal-order root followed by the reserved value.
/// Without the full witness transaction ids this cannot be decided.
pub fn commitment_value_matches(
    witness_root_internal: &[u8; 32],
    reserved: &[u8; 32],
    commitment: &[u8; 32],
) -> bool {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(witness_root_internal);
    preimage[32..].copy_from_slice(reserved);
    &double_sha256(&preimage) == commitment
}

// ---- Merkle root from supplied leaves ----

/// Bitcoin merkle root over internal-order leaves. An odd level duplicates
/// its last entry. Limit, stated plainly: that duplication means distinct
/// leaf lists can share a root (the CVE-2012-2459 shape), so a matching
/// root here never proves a leaf list is the only list for that root, and
/// this function makes no duplicate-transaction judgment.
pub fn merkle_root(leaves: &[[u8; 32]]) -> Result<[u8; 32], CheckError> {
    if leaves.is_empty() {
        return err("merkle root needs at least one leaf");
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("level is not empty"));
        }
        level = level
            .chunks_exact(2)
            .map(|pair| {
                let mut preimage = [0u8; 64];
                preimage[..32].copy_from_slice(&pair[0]);
                preimage[32..].copy_from_slice(&pair[1]);
                double_sha256(&preimage)
            })
            .collect();
    }
    Ok(level[0])
}

pub fn parse_32(bytes: &[u8], what: &str) -> Result<[u8; 32], CheckError> {
    if bytes.len() != 32 {
        return err(format!("{} must be exactly 32 bytes; supplied {}", what, bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// BIP141 witness root from every transaction's internal-order wtxid, in
/// block order. The coinbase leaf is 32 zero bytes by definition, whatever
/// value the caller supplied for it, because the commitment lives inside
/// that transaction. A transaction with no witness-program input has
/// wtxid equal to its txid (BIP141). Display-order ids are the caller's to
/// reverse first; this function cannot tell the two orders apart.
pub fn witness_root(wtxids_internal: &[[u8; 32]]) -> Result<[u8; 32], CheckError> {
    if wtxids_internal.is_empty() {
        return err("witness root needs at least the coinbase transaction");
    }
    let mut leaves = wtxids_internal.to_vec();
    leaves[0] = [0u8; 32];
    merkle_root(&leaves)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessReport {
    pub commitment: Commitment,
    pub witness_root_internal: [u8; 32],
    pub value_matches: bool,
    pub transactions: usize,
}

/// BIP141 commitment-value check from supplied bytes: highest matching
/// coinbase output, coinbase-zeroed witness root, reserved value. Not the
/// whole BIP141 rule: it does not see the coinbase witness stack (see
/// `check_witness_commitment_with_stack`), whether witness data made a
/// commitment required (it is optional when no transaction has witness
/// data, so absence alone is not invalidity), whether the ids are a real
/// block's, or block validity.
pub fn check_witness_commitment(
    coinbase_output_scripts: &[Vec<u8>],
    reserved: &[u8; 32],
    wtxids_internal: &[[u8; 32]],
) -> Result<WitnessReport, CheckError> {
    let commitment = find_commitment(coinbase_output_scripts)
        .ok_or_else(|| CheckError("no output script has the BIP141 commitment shape".into()))?;
    let root = witness_root(wtxids_internal)?;
    Ok(WitnessReport {
        value_matches: commitment_value_matches(&root, reserved, &commitment.value),
        commitment,
        witness_root_internal: root,
        transactions: wtxids_internal.len(),
    })
}

/// As `check_witness_commitment`, but the coinbase input witness itself is
/// supplied and must be exactly one 32-byte item before any value verdict.
pub fn check_witness_commitment_with_stack(
    coinbase_output_scripts: &[Vec<u8>],
    coinbase_witness_items: &[Vec<u8>],
    wtxids_internal: &[[u8; 32]],
) -> Result<WitnessReport, CheckError> {
    if !reserved_witness_ok(coinbase_witness_items) {
        return err("coinbase witness must consist of a single 32-byte reserved value");
    }
    let reserved = parse_32(&coinbase_witness_items[0], "reserved value")?;
    check_witness_commitment(coinbase_output_scripts, &reserved, wtxids_internal)
}

/// Lines this tool prints rather than guessing.
pub const CANNOT_DECIDE: [&str; 4] = [
    "cannot-decide: required difficulty at a height (needs chainstate and the retarget rules)",
    "cannot-decide: UTXO, fees, scripts, and coinbase amount (needs the UTXO set and a script engine)",
    "cannot-decide: witness commitment value without the full witness transaction ids",
    "cannot-decide: whether a template or block is valid (a full node decides that)",
];
