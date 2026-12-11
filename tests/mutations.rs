//! Fixed-seed input-mutation checks for the existing narrow checks.
//!
//! One named seed drives a small xorshift64* generator written here, so
//! every run draws the same cases in the same order, offline and with no
//! dependency. The claims are sized to the drawn cases and to relations
//! the formats themselves require. A hash difference in these drawn cases
//! is a measured result for this seed, never a general hash claim. This
//! file adds no new format, no chain judgment, and no funded-scope work.

use template_check::*;

const SEED: u64 = 0x0256_2026_1211_0001;

struct Draw(u64);

impl Draw {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next_u64() >> 32) as u8).collect()
    }
    fn flip_one_bit(&mut self, bytes: &mut [u8], at: usize) {
        bytes[at] ^= 1u8 << self.below(8);
    }
}

#[test]
fn fixed_seed_prefix_and_magic_mutations_are_refused() {
    let mut draw = Draw(SEED);
    let (mut bip34_cases, mut magic_cases, mut value_cases) = (0, 0, 0);
    for _ in 0..512 {
        // Heights across the small-opcode, one-byte, and multi-byte shapes.
        let height = draw.below(2_000_000) as u32;
        let prefix = bip34_expected_prefix(height);
        let mut script = prefix.clone();
        script.resize(20, 0);
        assert!(check_bip34(height, &script).passes(), "height {height}");
        let at = draw.below(prefix.len());
        draw.flip_one_bit(&mut script, at);
        assert!(
            !check_bip34(height, &script).prefix_matches,
            "height {height}, mutated prefix offset {at}"
        );
        bip34_cases += 1;

        let mut commitment = COMMITMENT_MAGIC.to_vec();
        commitment.extend(draw.bytes(32));
        let value = commitment_in_script(&commitment).expect("shaped script");
        let mut bad_magic = commitment.clone();
        let at = draw.below(COMMITMENT_MAGIC.len());
        draw.flip_one_bit(&mut bad_magic, at);
        assert_eq!(commitment_in_script(&bad_magic), None, "magic offset {at}");
        magic_cases += 1;

        // A changed value byte keeps the shape and changes the read value:
        // shape is not value, shown case by case.
        let mut changed = commitment;
        let at = 6 + draw.below(32);
        draw.flip_one_bit(&mut changed, at);
        let changed_value = commitment_in_script(&changed).expect("shape holds");
        assert_ne!(changed_value, value, "value offset {at}");
        value_cases += 1;
    }
    assert_eq!((bip34_cases, magic_cases, value_cases), (512, 512, 512));
}

#[test]
fn fixed_seed_hex_header_and_hash_mutations() {
    let mut draw = Draw(SEED ^ 0x80);
    let mut cases = 0;
    for _ in 0..256 {
        let raw = draw.bytes(80);
        assert_eq!(decode_hex(&encode_hex(&raw)).unwrap(), raw);
        let header = parse_header(&raw).unwrap();
        assert_eq!(&header.raw[..], &raw[..]);
        assert_eq!(header.version, u32::from_le_bytes(raw[0..4].try_into().unwrap()));
        assert_eq!(header.nbits, u32::from_le_bytes(raw[72..76].try_into().unwrap()));
        assert_eq!(header.nonce, u32::from_le_bytes(raw[76..80].try_into().unwrap()));
        let mut mutated = raw.clone();
        let at = draw.below(80);
        draw.flip_one_bit(&mut mutated, at);
        assert_ne!(mutated, raw);
        // Measured for this seed and these 256 drawn pairs only.
        assert_ne!(double_sha256(&mutated), double_sha256(&raw), "offset {at}");
        cases += 1;
    }
    assert_eq!(cases, 256);
}

#[test]
fn fixed_seed_compact_and_merkle_relations() {
    let mut draw = Draw(SEED ^ 0x1d);
    let (mut usable, mut refused) = (0, 0);
    for _ in 0..4096 {
        let nbits = draw.next_u64() as u32;
        let c = compact_target(nbits);
        assert_eq!(c.usable(), c.target_be.is_some(), "nbits {nbits:#010x}");
        assert_eq!(
            c.rejection_reason().is_some(),
            c.negative || c.overflow || c.zero,
            "nbits {nbits:#010x}"
        );
        match c.target_be {
            Some(target) => {
                assert_ne!(target, [0; 32], "nbits {nbits:#010x}");
                usable += 1;
            }
            None => refused += 1,
        }
    }
    assert_eq!(usable + refused, 4096);
    assert!(usable > 0 && refused > 0, "usable {usable}, refused {refused}");
    eprintln!("compact drawn cases: usable {usable}, refused {refused}");

    // The odd-level duplication limit, across drawn leaf lists: repeating
    // the last leaf of a three- or five-leaf list keeps the root. A root
    // match here still never proves a leaf list is the only list for it.
    let mut merkle_cases = 0;
    for i in 0..128 {
        let n = if i % 2 == 0 { 3 } else { 5 };
        let leaves: Vec<[u8; 32]> = (0..n)
            .map(|_| draw.bytes(32).try_into().unwrap())
            .collect();
        let mut repeated = leaves.clone();
        repeated.push(*leaves.last().unwrap());
        assert_eq!(merkle_root(&leaves).unwrap(), merkle_root(&repeated).unwrap());
        merkle_cases += 1;
    }
    assert_eq!(merkle_cases, 128);
}
