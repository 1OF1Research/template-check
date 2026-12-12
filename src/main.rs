use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use template_check::*;

static OUTPUT_FAILED: AtomicBool = AtomicBool::new(false);

// A closed reader (a pipe whose far end is gone) is an ordinary output
// failure, not a crash: record it and let main return a plain failure code.
macro_rules! println {
    ($($t:tt)*) => {{
        if writeln!(std::io::stdout().lock(), $($t)*).is_err() {
            OUTPUT_FAILED.store(true, Ordering::Relaxed);
        }
    }};
}
macro_rules! eprintln {
    ($($t:tt)*) => {{
        if writeln!(std::io::stderr().lock(), $($t)*).is_err() {
            OUTPUT_FAILED.store(true, Ordering::Relaxed);
        }
    }};
}

pub const GENESIS_HEADER: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
pub const GENESIS_HASH: &str =
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
pub const RECENT_HEADER: &str = "00200020bac06394535a712160b51bde98d6e2781f1009503741000000000000000000004a8d0b74ca5928661c648990144be9dfbee23bba9470a3678b6aed385d7c2a89913a1b6ba3f0011751a68587";
pub const RECENT_HASH: &str =
    "00000000000000000001812f523a155bb3e11da07744e8fd3519cb6ab5d8c12d";
pub const RECENT_HEIGHT: u32 = 979_618;
pub const RECENT_SCRIPTSIG: &str = "03a2f20e184d696e656420627920536563506f6f6c760041076c3e3ea1fabe6d6d7b22fec23829b07eb13f85b10e39927d8bfb6c8c0beb8a0a4ef1dca7c1340bf5100000000000000000011379d9642b0000000000";
pub const RECENT_COMMITMENT_SCRIPT: &str =
    "6a24aa21a9edb414bb9a6cf3a9b14b829951616d12bf4c095c9612cae56a11030f5c926f44c0";

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  template-check header <80-byte-header-hex>\n  \
         template-check bip34 <height> <coinbase-scriptsig-hex>\n  \
         template-check commitment <output-script-hex> [more output scripts...]\n  \
         template-check merkle <internal-order-leaf-hex> [more leaves...]\n  \
         template-check witness <reserved-hex> <coinbase-output-script-hex> [more scripts...] -- <internal-order-wtxid-hex> [more wtxids in block order...]\n  \
         template-check vectors\n\
         exit codes: 0 check passes, 1 check fails or input is malformed, 2 usage"
    );
    ExitCode::from(2)
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    println!("fail: {message}");
    ExitCode::from(1)
}

fn print_header(header: &Header) {
    for (name, offset, len) in HEADER_OFFSETS {
        println!("offset {offset:>2}..{:<2} {name}", offset + len);
    }
    println!("version: {:#010x} (signed {})", header.version, header.version_signed());
    println!(
        "previous block hash (display): {}",
        encode_hex(&reversed(&header.previous_internal))
    );
    println!(
        "merkle root (display): {}",
        encode_hex(&reversed(&header.merkle_root_internal))
    );
    println!("time: {}", header.time);
    println!("nbits: {:#010x}", header.nbits);
    println!("nonce: {}", header.nonce);
    println!("header hash (display): {}", header.hash_display_hex());
    let compact = compact_target(header.nbits);
    println!(
        "compact: size={} word={:#x} negative={} overflow={} zero={}",
        compact.size, compact.word, compact.negative, compact.overflow, compact.zero
    );
    match compact.target_be {
        Some(target) => println!("target (big-endian): {}", encode_hex(&target)),
        None => println!("target: not presented ({})", compact.rejection_reason().unwrap_or("unusable")),
    }
}

fn cmd_header(hex: &str) -> ExitCode {
    let bytes = match decode_hex(hex) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let header = match parse_header(&bytes) {
        Ok(h) => h,
        Err(e) => return fail(e),
    };
    print_header(&header);
    let code = match proof_of_work(&header) {
        Ok(true) => {
            println!("proof of work against its own nbits: pass");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("proof of work against its own nbits: fail (hash is above the target)");
            ExitCode::from(1)
        }
        Err(e) => fail(e),
    };
    for line in CANNOT_DECIDE {
        println!("{line}");
    }
    code
}

fn cmd_bip34(height_text: &str, hex: &str) -> ExitCode {
    // Canonical decimal only: no sign, no leading zeros, and the supplied
    // text is never echoed back, so control characters stay out of output.
    let canonical = !height_text.is_empty()
        && height_text.bytes().all(|b| b.is_ascii_digit())
        && (height_text.len() == 1 || !height_text.starts_with('0'));
    let Some(height) = canonical.then(|| height_text.parse::<u32>().ok()).flatten() else {
        return fail("height is not a canonical unsigned 32-bit decimal integer");
    };
    let script = match decode_hex(hex) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let report = check_bip34(height, &script);
    println!("height: {height}");
    println!("expected first item: {}", encode_hex(&report.expected_prefix));
    println!("scriptsig bytes: {}", report.script_len);
    println!("prefix matches: {}", report.prefix_matches);
    println!("length in 2..=100: {}", report.length_in_range);
    if report.passes() {
        println!("bip34 first item: pass");
        ExitCode::SUCCESS
    } else {
        println!("bip34 first item: fail");
        ExitCode::from(1)
    }
}

fn cmd_commitment(hexes: &[String]) -> ExitCode {
    let mut scripts = Vec::new();
    for hex in hexes {
        match decode_hex(hex) {
            Ok(b) => scripts.push(b),
            Err(e) => return fail(e),
        }
    }
    match find_commitment(&scripts) {
        Some(found) => {
            println!("commitment shape: pass");
            println!("output index used (highest match): {}", found.output_index);
            println!("script bytes: {}", found.script_len);
            println!("commitment bytes at offsets 6..38: {}", encode_hex(&found.value));
            println!("{}", CANNOT_DECIDE[2]);
            ExitCode::SUCCESS
        }
        None => fail("no output script has the BIP141 commitment shape"),
    }
}

fn cmd_merkle(hexes: &[String]) -> ExitCode {
    let mut leaves = Vec::new();
    for hex in hexes {
        let bytes = match decode_hex(hex) {
            Ok(b) => b,
            Err(e) => return fail(e),
        };
        match parse_32(&bytes, "leaf") {
            Ok(leaf) => leaves.push(leaf),
            Err(e) => return fail(e),
        }
    }
    match merkle_root(&leaves) {
        Ok(root) => {
            println!("leaves: {}", leaves.len());
            println!("merkle root (internal): {}", encode_hex(&root));
            println!("merkle root (display): {}", encode_hex(&reversed(&root)));
            println!("limit: odd levels duplicate the last entry, so a root never proves a leaf list is unique");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn cmd_witness(args: &[String]) -> ExitCode {
    let Some(sep) = args.iter().position(|a| a == "--") else { return usage() };
    if sep < 2 || sep + 1 >= args.len() { return usage(); }
    let reserved = match decode_hex(&args[0]).and_then(|b| parse_32(&b, "reserved value")) {
        Ok(v) => v, Err(e) => return fail(e),
    };
    let mut scripts = Vec::new();
    for hex in &args[1..sep] {
        match decode_hex(hex) { Ok(b) => scripts.push(b), Err(e) => return fail(e) }
    }
    let mut wtxids = Vec::new();
    for hex in &args[sep + 1..] {
        match decode_hex(hex).and_then(|b| parse_32(&b, "wtxid")) {
            Ok(v) => wtxids.push(v), Err(e) => return fail(e),
        }
    }
    match check_witness_commitment(&scripts, &reserved, &wtxids) {
        Ok(r) => {
            println!("transactions: {}", r.transactions);
            println!("coinbase leaf: 32 zero bytes (BIP141), supplied coinbase wtxid not used");
            println!("output index used (highest match): {}", r.commitment.output_index);
            println!("witness root (internal): {}", encode_hex(&r.witness_root_internal));
            println!("limit: ids must be internal order and complete (a non-witness transaction's wtxid is its txid); bytes alone cannot prove either, the coinbase witness stack and whether a commitment was required were not supplied, and a root never proves a leaf list is unique");
            if r.value_matches { println!("witness commitment value: pass"); ExitCode::SUCCESS }
            else { println!("witness commitment value: fail"); ExitCode::from(1) }
        }
        Err(e) => fail(e),
    }
}

fn cmd_vectors() -> ExitCode {
    let mut all = true;
    let mut line = |name: &str, ok: bool, detail: String| {
        println!("{}: {name} — {detail}", if ok { "pass" } else { "FAIL" });
        all &= ok;
    };

    let genesis = parse_header(&decode_hex(GENESIS_HEADER).expect("embedded hex")).expect("80 bytes");
    line(
        "genesis header",
        genesis.hash_display_hex() == GENESIS_HASH
            && genesis.nbits == 0x1d00_ffff
            && proof_of_work(&genesis) == Ok(true),
        format!("hash {} nbits {:#010x}", genesis.hash_display_hex(), genesis.nbits),
    );

    let recent = parse_header(&decode_hex(RECENT_HEADER).expect("embedded hex")).expect("80 bytes");
    line(
        "recent header, height 979618",
        recent.hash_display_hex() == RECENT_HASH
            && recent.nbits == 0x1701_f0a3
            && proof_of_work(&recent) == Ok(true),
        format!("hash {} nbits {:#010x}", recent.hash_display_hex(), recent.nbits),
    );

    let script = decode_hex(RECENT_SCRIPTSIG).expect("embedded hex");
    let report = check_bip34(RECENT_HEIGHT, &script);
    line(
        "recent coinbase BIP34 first item",
        report.passes(),
        format!("expected {} scriptsig {} bytes", encode_hex(&report.expected_prefix), report.script_len),
    );

    let commitment_script = decode_hex(RECENT_COMMITMENT_SCRIPT).expect("embedded hex");
    let found = find_commitment(std::slice::from_ref(&commitment_script));
    line(
        "recent witness commitment shape",
        found.as_ref().map_or(false, |c| c.output_index == 0 && c.script_len == 38),
        match &found {
            Some(c) => format!("commitment {}", encode_hex(&c.value)),
            None => "not found".to_string(),
        },
    );
    println!("note: the recent coinbase witness reserved value is 32 zero bytes; the full witness transaction ids were not fetched, so the commitment value is not checked here");
    for text in CANNOT_DECIDE {
        println!("{text}");
    }
    if all { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

fn main() -> ExitCode {
    // args() would panic on a non-UTF-8 argument; that is malformed input.
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(text) => args.push(text),
            Err(_) => return fail("an argument is not valid UTF-8"),
        }
    }
    let code = match args.first().map(String::as_str) {
        Some("header") if args.len() == 2 => cmd_header(&args[1]),
        Some("bip34") if args.len() == 3 => cmd_bip34(&args[1], &args[2]),
        Some("commitment") if args.len() >= 2 => cmd_commitment(&args[1..]),
        Some("merkle") if args.len() >= 2 => cmd_merkle(&args[1..]),
        Some("witness") if args.len() >= 5 => cmd_witness(&args[1..]),
        Some("vectors") if args.len() == 1 => cmd_vectors(),
        _ => usage(),
    };
    if OUTPUT_FAILED.load(Ordering::Relaxed) {
        ExitCode::from(1)
    } else {
        code
    }
}
