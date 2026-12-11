use template_check::*;

const GENESIS: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
const RECENT: &str = "00200020bac06394535a712160b51bde98d6e2781f1009503741000000000000000000004a8d0b74ca5928661c648990144be9dfbee23bba9470a3678b6aed385d7c2a89913a1b6ba3f0011751a68587";
const RECENT_SCRIPTSIG: &str = "03a2f20e184d696e656420627920536563506f6f6c760041076c3e3ea1fabe6d6d7b22fec23829b07eb13f85b10e39927d8bfb6c8c0beb8a0a4ef1dca7c1340bf5100000000000000000011379d9642b0000000000";
const COMMITMENT: &str =
    "6a24aa21a9edb414bb9a6cf3a9b14b829951616d12bf4c095c9612cae56a11030f5c926f44c0";

fn header(hex: &str) -> Header {
    parse_header(&decode_hex(hex).unwrap()).unwrap()
}

#[test]
fn sha256_fips_vectors() {
    assert_eq!(
        encode_hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        encode_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        encode_hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn hex_is_strict() {
    assert!(decode_hex("abc").is_err());
    assert!(decode_hex("zz").is_err());
    assert!(decode_hex("0x12").is_err());
    assert!(decode_hex("12 34").is_err());
    assert_eq!(decode_hex("AbCDef").unwrap(), vec![0xab, 0xcd, 0xef]);
    assert!(decode_hex("12zz").unwrap_err().0.contains("offset 2"));
}

#[test]
fn genesis_header_fields_hash_and_work() {
    let h = header(GENESIS);
    assert_eq!(h.version, 1);
    assert_eq!(h.previous_internal, [0; 32]);
    assert_eq!(h.time, 1_231_006_505);
    assert_eq!(h.nbits, 0x1d00_ffff);
    assert_eq!(h.nonce, 2_083_236_893);
    assert_eq!(
        h.hash_display_hex(),
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    );
    assert_eq!(proof_of_work(&h), Ok(true));
    assert_eq!(
        encode_hex(&compact_target(h.nbits).target_be.unwrap()),
        "00000000ffff0000000000000000000000000000000000000000000000000000"
    );
}

#[test]
fn recent_header_fields_hash_and_work() {
    let h = header(RECENT);
    assert_eq!(h.version, 0x2000_2000);
    assert_eq!(h.nbits, 0x1701_f0a3);
    assert_eq!(
        h.hash_display_hex(),
        "00000000000000000001812f523a155bb3e11da07744e8fd3519cb6ab5d8c12d"
    );
    assert_eq!(proof_of_work(&h), Ok(true));
}

#[test]
fn header_length_is_exact() {
    assert!(parse_header(&[0; 79]).is_err());
    assert!(parse_header(&[0; 81]).is_err());
    assert!(parse_header(&[]).unwrap_err().0.contains("supplied 0"));
}

#[test]
fn nonce_flip_fails_work() {
    // Both flips were checked to land above the target before this test was
    // written; a flipped nonce is not guaranteed to fail in general.
    for hex in [GENESIS, RECENT] {
        let mut bytes = decode_hex(hex).unwrap();
        bytes[76] ^= 1;
        assert_eq!(proof_of_work(&parse_header(&bytes).unwrap()), Ok(false));
    }
}

#[test]
fn compact_negative_overflow_zero() {
    let negative = compact_target(0x1d80_ffff);
    assert!(negative.negative && negative.target_be.is_none());
    assert!(compact_target(0x2301_0000).overflow); // size 35
    assert!(compact_target(0x2200_0100).overflow); // size 34, word above 0xff
    assert!(compact_target(0x2101_0000).overflow); // size 33, word above 0xffff
    assert!(!compact_target(0x2200_00ff).overflow);
    assert!(!compact_target(0x2100_ffff).overflow);
    let zero = compact_target(0x1d00_0000);
    assert!(zero.zero && !zero.usable());
    assert_eq!(zero.rejection_reason(), Some("zero target"));
}

#[test]
fn compact_sign_bit_with_shifted_zero_is_not_negative() {
    // Size 1 shifts the word right by 16 bits, leaving zero; Core sets the
    // negative flag only when the shifted word is non-zero.
    let c = compact_target(0x0180_0001);
    assert!(!c.negative && c.zero);
    let small = compact_target(0x0200_8000);
    assert_eq!(small.word, 0x80);
    assert_eq!(small.target_be.unwrap()[31], 0x80);
}

#[test]
fn unusable_nbits_in_header_is_rejected_with_reason() {
    let mut bytes = decode_hex(GENESIS).unwrap();
    bytes[72..76].copy_from_slice(&0x1d80_ffffu32.to_le_bytes());
    let error = proof_of_work(&parse_header(&bytes).unwrap()).unwrap_err();
    assert!(error.0.contains("negative target"), "{error}");
}

#[test]
fn bip34_prefixes() {
    assert_eq!(bip34_expected_prefix(0), vec![0x00]);
    assert_eq!(bip34_expected_prefix(1), vec![0x51]);
    assert_eq!(bip34_expected_prefix(16), vec![0x60]);
    assert_eq!(bip34_expected_prefix(17), vec![0x01, 0x11]);
    assert_eq!(bip34_expected_prefix(128), vec![0x02, 0x80, 0x00]);
    assert_eq!(bip34_expected_prefix(979_618), vec![0x03, 0xa2, 0xf2, 0x0e]);
}

#[test]
fn bip34_recent_and_hostile_cases() {
    let script = decode_hex(RECENT_SCRIPTSIG).unwrap();
    assert!(check_bip34(979_618, &script).passes());
    assert!(!check_bip34(979_619, &script).passes());
    // Non-minimal two-byte push of 17 does not match the minimal prefix.
    assert!(!check_bip34(17, &[0x02, 0x11, 0x00, 0x00]).prefix_matches);
    // Right first item, wrong total length.
    assert!(!check_bip34(1, &[0x51]).passes());
    let mut long = vec![0x51];
    long.extend([0u8; 100]);
    assert!(!check_bip34(1, &long).length_in_range);
}

#[test]
fn commitment_shape_and_hostile_cases() {
    let script = decode_hex(COMMITMENT).unwrap();
    assert_eq!(script.len(), 38);
    assert!(commitment_in_script(&script).is_some());
    assert!(commitment_in_script(&script[..37]).is_none());
    let mut wrong_magic = script.clone();
    wrong_magic[5] ^= 1;
    assert!(commitment_in_script(&wrong_magic).is_none());
    let mut extra = script.clone();
    extra.extend([0xde, 0xad]);
    assert_eq!(commitment_in_script(&extra), commitment_in_script(&script));
}

#[test]
fn commitment_uses_highest_matching_output() {
    let first = decode_hex(COMMITMENT).unwrap();
    let mut second = first.clone();
    second[6] ^= 1;
    let found = find_commitment(&[first, vec![0x6a], second]).unwrap();
    assert_eq!(found.output_index, 2);
    assert!(find_commitment(&[vec![0x6a, 0x00]]).is_none());
}

#[test]
fn reserved_witness_shape() {
    assert!(reserved_witness_ok(&[vec![0; 32]]));
    assert!(!reserved_witness_ok(&[]));
    assert!(!reserved_witness_ok(&[vec![0; 31]]));
    assert!(!reserved_witness_ok(&[vec![0; 32], vec![0; 32]]));
}

#[test]
fn commitment_value_only_with_root() {
    // Synthetic vector, computed independently of this crate: root is 32
    // bytes of 0x11, reserved is 32 zero bytes.
    let expected = parse_32(
        &decode_hex("5178ffc59837e89271d12d22a7b277a58fcbea919a2af76c65755abba0e339e7").unwrap(),
        "commitment",
    )
    .unwrap();
    assert!(commitment_value_matches(&[0x11; 32], &[0; 32], &expected));
    assert!(!commitment_value_matches(&[0x11; 32], &[1; 32], &expected));
}

#[test]
fn merkle_odd_single_empty_and_duplication_limit() {
    let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
    assert_eq!(
        encode_hex(&merkle_root(&[a, b, c]).unwrap()),
        "223e023fadf1f053df26988871f893c821c28edf77d64a955e6c2a02d547bdac"
    );
    assert_eq!(merkle_root(&[a]).unwrap(), a);
    assert!(merkle_root(&[]).is_err());
    // The duplication limit, shown rather than hidden.
    assert_eq!(merkle_root(&[a, b, c]).unwrap(), merkle_root(&[a, b, c, c]).unwrap());
}

#[test]
fn cli_vectors_usage_and_failure_codes() {
    let bin = env!("CARGO_BIN_EXE_template-check");
    let vectors = std::process::Command::new(bin).arg("vectors").output().unwrap();
    assert_eq!(vectors.status.code(), Some(0));
    let text = String::from_utf8(vectors.stdout).unwrap();
    assert!(text.contains("cannot-decide: required difficulty"));
    assert!(text.contains("full witness transaction ids were not fetched"));

    let usage = std::process::Command::new(bin).output().unwrap();
    assert_eq!(usage.status.code(), Some(2));

    let bad = std::process::Command::new(bin)
        .args(["header", "zz"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn hex_non_ascii_is_named_before_length_claims() {
    // Two characters, three bytes: the old code called this odd length, 3.
    let e = decode_hex("1é").unwrap_err();
    assert!(e.0.contains("non-ASCII") && e.0.contains("offset 1"), "{e}");
    assert!(decode_hex("éé").is_err());
}

#[test]
fn compact_zero_presents_no_target() {
    let z = compact_target(0x1d00_0000);
    assert!(z.zero && z.target_be.is_none() && !z.usable());
    assert!(compact_target(0x0180_0001).target_be.is_none());
}

#[test]
fn sha256_padding_boundaries() {
    // Independently computed digests of repeated 'a' at padding edges.
    for (n, want) in [
        (55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"),
        (63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"),
        (64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"),
        (65, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"),
        (120, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"),
    ] {
        assert_eq!(encode_hex(&sha256(&vec![b'a'; n])), want, "length {n}");
    }
}

#[test]
fn cli_hostile_arguments() {
    let bin = env!("CARGO_BIN_EXE_template-check");
    let run = |args: &[&str]| std::process::Command::new(bin).args(args).output().unwrap();
    for bad_height in ["+17", "00017", "-1", "4294967296", "17\u{1b}[31m", ""] {
        let r = run(&["bip34", bad_height, "011100"]);
        assert_eq!(r.status.code(), Some(1), "height {bad_height:?}");
        assert!(!r.stdout.contains(&0x1b), "supplied text must not be echoed");
    }
    assert_eq!(run(&["bip34", "17", "011100"]).status.code(), Some(0));
    assert_eq!(run(&["bip34", "0", "0000"]).status.code(), Some(0));
    assert_eq!(run(&["vectors", "extra"]).status.code(), Some(2));
    assert_eq!(run(&["nope"]).status.code(), Some(2));
    assert_eq!(run(&["merkle", "00"]).status.code(), Some(1));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let r = std::process::Command::new(bin)
            .arg("header")
            .arg(std::ffi::OsString::from_vec(vec![0xff, 0xfe]))
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(1), "non-UTF-8 must not panic");
    }
}

#[cfg(unix)]
#[test]
fn cli_broken_pipe_is_a_plain_failure() {
    use std::os::unix::io::FromRawFd;
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc_pipe(fds.as_mut_ptr()) }, 0);
    unsafe { libc_close(fds[0]) }; // no reader remains
    let out = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    let r = std::process::Command::new(env!("CARGO_BIN_EXE_template-check"))
        .arg("vectors")
        .stdout(out)
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&r.stderr).contains("panicked"));
}

#[cfg(unix)]
unsafe extern "C" {
    #[link_name = "pipe"]
    fn libc_pipe(fds: *mut i32) -> i32;
    #[link_name = "close"]
    fn libc_close(fd: i32) -> i32;
}

#[test]
fn commitment_derived_coinbase_only_bip141_case() {
    // Derived from BIP141, not read from a named mainnet coinbase: the
    // coinbase witness transaction id is replaced by 32 zero bytes, so a
    // coinbase-only witness tree has that one leaf and the same root. With
    // a 32-zero-byte reserved value the commitment is double SHA-256 of
    // 64 zero bytes. The constant was recomputed with Python hashlib and
    // cross-checked against Delving Bitcoin's published constant.
    let root = merkle_root(&[[0; 32]]).unwrap();
    assert_eq!(root, [0; 32]);
    let script = decode_hex(
        "6a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9",
    )
    .unwrap();
    let commitment = commitment_in_script(&script).unwrap();
    assert!(commitment_value_matches(&root, &[0; 32], &commitment));
    // Sensitivity: the constant belongs to this exact pair of inputs.
    let mut reserved = [0; 32];
    reserved[31] = 1;
    assert!(!commitment_value_matches(&root, &reserved, &commitment));
    let with_another = merkle_root(&[[0; 32], [1; 32]]).unwrap();
    assert_ne!(with_another, root);
    assert!(!commitment_value_matches(&with_another, &[0; 32], &commitment));
}
