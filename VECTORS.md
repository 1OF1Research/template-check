# Vectors and sources

Read December 10, 2026. Every value below is either a public record named
with its source, or a synthetic case labelled synthetic.

## Rules used

- Header layout and serialization: Bitcoin developer reference,
  https://btcinformation.org/en/developer-reference
- Compact target flags: Bitcoin Core `arith_uint256::SetCompact`,
  https://github.com/bitcoin/bitcoin/blob/master/src/arith_uint256.cpp
  Size is `nBits >> 24`; the word is `nBits & 0x007fffff`; the sign bit is
  `0x00800000`. For size at or below 3 the word shifts right by
  `8 * (3 - size)` bits; otherwise the value shifts left by
  `8 * (size - 3)` bits. Negative means the shifted word is non-zero and
  the sign bit is set. Overflow means the word is non-zero and size is
  above 34, or the word is above `0xff` with size above 33, or the word is
  above `0xffff` with size above 32. This tool also rejects a zero target
  and applies no chain proof-of-work limit, so it never claims a required
  difficulty.
- BIP34: https://github.com/bitcoin/bips/blob/master/bip-0034.mediawiki
- BIP141: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
- SHA-256 test values: FIPS 180-4 examples (empty input, `abc`, and the
  56-byte two-block example), asserted in `tests/checks.rs`.

## Genesis header

Source: https://en.bitcoin.it/wiki/0

```text
header: 0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c
hash (display): 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
nBits: 0x1d00ffff
target (big-endian): 00000000ffff0000000000000000000000000000000000000000000000000000
verdict: proof of work against its own nBits passes
```

The header is version 1, 32 zero bytes of previous block hash, merkle root
internal bytes beginning `3ba3edfd`, time bytes `29ab5f49`, nBits bytes
`ffff001d`, nonce bytes `1dac2b7c`.

## Recent block, height 979618

Block hash:
`00000000000000000001812f523a155bb3e11da07744e8fd3519cb6ab5d8c12d`

Sources, Blockstream Esplora, read December 10, 2026:

- Block record: https://blockstream.info/api/block/00000000000000000001812f523a155bb3e11da07744e8fd3519cb6ab5d8c12d
- Header: https://blockstream.info/api/block/00000000000000000001812f523a155bb3e11da07744e8fd3519cb6ab5d8c12d/header
- Coinbase transaction: https://blockstream.info/api/tx/0fb8587ee539e4a8afaf57b8b4a6d549ae9ce65aa957a7be53132ed31bc7a13f

```text
header: 00200020bac06394535a712160b51bde98d6e2781f1009503741000000000000000000004a8d0b74ca5928661c648990144be9dfbee23bba9470a3678b6aed385d7c2a89913a1b6ba3f0011751a68587
version: 0x20002000
nBits: 0x1701f0a3
coinbase txid: 0fb8587ee539e4a8afaf57b8b4a6d549ae9ce65aa957a7be53132ed31bc7a13f
coinbase scriptSig (85 bytes): 03a2f20e184d696e656420627920536563506f6f6c760041076c3e3ea1fabe6d6d7b22fec23829b07eb13f85b10e39927d8bfb6c8c0beb8a0a4ef1dca7c1340bf5100000000000000000011379d9642b0000000000
BIP34 expected first item for height 979618: 03a2f20e
coinbase witness reserved value: 32 zero bytes
witness commitment script (38 bytes): 6a24aa21a9edb414bb9a6cf3a9b14b829951616d12bf4c095c9612cae56a11030f5c926f44c0
verdicts: header hash and proof of work pass; BIP34 first item passes;
commitment shape passes
```

The full witness transaction ids for this block were not fetched, so the
commitment value is recorded as cannot-decide here. Shape is not value.

## Derived coinbase-only commitment value (not a public block read)

Label: derived-from-BIP141, December 10, 2026 night Central. BIP141
replaces the coinbase witness transaction id with 32 zero bytes, so a
coinbase-only witness tree has one zero leaf and a zero root. With a
32-zero-byte reserved value, the commitment is the double SHA-256 of 64
zero bytes:

```text
witness root (internal): 32 zero bytes
reserved value: 32 zero bytes
commitment: e2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9
script: 6a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9
```

The constant was recomputed independently of this crate with Python
hashlib and cross-checked against the same constant published on Delving
Bitcoin, https://delvingbitcoin.org/t/great-consensus-cleanup-revival/710/6?u=ajtowns
(read December 11, 2026 UTC), which states it for a coinbase-only block
whose reserved value is all zeroes; its linked examples are signet
transactions and returned no readable text here, so they are not claimed
as a read.

A real mainnet value vector stays open. Search on December 11, 2026 UTC
found learnmeabitcoin listing height 840421, hash
0000000000000000000177b6168f190eb131075b3303f61794cb89657c7aca0e, with
1 transaction (https://learnmeaBitcoin.com/explorer/840419), but no
returned link carried that block's coinbase script or reserved value in
readable text. Without those bytes from a named source, this package does
not claim the constant for height 840421 or for a named mainnet block.
Sensitivity, in the test: one changed reserved byte, or one added witness
leaf, breaks the match.

## Synthetic and hostile cases

In `tests/checks.rs`, each labelled by its test name:

- Hex: odd length, non-hex digit with its offset, `0x` prefix, spaces.
- Header: 79 bytes, 81 bytes, empty input.
- Nonce flips on both public headers. Both flips were checked to land
  above the target before the test was written; a flipped nonce is not
  guaranteed to fail in general, and the test says so.
- nBits: negative `0x1d80ffff`; overflow at size 35, size 34 with a word
  above `0xff`, and size 33 with a word above `0xffff`; the two boundary
  encodings just inside those lines; zero; and `0x01800001`, where the
  sign bit is set but the size shift leaves a zero word, so the encoding
  is zero rather than negative.
- BIP34: heights 0, 1, 16, 17, 128, and 979618; a non-minimal two-byte
  push of 17; a wrong height; scriptSig lengths of 1 and 101 bytes.
- Commitment: 37-byte script, one flipped magic byte, extra trailing
  bytes, two matching outputs where the highest index must win, reserved
  witness shapes, and a synthetic value case (root of 32 bytes of `0x11`,
  reserved of 32 zero bytes, expected value computed independently of
  this crate).
- Merkle: three leaves with an independently computed root, one leaf, no
  leaves, and the duplication limit shown directly — three leaves and the
  same list with its last leaf repeated share a root.
