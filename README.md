# Mining Vector Check (`template-check`)

A dependency-free, offline Rust diagnostic and conformance-vector set for
Bitcoin mining software tests. Built December 10, 2026. No users and no maintainer link are claimed.

It checks supplied bytes and says plainly where a judgment needs more than
those bytes. It is not a node, not a template validator, and not a Bitcoin
Core replacement.

## What it checks

- Strict hex: even length, hex digits only, no prefix or separators, with
  the character offset of a bad digit.
- The 80-byte block header, field by field, with exact byte offsets:
  version 0..4, previous block hash 4..36, merkle root 36..68, time
  68..72, nBits 72..76, nonce 76..80. Integer fields are little-endian;
  the two hashes are serialized in internal order.
- Compact target decoding with Bitcoin Core's `SetCompact` flag cases:
  negative, overflow, and zero are rejected with a reason, including the
  sign-bit case where the size shift leaves a zero word and the encoding
  is therefore not negative. No chain proof-of-work limit is applied.
- Proof of work against the header's own nBits: the double SHA-256 digest,
  read as a little-endian integer, must be at or below the target.
- The BIP34 coinbase height first item: the minimal CScript integer push
  (OP_0 for height 0, OP_1 to OP_16 for heights 1 to 16, otherwise a
  length byte plus the
  minimal little-endian sign-magnitude encoding), compared byte for byte,
  plus the 2 to 100 byte coinbase scriptSig length rule.
- The BIP141 witness commitment shape: a script of at least 38 bytes
  beginning `6a24aa21a9ed`, commitment bytes at offsets 6..38, extra
  trailing bytes allowed, highest matching output index used. The
  library also checks the one-item 32-byte coinbase witness shape and,
  only when a witness root is supplied, the commitment value as the
  double SHA-256 of the internal-order root followed by the reserved
  value.
- A merkle root from supplied internal-order leaves, with the duplication
  limit stated in the output: odd levels duplicate the last entry, so a
  matching root never proves a leaf list is unique.

SHA-256 is implemented in the crate and tested against FIPS 180-4
vectors, so the crate has no dependencies at all.

## What it cannot decide

Printed by the tool itself, not buried here:

- Required difficulty at a height (needs chainstate and the retarget rules).
- UTXO, fees, scripts, and coinbase amount (needs the UTXO set and a
  script engine).
- Witness commitment value without the full witness transaction ids.
- Whether a template or block is valid (a full node decides that).

## Use

```text
cargo test --offline
cargo run --offline -- vectors
cargo run --offline -- header <80-byte-header-hex>
cargo run --offline -- bip34 <height> <coinbase-scriptsig-hex>
cargo run --offline -- commitment <output-script-hex> [more output scripts...]
cargo run --offline -- merkle <internal-order-leaf-hex> [more leaves...]
```

Exit codes: 0 when the check passes, 1 when the check fails or the input
is malformed, 2 for usage.

The `vectors` command runs the embedded public vectors in `VECTORS.md`:
the genesis header, a recent header at height 979618, that block's
coinbase BIP34 first item, and its witness commitment shape. The recent
commitment value is not checked, because the full witness transaction
ids were not fetched. The tests also carry a coinbase-only commitment
value derived from BIP141 and cross-checked against a published constant;
`VECTORS.md` labels it derived and names why a mainnet block value is
not claimed yet.

## Prior art, and the modest difference

- Bitcoin Core `getblocktemplate` with proposal mode, and
  `TestBlockValidity`, are the full authority and need a node.
- Stratum V2 Job Declaration, DATUM, and ckpool build and distribute real
  mining work; this tool builds no work and talks to no network.
- Mujina is Rust mining firmware; rust-bitcoin parses Bitcoin structures
  as a general library.

The difference claimed here is small and specific: a shared, deterministic
set of byte-level test vectors with exact offsets, rejection reasons, and
plain cannot-decide outputs, in a dependency-free Rust crate that mining
software tests and learners can run with no node and no network. No
maintainer-confirmed need is claimed.

## License

MIT. See `LICENSE`.
