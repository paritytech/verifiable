# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- `oom` feature with a second implementation, `ring::oom::OomVrfVerifiable`, and its Decaf448 suite,
  `ring::decaf448::Decaf448VrfVerifiable`. It has a one-out-of-many membership proof, which needs no
  trusted setup, but `Members` is the list of the keys, and the time of a validation grows with it.
- `DecodeUnchecked` for `()` without the `mock` feature.

### Changed
- The SNARK implementation is now in `ring::snark`. `ring` exports its items again, so the old paths
  are valid, and the encodings are the same.
- `RingSuiteExt` is now `SnarkSuite`. `ring::RingSuiteExt` is an alias of it.
- **Breaking:** `VRF_INPUT_DOMAIN`, `PublicKeyBytes` and `SignatureBytes` moved from `SnarkSuite` to
  its new supertrait `ring::RingSuite`. A suite must implement both traits. Code that only has
  `RingSuiteExt` as a bound does not change.
- **Breaking:** `SnarkSuite` has no size constants. The types of the suite give the sizes, so
  `ring_signature_size` is not a `const fn` now. The sizes are the same.
- `FixedBytes` requires `Ord`.
- The paths of the SNARK types in the metadata of a runtime change from `verifiable::ring` to
  `verifiable::ring::snark`.

### Fixed
- `create` and `create_multi_context` of the SNARK implementation use only the ring keys from the
  prover key of a `ProverState`, and rebuild its columns. They return `Error::DecodeError` for
  invalid ring keys and for a commit key of another setup. Before, a damaged state could cause a
  panic, and the proof for a state with a chosen commit key could reveal the prover.
- `create` and `create_multi_context` of the SNARK implementation return `Error::NotInRing` if the
  secret is not the one of the member that `open` received, as the other implementations do. Before,
  they returned a proof that is not valid, or panicked for some ring keys.

## [0.5.1] - Unreleased

### Added
- `ProverState::members_commitment` gives the commitment of the member list that `open`
  received. A prover that gets the list from an untrusted node can compare it with the
  commitment of the verifier before it creates a proof. A node that serves a part of the ring
  can otherwise learn if the prover is in that part.

### Fixed
- `create` and `create_multi_context` return `Error::DecodeError` for a `ProverState` whose
  prover key is of another domain than its `domain_size`. Before, they panicked.
- `no-std-prover` enables `secret-split`, as `std` does. Before, in these builds, the run time
  of `new_secret`, `alias_in_context`, `sign`, `create` and `create_multi_context` depended on
  the bits of the secret key or of the nonces. Each secret multiplication now takes twice the
  time and uses `getrandom`.
- `decode` of `MembersCommitment`, `StaticChunk` and `ProverState` rejects BLS12-381 points that
  are not on the curve. Before, it did only the subgroup test, and some of these points pass it.
  No attack with such a value is known: validation against it fails.
- Validation and proof creation in a rayon pool no longer hang on the first use of a domain size.
  In `std` builds, a worker that built the cached ring setup could take another job of the pool
  that needs the same setup, and then it waited for itself. Concurrent first calls can now each
  build the setup, so they use more memory for a short time.
- `Mock` gives the same results as the ring implementation in three more cases. A failed
  `push_members` does not change the set, `open` returns `Error::SetFull` for too many members,
  and a wrong number of contexts gives `Error::ContextCountMismatch` also for another ring.

## [0.5.0] - 2026-12-01

### Security
- **ark-vrf bumped to 0.7.0** ([#72](https://github.com/paritytech/verifiable/pull/72)).
  With ark-vrf 0.6, a member who chooses its key after it fixes the contexts and the message of
  a multi-context proof can prove aliases that are not its own. ark-vrf 0.7 derives the
  delinearization scalars after the key commitment, so the key is fixed before them.
  Proofs with two or more contexts change: 0.5.0 rejects them from 0.4.x, and 0.4.x rejects
  them from 0.5.0. Without the hedged nonces below, a 0.4.x proof and a 0.5.0 proof with the
  same key, contexts and message would use the same nonces with different challenges, and the
  two proofs would disclose the secret key.
- **Hedged nonces** ([#72](https://github.com/paritytech/verifiable/pull/72)).
  Ring proofs hedge the nonces of the prover key with 32 bytes of system randomness, from the
  same source as the zero-knowledge blinding. Before, two proofs of one key with no contexts
  on one message had the same Pedersen proof, so anybody could link them to one member. The
  caller does not have to hedge the key. With the `prover` feature, plain signatures also
  hedge their nonces: a fault in the signer no longer gives two signatures with one nonce and
  two challenges. Verifier-only builds sign with deterministic nonces.
- **Bounded memory in batch validation** ([#71](https://github.com/paritytech/verifiable/pull/71)).
  `batch_validate_per_item` kept one ring verifier (~8.6 MiB at `Domain16`) alive per ring
  change, so items that alternate rings made memory grow with the batch. Now one verifier is
  alive at a time, and items are processed in ring order, so each ring's verifier is built once.

## [0.4.1] - 2026-10-23

### Security
- **ark-vrf bumped to 0.6.1** ([#69](https://github.com/paritytech/verifiable/pull/69)).
  In a batch, the KZG randomizer of each ring proof now depends on all the proofs of the batch
  (w3f-ring-proof 0.0.11). With ark-vrf 0.6.0, a submitter who controls the whole batch can
  make invalid ring proofs cancel out, so `batch_validate` and `batch_validate_per_item` can
  accept them. Single proof validation is not affected.

## [0.4.0] - 2026-10-21

### Changed
- **ark-vrf bumped to 0.6** ([#68](https://github.com/paritytech/verifiable/pull/68)).
  The Bandersnatch suite stays at version 1 of `Bandersnatch-SHA512-ELL2`: public keys,
  aliases and thin signatures keep their 0.3.0 encoding.

## [0.3.0] - 2026-08-19

### Breaking Changes
- **Generic ring VRF implementation** ([#27](https://github.com/paritytech/verifiable/pull/27))
  - `RingVrfVerifiable` is now generic over `RingSuiteExt` instead of being Bandersnatch-specific
  - Introduced `RingSuiteExt`, `RingCurveParams`, `FixedBytes` traits
  - Ring capacity is selected via the `Config` associated type, which for the ring
    implementation is `RingDomainSize` ([#30](https://github.com/paritytech/verifiable/pull/30),
    [#51](https://github.com/paritytech/verifiable/pull/51), [#52](https://github.com/paritytech/verifiable/pull/52))
  - Proof generation code gated behind the `prover` feature
- **Simplify trait API** ([#40](https://github.com/paritytech/verifiable/pull/40))
  - `create` and `validate` are now provided methods delegating to their multi-context counterparts
  - Removed `schnorrkel` dependency
  - Replaced `Simple` (schnorrkel) and `Trivial` mock implementations with a new dependency-free
    `Mock` impl in the `mock` module, gated behind the `mock` feature
- **Plain signatures are Thin VRF proofs** ([#40](https://github.com/paritytech/verifiable/pull/40),
    [#43](https://github.com/paritytech/verifiable/pull/43))
  - No VRF output is bundled with the proof, reducing signature size from 96 to 64 bytes
- **Bounded proof type** ([#41](https://github.com/paritytech/verifiable/pull/41))
  - `Proof` is now `BoundedVec<u8, MaxRingVrfSignatureLen<S>>` instead of `Vec<u8>`
  - Added `ring_signature_size` const fn and `RING_PROOF_SIZE`, `VRF_OUTPUT_SIZE`,
    `MAX_VRF_CONTEXTS` constants to `RingSuiteExt`
  - Single-context proofs keep the VRF output inline, avoiding a heap allocation
- **Structured `Error` enum** ([#54](https://github.com/paritytech/verifiable/pull/54))
  - Fallible trait methods return `Error` instead of `()`
- **Use uncompressed-unchecked codec for trusted domain types** ([#34](https://github.com/paritytech/verifiable/pull/34))
- **`MembersCommitment` holds only the ring commitment** ([#62](https://github.com/paritytech/verifiable/pull/62))
  - Wraps `ark_vrf::ring::RingCommitment` instead of `RingVerifierKey`, dropping the
    embedded KZG verifier key; `MEMBERS_COMMITMENT_SIZE` shrinks from 768 to 288 bytes
  - Verification rebuilds the verifier key from the commitment and the suite's canonical
    KZG key via `ark_vrf::ring::verifier_key_from_commitment`, so the trusted setup can no
    longer be influenced by a decoded member set (the runtime verifier-key pinning check is
    removed; a commitment built under a foreign SRS now simply fails the pairing check)

### Added
- **Multi-context proof creation and validation** ([#37](https://github.com/paritytech/verifiable/pull/37),
   [#40](https://github.com/paritytech/verifiable/pull/40))
  - Added `create_multi_context`, `validate_multi_context`, `is_valid_multi_context` methods
  - `AliasVec`/`ContextVec` are SmallVec-backed ([#53](https://github.com/paritytech/verifiable/pull/53))
- **Batch proof validation** ([#26](https://github.com/paritytech/verifiable/pull/26),
  [#61](https://github.com/paritytech/verifiable/pull/61))
  - Added `batch_validate` method and `BatchProofItem` type
  - Added `batch_validate_per_item`, returning one outcome per item for callers batching
    proofs from untrusted submitters; the ring implementation keeps the single combined
    check as the fast path and bisects only on failure to attribute it to the offending
    items ([#63](https://github.com/paritytech/verifiable/pull/63))
- **Pluggable verifier/prover caches.** `RingSuiteExt` carries `VerifierCache` and
  `ProverCache` associated types (with a `NullCache` no-op impl). The Bandersnatch suite
  ships static caches so verification does not recompute `PiopParams` on every call
  ([#44](https://github.com/paritytech/verifiable/pull/44)) and the empty-ring members
  set is computed once per domain.
- **`DecodeUnchecked` trait for trusted-source SCALE decoding** ([#56](https://github.com/paritytech/verifiable/pull/56)).
  Exposes a `decode_unchecked` entry point on the ring types (`MembersSet`,
  `MembersCommitment`, `StaticChunk`, `ProverState`) that reads the same wire format as
  the default SCALE `Decode` impl but skips the arkworks curve-point validation. Includes
  a reusable `MockMembers` newtype in the `mock` module.
- **`secret-split` feature**: side-channel resistant secret scalar multiplication,
  bundled into `std` (the only place a production prover runs).
- **`no-std-prover` feature**: ring proof generation in `no_std`, with zero-knowledge
  blinding intact. Blinding randomness is routed through `getrandom`; targets without
  an OS entropy source (e.g. wasm runtimes) must register a backend with
  `getrandom::register_custom_getrandom!`, and a missing backend fails at link time.
  Enabling `prover` on `no_std` without this feature is a compile-time error, since
  the ring prover would have no randomness source and would panic at proof generation.

### Security
- **The ring proof's zero-knowledge blinding cannot be disabled**
  (SRLabs audit finding #710; [ring-proof#93](https://github.com/paritytech/ring-proof/pull/93),
  [ark-vrf#97](https://github.com/davxy/ark-vrf/pull/97))
  - A deterministic proof is a function of the witness, so the ring member index
    becomes recoverable from public data while the proof still verifies
  - No prover configuration is deterministic: `std` blinds from the system RNG,
    `no-std-prover` from the embedder's registered `getrandom` backend
  - A regression test pins blinding on: two proofs over identical inputs must differ

### Changed
- **arkworks dependencies bumped to 0.6** (required by the upstream changes above).
  Note: since arkworks 0.6 the identity is represented as `(0, 0)` for short
  Weierstrass curves, so all-zero uncompressed G1 encodings (e.g. in
  `MembersCommitment`) decode as valid identity points instead of being rejected;
  such commitments still fail proof verification cleanly

### Fixed
- **Validate curve points on decode to prevent panics** ([#44](https://github.com/paritytech/verifiable/pull/44))
  - ark-serialize validation is enabled when decoding types that may come from untrusted sources
- **Reject trailing bytes when deserializing signatures and proofs** ([#48](https://github.com/paritytech/verifiable/pull/48))
  - Enforces a canonical encoding, preventing malleability via appended bytes
- **Remove bogus `MaxEncodedLen`/`ArkScaleMaxEncodedLen`/`TypeInfo` impls from `ProverState`**
  - The impls reported a zero maximum encoded length while real encodings are hundreds of
    kilobytes; there is no meaningful type-level bound since the size depends on the domain
- **Reject the identity point in member validation and construction** ([#57](https://github.com/paritytech/verifiable/pull/57))
  - The neutral element passed `is_member_valid` but made `push_members` panic inside the
    ring backend; both paths now reject it with `Error::InvalidMember`
  - `push_members` also surfaces `Error::LookupFailed` instead of panicking when the
    `lookup` callback returns the wrong number of chunks

## [0.2.0] - 2025-08-01

### Added
- **Add is member valid functionality** ([#23](https://github.com/paritytech/verifiable/pull/23))

### Fixed
- **Fix panic on invalid keys and invalid signatures** ([#21](https://github.com/paritytech/verifiable/pull/21))
  - Fixed panic that occurred when processing invalid keys and invalid signatures in VRF implementation
  - Removed unused `InternalMember`, `external_member`, and `internal_member` components from the trait `Verifiable`

## [0.1.0] - 2025-04-25

- Initial release.
