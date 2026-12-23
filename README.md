# Verifiable

Cryptographic proof of membership in a set without revealing which member produced
the proof. Built on ring VRFs, it provides unlinkable, deterministic pseudonymic
aliases under each context.

A member proves they belong to a group (identified by a `Members` commitment)
under a given `context`, producing a `Proof` and a context-specific `Alias`.
Different contexts yield unlinkable aliases for the same member. An optional
`message` can be bound to the proof.

## Core trait

The [`Verifiable`] trait defines the full API:

- **Ring construction**: `start_members` / `push_members` / `finish_members`
  build a `Members` commitment from public keys.
- **Proof creation** (prover-side, behind the `prover` feature):
  `open` prepares a commitment, then `create` (single context) or
  `create_multi_context` (multiple contexts in one proof) produces the proof
  and alias(es).
- **Proof validation**: `validate` / `validate_multi_context` verify a proof
  and return the alias(es). `batch_validate` verifies multiple independent proofs
  efficiently in a single all-or-nothing batched check; `batch_validate_per_item`
  additionally attributes failures, reporting a per-item outcome so one invalid
  proof does not affect the others. Each `BatchProofItem` carries its own config
  and members, so a batch may mix proofs from different rings, even rings of
  different sizes.
- **Plain signatures**: `sign` / `verify_signature` for non-anonymous signatures
  attributable to a specific member.

A [`Receipt`] convenience type bundles a proof with its alias and message for
the common single-context workflow.

## Implementations

There are two ring VRF implementations. Each is generic over the suite (the curve), and
each has one suite. A key, a proof or an alias of one is not valid in the other.

| | `ring::snark` | `ring::oom` |
|---|---|---|
| Generic type | `RingVrfVerifiable<S: SnarkSuite>` | `OomVrfVerifiable<S: OomSuite, MaxMembers>` |
| Suite | `ring::bandersnatch` | `ring::decaf448` |
| Type for the suite | `BandersnatchVrfVerifiable` | `Decaf448VrfVerifiable<MaxMembers>` |
| Membership proof | SNARK | One-out-of-many proof |
| Trusted setup | KZG (Zcash ceremony) | None |
| `Members` | Commitment of constant size | List of the keys, 56 bytes each |
| Validation time | About the same for each ring size | Grows with the number of members |
| Feature | Always on | `oom` |

### Bandersnatch

This implementation uses the Bandersnatch curve (BLS12-381 pairing)
via [`ark-vrf`](https://github.com/davxy/ark-vrf).

Ring capacity is configured via `RingDomainSize` (2^11, 2^12, or 2^16),
supporting up to 16127 members.

Ring proofs hedge the nonces of the prover key with system randomness, so two
proofs with no contexts on one message are not linkable. The caller does not
have to hedge the key. With the `prover` feature, plain signatures also hedge
their nonces. Verifier-only builds have no random source, so their plain
signatures are deterministic.

### Decaf448

This implementation uses the Decaf448 group via
[`vrf-ad-decaf448`](https://github.com/davxy/vrf-ad), which has no audit.
`Decaf448VrfVerifiable<MaxMembers>` accepts up to `MaxMembers` members, 1024 by
default.

Each validation decodes and reads all the keys. A proof has 1153 bytes plus 56
for each context for 16 members, and 1825 plus 56 for each context for 1024.
Each proof binds a random salt, so two proofs with no contexts on one message
are not linkable. The plain signatures are deterministic. The time of `create`
depends on the position of the prover in the ring.

## Features

| Feature | Description |
|---|---|
| `std` (default) | Enables `prover`, `secret-split`, std support, and parallel proving |
| `prover` | Proof generation (`open`, `create`, `create_multi_context`) |
| `secret-split` | Side-channel-resistant secret scalar multiplication (masks the secret before EC multiplication). The masks come from `getrandom`. Enabled by `std` and `no-std-prover` |
| `builder-params` | Includes precomputed ring builder params for building ring commitments |
| `no-std-prover` | Enables `prover` and `secret-split` in `no_std`, with zero-knowledge blinding intact. All randomness goes through `getrandom`; targets without an OS entropy source (e.g. wasm runtimes) must register a backend with `getrandom::register_custom_getrandom!`. A missing backend fails at link time |
| `oom` | Adds the `ring::oom` implementation and its suite `ring::decaf448` |
| `mock` | Exposes the `mock` module with a non-cryptographic `Mock` implementation for tests |

For verifier-only builds (e.g. on-chain), disable default features.

## License

GPL-3.0-or-later WITH Classpath-exception-2.0
