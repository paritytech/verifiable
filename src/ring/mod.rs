//! Ring VRF implementations of [`GenerateVerifiable`].
//!
//! Each implementation is generic over the suite (the curve), and has one suite:
//!
//! | Implementation | Membership proof | Suite |
//! |---|---|---|
//! | [`snark`] | SNARK with a KZG setup | [`bandersnatch`] |
//! | `oom` (feature `oom`) | One-out-of-many proof, no setup | `decaf448` |

use alloc::{vec, vec::Vec};

use super::*;

pub mod bandersnatch;
#[cfg(feature = "oom")]
pub mod decaf448;
#[cfg(feature = "oom")]
pub mod oom;
pub mod snark;

pub use crate::DecodeUnchecked;
// The paths and the name of the SNARK items before `snark` had its own module.
pub use snark::{SnarkSuite as RingSuiteExt, *};

/// Fixed-size byte array used to represent a serialized cryptographic object
/// (public key, proof, or signature).
pub trait FixedBytes:
	Clone
	+ Ord
	+ FullCodec
	+ DecodeWithMemTracking
	+ core::fmt::Debug
	+ TypeInfo
	+ MaxEncodedLen
	+ AsRef<[u8]>
	+ AsMut<[u8]>
{
	/// The zero (all-bytes-zero) value, used as an initial buffer for serialization.
	const ZERO: Self;
}
impl<const N: usize> FixedBytes for [u8; N] {
	const ZERO: Self = [0; N];
}

/// Suite of a ring VRF, for each kind of membership proof.
pub trait RingSuite {
	/// VRF input domain separator.
	///
	/// Used to construct the VRF input from context/message data.
	/// Each suite should use a unique domain separator to avoid cross-suite collisions.
	const VRF_INPUT_DOMAIN: &[u8];

	/// Byte array type for encoded public keys.
	type PublicKeyBytes: FixedBytes;
	/// Byte array type for plain VRF signatures.
	type SignatureBytes: FixedBytes;
}

/// Encoded size of a group element. A public key and a VRF output are one element each.
const fn element_len<S: RingSuite>() -> usize {
	size_of::<S::PublicKeyBytes>()
}

/// Encoded size of a scalar. A plain signature is an element and a scalar.
const fn scalar_len<S: RingSuite>() -> usize {
	size_of::<S::SignatureBytes>() - element_len::<S>()
}

/// Remove the number of outputs, one byte, and the outputs from the start of `bytes`. Gives the
/// encodings of the outputs.
fn take_outputs<'a, S: RingSuite>(bytes: &mut &'a [u8]) -> Option<impl Iterator<Item = &'a [u8]>> {
	let (outputs_count, rest) = bytes.split_first()?;
	let outputs_count = usize::from(*outputs_count);
	if outputs_count > MAX_CONTEXTS {
		return None;
	}
	let output_len = element_len::<S>();
	let (outputs, rest) = rest.split_at_checked(outputs_count * output_len)?;
	*bytes = rest;
	Some(outputs.chunks_exact(output_len))
}

/// Attribute a failed combined check to the responsible items.
///
/// The combined check is a single randomized linear combination and cannot say
/// which item broke it, so `entries` (known to fail as a batch) is bisected,
/// descending only into failing halves: `k` bad items among `n` cost
/// `O(k*log(n/k))` sub-batch checks instead of `n` individual verifications.
///
/// Gives the positions of these items in `entries`.
fn attribute_batch_failure<Entry>(
	entries: &[Entry],
	verify_batch: impl Fn(&[Entry]) -> bool,
) -> Vec<usize> {
	let mut invalid = vec![];
	// Work list of sub-batches known to fail as a batch.
	let mut failing = vec![(0, entries)];
	while let Some((start, entries)) = failing.pop() {
		if entries.len() == 1 {
			invalid.push(start);
			continue;
		}
		let (left, right) = entries.split_at(entries.len() / 2);
		let left_ok = verify_batch(left);
		if !left_ok {
			failing.push((start, left));
		}
		// A batch of valid proofs always passes (completeness is deterministic),
		// so a failing set with a passing left half pins the failure on the
		// right half: checking it would be redundant.
		if left_ok || !verify_batch(right) {
			failing.push((start + left.len(), right));
		}
	}
	invalid
}
