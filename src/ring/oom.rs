//! Ring VRF with the one-out-of-many membership proof of [`vrf_ad`], generic over the suite.
//!
//! It needs no trusted setup and no pairing, but the verifier reads each key of the ring. So
//! [`GenerateVerifiable::Members`] is the list of the keys and not a commitment of constant size,
//! and the time and the memory of a validation grow with the number of members.
//!
//! - The order of the keys is a part of the ring: `push_members` and `open` must get the same
//!   order.
//! - Decoded `Members` can hold bytes that are not a key. Validation against them fails with
//!   [`Error::DecodeError`].
//! - If you do not trust the source of a [`ProverState`], compare its `members` with the
//!   `Members` of the verifier before you call `create`.
//! - The time of `create` depends on the position of the key of the prover in the ring. Do not
//!   let an observer measure it.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::{marker::PhantomData, ops::Range};

pub use vrf_ad;

use bounded_collections::{BoundedVec, Get};
use parity_scale_codec::{Decode, Encode};
use vrf_ad::{Input, IoPair, Output, PublicKey, SecretKey, oom, pedersen, ring, thin};

use super::{
	FixedBytes, RingSuite, attribute_batch_failure, element_len, scalar_len, take_outputs,
};
use crate::*;

const SALT_LEN: usize = 32;

type RingProof<S> = ring::Proof<S, oom::Proof<S>>;
type BatchItem<'a, S> = ring::BatchItem<'a, S, oom::Proof<S>>;

/// [`RingSuite`] with the one-out-of-many membership proof of [`vrf_ad`].
pub trait OomSuite: vrf_ad::Suite + RingSuite {}

impl<S: vrf_ad::Suite + RingSuite> OomSuite for S {}

impl<T: FixedBytes, Bound: Get<u32>> DecodeUnchecked for BoundedVec<T, Bound> {}

/// State produced by [`GenerateVerifiable::open`] and consumed by [`GenerateVerifiable::create`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct ProverState<Key, Members> {
	/// Key of the prover.
	pub member: Key,
	/// All the keys of the ring.
	pub members: Members,
}

/// Maximum length of an encoded proof for a ring of at most `MaxMembers` keys.
pub struct MaxProofLen<S, MaxMembers>(PhantomData<(S, MaxMembers)>);

impl<S: OomSuite, MaxMembers: Get<u32>> Get<u32> for MaxProofLen<S, MaxMembers> {
	fn get() -> u32 {
		let outputs_len = MAX_CONTEXTS * element_len::<S>();
		(SALT_LEN + 1 + outputs_len + ring_proof_len::<S>(MaxMembers::get())) as u32
	}
}

/// Encoded length of the proof of [`vrf_ad`]. It depends on the number of base 4 digits of the last
/// position in the ring.
fn ring_proof_len<S: OomSuite>(ring_size: u32) -> usize {
	let last_position = ring_size.saturating_sub(1);
	let digits = last_position.checked_ilog(4).map_or(1, |log| log + 1) as usize;
	pedersen::Proof::<S>::encoded_len()
		+ (4 + digits) * element_len::<S>()
		+ (3 + 3 * digits) * scalar_len::<S>()
}

/// Ring proof with its outputs, one for each context.
///
/// The encoding is `salt || number of outputs || outputs || proof`.
///
/// The proofs of [`vrf_ad`] are deterministic. Two proofs with no contexts on one message would be
/// equal and thus linkable, so each proof binds a random salt.
struct RingSignature<S: OomSuite> {
	salt: [u8; SALT_LEN],
	outputs: ContextVec<Output<S>>,
	proof: RingProof<S>,
}

impl<S: OomSuite> RingSignature<S> {
	#[cfg(feature = "prover")]
	fn encode(&self) -> Vec<u8> {
		let mut bytes = self.salt.to_vec();
		bytes.push(self.outputs.len() as u8);
		for output in &self.outputs {
			bytes.extend_from_slice(output.to_bytes().as_ref());
		}
		let proof_start = bytes.len();
		bytes.resize(proof_start + self.proof.encoded_len(), 0);
		self.proof
			.encode(&mut bytes[proof_start..])
			.expect("the slice has the length of the encoding");
		bytes
	}

	fn decode(bytes: &[u8]) -> Result<Self, Error> {
		let parts = || {
			let (salt, mut rest) = bytes.split_first_chunk()?;
			let outputs = take_outputs::<S>(&mut rest)?
				.map(|output| Output::from_bytes(&to_repr(output)).ok())
				.collect::<Option<_>>()?;
			Some(Self {
				salt: *salt,
				outputs,
				proof: RingProof::decode(rest).ok()?,
			})
		};
		parts().ok_or(Error::DecodeError)
	}

	fn aliases(&self) -> AliasVec {
		self.outputs.iter().map(Output::hash).collect()
	}

	fn io_pairs(&self, contexts: &[&[u8]]) -> Result<ContextVec<IoPair<S>>, Error> {
		if contexts.len() != self.outputs.len() {
			return Err(Error::ContextCountMismatch);
		}
		let inputs = contexts.iter().map(|context| vrf_input(context));
		Ok(inputs
			.zip(&self.outputs)
			.map(|(input, output)| IoPair {
				input,
				output: *output,
			})
			.collect())
	}
}

fn to_repr<Repr: Default + AsMut<[u8]>>(bytes: &[u8]) -> Repr {
	let mut repr = Repr::default();
	repr.as_mut().copy_from_slice(bytes);
	repr
}

fn decode_member<S: OomSuite>(member: &S::PublicKeyBytes) -> Option<PublicKey<S>> {
	PublicKey::from_bytes(&to_repr(member.as_ref())).ok()
}

fn vrf_input<S: OomSuite>(context: &[u8]) -> Input<S> {
	Input::new(&[S::VRF_INPUT_DOMAIN, context].concat())
		.expect("no known context hashes to the identity")
}

fn additional_data(salt: &[u8; SALT_LEN], message: &[u8]) -> Vec<u8> {
	[salt, message].concat()
}

fn build_ring<S: OomSuite>(members: &[S::PublicKeyBytes]) -> Result<oom::Ring<S>, Error> {
	let keys = members
		.iter()
		.map(decode_member::<S>)
		.collect::<Option<Vec<_>>>()
		.ok_or(Error::DecodeError)?;
	// The only error is an empty ring, and no proof is valid for it.
	oom::Ring::new(&keys).map_err(|_| Error::VerificationFailed)
}

/// The rings of a batch, each built one time.
type BatchRings<'a, S> =
	BTreeMap<&'a [<S as RingSuite>::PublicKeyBytes], Result<oom::Ring<S>, Error>>;

fn batch_rings<S: OomSuite, MaxMembers: Get<u32> + 'static>(
	proofs: &[BatchProofItemFor<OomVrfVerifiable<S, MaxMembers>>],
) -> BatchRings<'_, S> {
	let mut rings = BatchRings::<S>::new();
	for item in proofs {
		rings
			.entry(&item.members)
			.or_insert_with(|| build_ring::<S>(&item.members));
	}
	rings
}

fn prepare_batch_item<'a, S: OomSuite, MaxMembers: Get<u32> + 'static>(
	item: &BatchProofItemFor<OomVrfVerifiable<S, MaxMembers>>,
	rings: &'a BatchRings<'_, S>,
) -> Result<(Alias, BatchItem<'a, S>), Error> {
	let signature = RingSignature::<S>::decode(&item.proof)?;
	let [output] = signature.outputs[..] else {
		return Err(Error::Unsupported);
	};
	let ring = rings[item.members.as_slice()]
		.as_ref()
		.map_err(|error| *error)?;
	let prepared = BatchItem::new(
		signature.io_pairs(&[&item.context])?,
		additional_data(&signature.salt, &item.message),
		&signature.proof,
		ring,
	);
	Ok((output.hash(), prepared))
}

/// Ring VRF implementation of [`GenerateVerifiable`] with the one-out-of-many membership proof,
/// for rings of at most `MaxMembers` keys.
///
/// Plain signatures are deterministic.
pub struct OomVrfVerifiable<S, MaxMembers>(PhantomData<(S, MaxMembers)>);

impl<S: OomSuite, MaxMembers: Get<u32> + 'static> GenerateVerifiable
	for OomVrfVerifiable<S, MaxMembers>
{
	type Members = BoundedVec<S::PublicKeyBytes, MaxMembers>;
	type Intermediate = BoundedVec<S::PublicKeyBytes, MaxMembers>;
	type Member = S::PublicKeyBytes;
	type Secret = SecretKey<S>;
	type Commitment = ProverState<Self::Member, Self::Members>;
	type Proof = BoundedVec<u8, MaxProofLen<S, MaxMembers>>;
	type StaticChunk = ();
	type Signature = S::SignatureBytes;
	type Config = ();

	fn start_members(_config: Self::Config) -> Self::Intermediate {
		BoundedVec::new()
	}

	fn push_members(
		intermediate: &mut Self::Intermediate,
		members: impl Iterator<Item = Self::Member>,
		_lookup: impl Fn(Range<usize>) -> Result<Vec<Self::StaticChunk>, ()>,
	) -> Result<(), Error> {
		let members = members.collect::<Vec<_>>();
		if !members.iter().all(Self::is_member_valid) {
			return Err(Error::InvalidMember);
		}
		intermediate
			.try_extend(members.into_iter())
			.map_err(|_| Error::SetFull)
	}

	fn finish_members(intermediate: Self::Intermediate) -> Self::Members {
		intermediate
	}

	fn new_secret(entropy: Entropy) -> Self::Secret {
		SecretKey::from_seed(entropy)
	}

	fn member_from_secret(secret: &Self::Secret) -> Self::Member {
		let mut member = S::PublicKeyBytes::ZERO;
		member
			.as_mut()
			.copy_from_slice(secret.public_key().to_bytes().as_ref());
		member
	}

	#[cfg(feature = "prover")]
	fn open(
		_config: Self::Config,
		member: &Self::Member,
		members: impl Iterator<Item = Self::Member>,
	) -> Result<Self::Commitment, Error> {
		let members = members.collect::<Vec<_>>();
		if !members.iter().all(Self::is_member_valid) {
			return Err(Error::InvalidMember);
		}
		if !members.contains(member) {
			return Err(Error::NotInRing);
		}
		Ok(ProverState {
			member: member.clone(),
			members: members.try_into().map_err(|_| Error::SetFull)?,
		})
	}

	#[cfg(feature = "prover")]
	fn create_multi_context(
		commitment: Self::Commitment,
		secret: &Self::Secret,
		contexts: &[&[u8]],
		message: &[u8],
	) -> Result<(Self::Proof, AliasVec), Error> {
		if contexts.len() > MAX_CONTEXTS {
			return Err(Error::TooManyContexts);
		}
		if commitment.member != Self::member_from_secret(secret) {
			return Err(Error::NotInRing);
		}
		let ring = build_ring::<S>(&commitment.members)?;
		let mut salt = [0; SALT_LEN];
		getrandom::getrandom(&mut salt).expect("the system has a source of randomness");

		let io_pairs = contexts
			.iter()
			.map(|context| secret.io_pair(vrf_input(context)))
			.collect::<ContextVec<_>>();
		let proof = RingProof::prove(&io_pairs, additional_data(&salt, message), secret, &ring)
			.map_err(|_| Error::NotInRing)?;
		let signature = RingSignature {
			salt,
			outputs: io_pairs.iter().map(|pair| pair.output).collect(),
			proof,
		};
		let bytes = signature
			.encode()
			.try_into()
			.expect("the bound is the length for the largest ring and the most contexts");
		Ok((bytes, signature.aliases()))
	}

	fn validate_multi_context(
		_config: Self::Config,
		proof: &Self::Proof,
		members: &Self::Members,
		contexts: &[&[u8]],
		message: &[u8],
	) -> Result<AliasVec, Error> {
		let signature = RingSignature::<S>::decode(proof)?;
		let io_pairs = signature.io_pairs(contexts)?;
		let ring = build_ring::<S>(members)?;
		signature
			.proof
			.verify(io_pairs, additional_data(&signature.salt, message), &ring)
			.map_err(|_| Error::VerificationFailed)?;
		Ok(signature.aliases())
	}

	fn batch_validate(proofs: &[BatchProofItemFor<Self>]) -> Result<Vec<Alias>, Error> {
		let rings = batch_rings(proofs);
		let prepared = proofs
			.iter()
			.map(|item| prepare_batch_item(item, &rings))
			.collect::<Result<Vec<_>, _>>()?;
		let (aliases, items): (Vec<_>, Vec<_>) = prepared.into_iter().unzip();
		ring::verify_batch(&items).map_err(|_| Error::VerificationFailed)?;
		Ok(aliases)
	}

	fn batch_validate_per_item(proofs: &[BatchProofItemFor<Self>]) -> Vec<Result<Alias, Error>> {
		let rings = batch_rings(proofs);
		let mut indices = vec![];
		let mut items = vec![];
		let mut results = proofs
			.iter()
			.enumerate()
			.map(|(index, item)| {
				let (alias, prepared) = prepare_batch_item(item, &rings)?;
				indices.push(index);
				items.push(prepared);
				Ok(alias)
			})
			.collect::<Vec<_>>();
		let verify_batch = |items: &[BatchItem<'_, S>]| ring::verify_batch(items).is_ok();
		if !verify_batch(&items) {
			for position in attribute_batch_failure(&items, verify_batch) {
				results[indices[position]] = Err(Error::VerificationFailed);
			}
		}
		results
	}

	fn alias_in_context(secret: &Self::Secret, context: &[u8]) -> Result<Alias, Error> {
		Ok(secret.output(vrf_input(context)).hash())
	}

	fn is_member_valid(member: &Self::Member) -> bool {
		decode_member::<S>(member).is_some()
	}

	fn sign(secret: &Self::Secret, message: &[u8]) -> Result<Self::Signature, Error> {
		let mut signature = S::SignatureBytes::ZERO;
		thin::Proof::prove([], message, secret)
			.encode(signature.as_mut())
			.map_err(|_| Error::DecodeError)?;
		Ok(signature)
	}

	fn verify_signature(
		signature: &Self::Signature,
		message: &[u8],
		member: &Self::Member,
	) -> bool {
		let Ok(proof) = thin::Proof::<S>::decode(signature.as_ref()) else {
			return false;
		};
		let Some(public) = decode_member::<S>(member) else {
			return false;
		};
		proof.verify([], message, &public).is_ok()
	}
}
