//! Behavior of the Decaf448 backend that `implementations_agree.rs` does not cover.

use bounded_collections::ConstU32;
use parity_scale_codec::{Decode, Encode, MaxEncodedLen};
use verifiable::{
	BatchProofItem, BatchProofItemFor, Error, GenerateVerifiable, MAX_CONTEXTS,
	ring::decaf448::Decaf448VrfVerifiable,
};

const CAPACITY: usize = 16;

type Verifiable = Decaf448VrfVerifiable<ConstU32<{ CAPACITY as u32 }>>;
type Commitment = <Verifiable as GenerateVerifiable>::Commitment;
type MemberKey = <Verifiable as GenerateVerifiable>::Member;
type Members = <Verifiable as GenerateVerifiable>::Members;
type Proof = <Verifiable as GenerateVerifiable>::Proof;
type Secret = <Verifiable as GenerateVerifiable>::Secret;

const CONTEXT: &[u8] = b"context";
const MESSAGE: &[u8] = b"message";
const ELEMENT_LEN: usize = 56;
const SALT_LEN: usize = 32;

/// The encoding of the identity, which is not a public key.
const IDENTITY: MemberKey = [0; ELEMENT_LEN];
/// Not the encoding of an element: the value is larger than the field modulus.
const NOT_AN_ELEMENT: MemberKey = [0xff; ELEMENT_LEN];

fn secret(seed: u8) -> Secret {
	Verifiable::new_secret([seed; 32])
}

fn key(seed: u8) -> MemberKey {
	Verifiable::member_from_secret(&secret(seed))
}

fn keys(count: usize) -> Vec<MemberKey> {
	(0..count).map(|seed| key(seed as u8)).collect()
}

fn members(keys: &[MemberKey]) -> Members {
	let mut intermediate = Verifiable::start_members(());
	Verifiable::push_members(&mut intermediate, keys.iter().copied(), |_| Ok(vec![])).unwrap();
	Verifiable::finish_members(intermediate)
}

fn create(keys: &[MemberKey], seed: u8, contexts: &[&[u8]]) -> Proof {
	let commitment = Verifiable::open((), &key(seed), keys.iter().copied()).unwrap();
	let created =
		Verifiable::create_multi_context(commitment, &secret(seed), contexts, MESSAGE).unwrap();
	created.0
}

// The number of keys gives the length of the proof, and it changes at each power of 4. An error
// there gives members that cannot make a proof, or proofs that do not fit the bound of the type.
#[test]
fn each_member_of_each_ring_size_can_prove() {
	let contexts: Vec<Vec<u8>> = (0..MAX_CONTEXTS).map(|index| vec![index as u8]).collect();
	let contexts: Vec<&[u8]> = contexts.iter().map(Vec::as_slice).collect();
	for (size, contexts_count) in [(1, 0), (4, 1), (5, 2), (CAPACITY, MAX_CONTEXTS)] {
		let keys = keys(size);
		let ring = members(&keys);
		let contexts = &contexts[..contexts_count];
		for seed in 0..size as u8 {
			let proof = create(&keys, seed, contexts);
			let aliases =
				Verifiable::validate_multi_context((), &proof, &ring, contexts, MESSAGE).unwrap();
			let expected = contexts
				.iter()
				.map(|context| Verifiable::alias_in_context(&secret(seed), context).unwrap());
			assert!(aliases.iter().copied().eq(expected));
			if size == CAPACITY {
				assert_eq!(proof.len(), Proof::bound(), "the bound is not tight");
			}
		}
	}
}

// An alias links the proofs in one context, but a proof with no context has no alias. The proofs
// of the backend are deterministic, so without the salt all these proofs of a member are equal.
#[test]
fn proofs_without_context_are_not_linkable() {
	let keys = keys(3);
	let [first, second] = [(); 2].map(|_| create(&keys, 0, &[]));
	assert_ne!(first[..SALT_LEN], second[..SALT_LEN]);
	let elements = |proof: &Proof| {
		let (elements, _) = proof[SALT_LEN + 1..].as_chunks::<ELEMENT_LEN>();
		elements.to_vec()
	};
	let second = elements(&second);
	for element in elements(&first) {
		// With no context, one element of each proof is the identity, for every member.
		assert!(element == IDENTITY || !second.contains(&element));
	}
}

// A proof that stays valid after a change has two encodings. A chain that uses the hash of a
// proof to reject a second use would accept it again.
#[test]
fn changed_proof_is_rejected() {
	let keys = keys(3);
	let ring = members(&keys);
	let proof = create(&keys, 1, &[CONTEXT]);
	let validate = |bytes: Vec<u8>| {
		Verifiable::validate((), &bytes.try_into().unwrap(), &ring, CONTEXT, MESSAGE)
	};
	assert!(validate(proof.to_vec()).is_ok());

	for position in 0..proof.len() {
		for bit in [0, 7] {
			let mut changed = proof.to_vec();
			changed[position] ^= 1 << bit;
			assert!(validate(changed).is_err(), "bit {bit} of byte {position}");
		}
	}
	for length in 0..proof.len() {
		assert_eq!(
			validate(proof[..length].to_vec()),
			Err(Error::DecodeError),
			"length {length}"
		);
	}
	let mut extended = proof.to_vec();
	extended.push(0);
	assert_eq!(validate(extended), Err(Error::DecodeError));
}

// A small ring leaves space in the proof type for more outputs than `MAX_CONTEXTS`. The limit is a
// part of the encoding, so the decoder must reject them before it does the work for each output.
#[test]
fn proof_with_too_many_outputs_is_rejected() {
	let keys = keys(1);
	let mut bytes = create(&keys, 0, &[CONTEXT; MAX_CONTEXTS]).to_vec();
	let outputs_start = SALT_LEN + 1;
	let output = bytes[outputs_start..][..ELEMENT_LEN].to_vec();
	bytes[SALT_LEN] += 1;
	bytes.splice(outputs_start..outputs_start, output);
	let contexts = [CONTEXT; MAX_CONTEXTS + 1];
	let proof = bytes.try_into().unwrap();
	let result =
		Verifiable::validate_multi_context((), &proof, &members(&keys), &contexts, MESSAGE);
	assert_eq!(result, Err(Error::DecodeError));
}

// A key that no member can use, or bytes that are not a key, make each later validation fail.
// So `push_members` and `open` must find them, and the set must not change.
#[test]
fn invalid_key_is_rejected() {
	for invalid in [IDENTITY, NOT_AN_ELEMENT] {
		assert!(!Verifiable::is_member_valid(&invalid));
		let ring = [key(0), invalid];

		let mut intermediate = Verifiable::start_members(());
		let result = Verifiable::push_members(&mut intermediate, ring.into_iter(), |_| Ok(vec![]));
		assert_eq!(result, Err(Error::InvalidMember));
		assert_eq!(intermediate, Verifiable::start_members(()));

		let result = Verifiable::open((), &key(0), ring.into_iter());
		assert_eq!(result, Err(Error::InvalidMember));
	}
}

// `Members` and the commitment can come from another node. The decoder does not check the keys, so
// `validate` and `create` must return an error for them and not panic.
#[test]
fn decoded_ring_with_invalid_key_is_an_error() {
	let proof = create(&[key(0)], 0, &[CONTEXT]);
	for invalid in [IDENTITY, NOT_AN_ELEMENT] {
		let keys = vec![key(0), invalid];
		let ring = Members::decode(&mut &keys.encode()[..]).unwrap();
		let result = Verifiable::validate((), &proof, &ring, CONTEXT, MESSAGE);
		assert_eq!(result, Err(Error::DecodeError));
		let commitment = Commitment {
			member: key(0),
			members: ring,
		};
		let result = Verifiable::create(commitment, &secret(0), CONTEXT, MESSAGE);
		assert_eq!(result, Err(Error::DecodeError));
	}

	let too_many = vec![key(0); CAPACITY + 1];
	assert!(Members::decode(&mut &too_many.encode()[..]).is_err());
	assert_eq!(
		members(&keys(CAPACITY)).encoded_size(),
		Members::max_encoded_len()
	);
}

// The signer does not trust the device that calls `open`. A wrong commitment must give an error
// and not a proof.
#[test]
fn create_rejects_commitment_of_another_member() {
	let ring = members(&keys(3));
	let create = |member, members| {
		Verifiable::create(Commitment { member, members }, &secret(0), CONTEXT, MESSAGE)
	};
	assert!(create(key(0), ring.clone()).is_ok());
	assert_eq!(create(key(1), ring), Err(Error::NotInRing));
	assert_eq!(
		create(key(0), members(&[key(1), key(2)])),
		Err(Error::NotInRing)
	);
	assert_eq!(create(key(0), members(&[])), Err(Error::VerificationFailed));
}

fn batch_item(ring: &[MemberKey], seed: u8, contexts: &[&[u8]]) -> BatchProofItemFor<Verifiable> {
	BatchProofItem {
		proof: create(ring, seed, contexts),
		config: (),
		members: members(ring),
		context: CONTEXT.to_vec(),
		message: MESSAGE.to_vec(),
	}
}

// The batch does one check for all the proofs. An error of the caller that submits a bad proof
// must not change the result of the others, at each position and for each kind of error.
#[test]
fn batch_agrees_with_single_validation() {
	let keys = keys(6);
	let (first_ring, second_ring) = (&keys[..3], &keys[1..]);
	let valid = [
		batch_item(first_ring, 0, &[CONTEXT]),
		batch_item(second_ring, 1, &[CONTEXT]),
		batch_item(first_ring, 2, &[CONTEXT]),
		batch_item(second_ring, 5, &[CONTEXT]),
		batch_item(second_ring, 1, &[CONTEXT]),
	];
	let single = |items: &[BatchProofItemFor<Verifiable>]| -> Vec<_> {
		items
			.iter()
			.map(|item| {
				Verifiable::validate((), &item.proof, &item.members, &item.context, &item.message)
			})
			.collect()
	};
	let aliases = Verifiable::batch_validate(&valid).unwrap();
	assert_eq!(
		single(&valid),
		aliases.iter().copied().map(Ok).collect::<Vec<_>>()
	);
	assert_eq!(Verifiable::batch_validate_per_item(&valid), single(&valid));

	let changes: [fn(&mut BatchProofItemFor<Verifiable>); 5] = [
		|item| item.message.push(0),
		|item| item.context.push(0),
		|item| item.members = members(&[key(9)]),
		|item| item.members = members(&[]),
		|item| item.proof = item.proof[1..].to_vec().try_into().unwrap(),
	];
	for change in changes {
		for bad_positions in [&[0][..], &[2], &[4], &[1, 3], &[0, 1, 2, 3, 4]] {
			let mut items = valid.clone();
			for position in bad_positions {
				change(&mut items[*position]);
			}
			let results = Verifiable::batch_validate_per_item(&items);
			assert_eq!(results, single(&items));
			for (position, result) in results.iter().enumerate() {
				assert_eq!(result.is_err(), bad_positions.contains(&position));
			}
			assert!(Verifiable::batch_validate(&items).is_err());
		}
	}

	// An item that does not decode is not in the combined check, so the positions in the check
	// and in the batch are different.
	let [change_message, .., cut_proof] = changes;
	let mut items = valid.clone();
	cut_proof(&mut items[0]);
	change_message(&mut items[2]);
	assert_eq!(Verifiable::batch_validate_per_item(&items), single(&items));

	let several_contexts = batch_item(first_ring, 0, &[CONTEXT, b"other"]);
	let items = [valid[0].clone(), several_contexts];
	assert_eq!(
		Verifiable::batch_validate_per_item(&items),
		[Ok(aliases[0]), Err(Error::Unsupported)]
	);
	assert_eq!(Verifiable::batch_validate(&items), Err(Error::Unsupported));
	assert_eq!(Verifiable::batch_validate(&[]), Ok(vec![]));
	assert_eq!(Verifiable::batch_validate_per_item(&[]), []);
}

// A signature names its signer, so it must hold only for that key and that message.
#[test]
fn signature_binds_key_and_message() {
	let signature = Verifiable::sign(&secret(0), MESSAGE).unwrap();
	assert!(Verifiable::verify_signature(&signature, MESSAGE, &key(0)));
	assert!(!Verifiable::verify_signature(&signature, b"other", &key(0)));
	assert!(!Verifiable::verify_signature(&signature, MESSAGE, &key(1)));
	assert!(!Verifiable::verify_signature(
		&signature, MESSAGE, &IDENTITY
	));
	assert!(!Verifiable::verify_signature(
		&signature,
		MESSAGE,
		&NOT_AN_ELEMENT
	));
	for position in 0..signature.len() {
		let mut changed = signature;
		changed[position] ^= 1;
		assert!(!Verifiable::verify_signature(&changed, MESSAGE, &key(0)));
	}
}
