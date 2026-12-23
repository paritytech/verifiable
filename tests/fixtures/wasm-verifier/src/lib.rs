//! Fixture for `tests/no_std_verifier.rs`: a genuine `no_std` wasm module with the verifier-only
//! build of the crate. Each export runs one operation on the values in `tests/vectors` and returns
//! true if the result is correct.
//!
//! The keys, contexts, message and alias must match `tests/vectors.rs` and `tests/oom_vectors.rs`.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;

use parity_scale_codec::Decode;
use verifiable::{
	ring::{
		bandersnatch::{BandersnatchSha512Ell2, BandersnatchVrfVerifiable as Verifiable},
		decaf448::Decaf448VrfVerifiable,
		ring_verifier_builder_params, RingDomainSize, StaticChunk,
	},
	Alias, BatchProofItem, Error, GenerateVerifiable,
};

#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

type Members = <Verifiable as GenerateVerifiable>::Members;
type Member = <Verifiable as GenerateVerifiable>::Member;
type Proof = <Verifiable as GenerateVerifiable>::Proof;

const DOMAIN: RingDomainSize = RingDomainSize::Domain11;
const CONTEXTS: [&[u8]; 3] = [b"context a", b"context b", b"context c"];
const MESSAGE: &[u8] = b"message";
/// The alias of the first member in the first context.
const ALIAS: Alias = [
	0x27, 0x5a, 0x26, 0x26, 0x9d, 0x1f, 0x61, 0xf4, 0x7e, 0x04, 0x91, 0x16, 0xcc, 0x36, 0xa2, 0x9e,
	0x6a, 0x9b, 0xc5, 0xbd, 0x1c, 0xb6, 0x97, 0x4b, 0xbf, 0xa7, 0xc6, 0x73, 0x43, 0x35, 0xca, 0xbb,
];

const MEMBERS: &[u8] = include_bytes!("../../../vectors/members.bin");
const SIGNATURE: &[u8; 64] = include_bytes!("../../../vectors/signature.bin");
const PROOF: &[u8] = include_bytes!("../../../vectors/proof.bin");
const MULTI_CONTEXT_PROOF: &[u8] = include_bytes!("../../../vectors/multi-context-proof.bin");

fn members() -> Members {
	Members::decode(&mut &MEMBERS[..]).unwrap()
}

fn proof(bytes: &[u8]) -> Proof {
	bytes.to_vec().try_into().unwrap()
}

fn member_keys() -> [Member; 3] {
	[0, 1, 2].map(|seed| Verifiable::member_from_secret(&Verifiable::new_secret([seed; 32])))
}

#[no_mangle]
pub extern "C" fn validates_proof() -> bool {
	let validate =
		|message| Verifiable::validate(DOMAIN, &proof(PROOF), &members(), CONTEXTS[0], message);
	validate(MESSAGE) == Ok(ALIAS) && validate(b"other") == Err(Error::VerificationFailed)
}

#[no_mangle]
pub extern "C" fn validates_multi_context_proof() -> bool {
	let secret = Verifiable::new_secret([0; 32]);
	let aliases = Verifiable::validate_multi_context(
		DOMAIN,
		&proof(MULTI_CONTEXT_PROOF),
		&members(),
		&CONTEXTS,
		MESSAGE,
	)
	.unwrap();
	let expected = CONTEXTS.map(|context| Verifiable::alias_in_context(&secret, context).unwrap());
	aliases[..] == expected && expected[0] == ALIAS
}

#[no_mangle]
pub extern "C" fn validates_batch() -> bool {
	let valid = BatchProofItem {
		proof: proof(PROOF),
		config: DOMAIN,
		members: members(),
		context: CONTEXTS[0].to_vec(),
		message: MESSAGE.to_vec(),
	};
	let mut invalid = valid.clone();
	invalid.message = b"other".to_vec();

	Verifiable::batch_validate(&[valid.clone(), valid.clone()]) == Ok([ALIAS; 2].to_vec())
		&& Verifiable::batch_validate_per_item(&[valid, invalid])
			== [Ok(ALIAS), Err(Error::VerificationFailed)]
}

#[no_mangle]
pub extern "C" fn verifies_signature() -> bool {
	let member = &member_keys()[0];
	Verifiable::verify_signature(SIGNATURE, MESSAGE, member)
		&& !Verifiable::verify_signature(SIGNATURE, b"other", member)
}

#[no_mangle]
pub extern "C" fn builds_ring() -> bool {
	let builder_params = ring_verifier_builder_params::<BandersnatchSha512Ell2>(DOMAIN);
	let lookup = |range: core::ops::Range<usize>| {
		let points = builder_params.0.get(range).ok_or(())?;
		Ok(points.iter().copied().map(StaticChunk).collect::<Vec<_>>())
	};
	let mut intermediate = Verifiable::start_members(DOMAIN);
	Verifiable::push_members(&mut intermediate, member_keys().into_iter(), lookup).unwrap();
	Verifiable::finish_members(intermediate) == members()
}

/// The Decaf448 backend has another field implementation on 32-bit targets.
#[no_mangle]
pub extern "C" fn validates_oom_proofs() -> bool {
	let members =
		Decode::decode(&mut &include_bytes!("../../../vectors/oom/members.bin")[..]).unwrap();
	let aliases = include_bytes!("../../../vectors/oom/aliases.bin");
	let validate = |proof: &[u8], contexts: &[&[u8]], message| {
		let proof = proof.to_vec().try_into().unwrap();
		<Decaf448VrfVerifiable>::validate_multi_context((), &proof, &members, contexts, message)
			.map(|aliases| aliases.concat())
	};
	let proof = include_bytes!("../../../vectors/oom/proof.bin");
	let multi_context_proof = include_bytes!("../../../vectors/oom/multi-context-proof.bin");
	validate(proof, &CONTEXTS[..1], MESSAGE) == Ok(aliases[..32].to_vec())
		&& validate(multi_context_proof, &CONTEXTS, MESSAGE) == Ok(aliases.to_vec())
		&& validate(proof, &CONTEXTS[..1], b"other") == Err(Error::VerificationFailed)
}

#[no_mangle]
pub extern "C" fn verifies_oom_signature() -> bool {
	let secret = <Decaf448VrfVerifiable>::new_secret([0; 32]);
	let member = <Decaf448VrfVerifiable>::member_from_secret(&secret);
	let signature = include_bytes!("../../../vectors/oom/signature.bin");
	<Decaf448VrfVerifiable>::verify_signature(signature, MESSAGE, &member)
		&& !<Decaf448VrfVerifiable>::verify_signature(signature, b"other", &member)
}

#[panic_handler]
fn on_panic(_info: &core::panic::PanicInfo) -> ! {
	core::arch::wasm32::unreachable()
}
