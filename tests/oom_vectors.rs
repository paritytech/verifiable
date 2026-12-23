//! Fixed encodings of the Decaf448 backend. See `vectors.rs` for the reason of these tests. They
//! also run without `prover`, the configuration of a runtime.
#![cfg(feature = "oom")]

use parity_scale_codec::Decode;
use verifiable::{Error, GenerateVerifiable, ring::decaf448::Decaf448VrfVerifiable};

type Verifiable = Decaf448VrfVerifiable;
type Members = <Verifiable as GenerateVerifiable>::Members;
type Secret = <Verifiable as GenerateVerifiable>::Secret;

const CONTEXTS: [&[u8]; 3] = [b"context a", b"context b", b"context c"];
const MESSAGE: &[u8] = b"message";

const MEMBERS: &[u8] = include_bytes!("vectors/oom/members.bin");
const ALIASES: &[u8; 96] = include_bytes!("vectors/oom/aliases.bin");
const SIGNATURE: &[u8; 112] = include_bytes!("vectors/oom/signature.bin");
const PROOF: &[u8] = include_bytes!("vectors/oom/proof.bin");
const MULTI_CONTEXT_PROOF: &[u8] = include_bytes!("vectors/oom/multi-context-proof.bin");

fn secrets() -> [Secret; 3] {
	[0, 1, 2].map(|seed| Verifiable::new_secret([seed; 32]))
}

fn stored_members() -> Members {
	Members::decode(&mut &MEMBERS[..]).unwrap()
}

fn build_members() -> Members {
	let keys = secrets().map(|secret| Verifiable::member_from_secret(&secret));
	let mut intermediate = Verifiable::start_members(());
	Verifiable::push_members(&mut intermediate, keys.into_iter(), |_| Ok(vec![])).unwrap();
	Verifiable::finish_members(intermediate)
}

fn validate(proof: &[u8], contexts: &[&[u8]], message: &[u8]) -> Result<Vec<u8>, Error> {
	let proof = proof.to_vec().try_into().unwrap();
	Verifiable::validate_multi_context((), &proof, &stored_members(), contexts, message)
		.map(|aliases| aliases.concat())
}

#[test]
fn members_are_stable() {
	assert_eq!(build_members(), stored_members());
}

#[test]
fn aliases_are_stable() {
	let secret = &secrets()[0];
	let aliases = CONTEXTS.map(|context| Verifiable::alias_in_context(secret, context).unwrap());
	assert_eq!(aliases.concat(), ALIASES);
}

#[test]
fn stored_signature_verifies() {
	let member = Verifiable::member_from_secret(&secrets()[0]);
	assert!(Verifiable::verify_signature(SIGNATURE, MESSAGE, &member));
	assert!(!Verifiable::verify_signature(SIGNATURE, b"other", &member));
}

#[test]
fn stored_proofs_validate() {
	for (proof, contexts) in [(PROOF, &CONTEXTS[..1]), (MULTI_CONTEXT_PROOF, &CONTEXTS)] {
		let aliases = &ALIASES[..32 * contexts.len()];
		assert_eq!(validate(proof, contexts, MESSAGE).unwrap(), aliases);
		assert_eq!(
			validate(proof, contexts, b"other"),
			Err(Error::VerificationFailed)
		);
	}
}

// Run only after an intended change of the encodings. Chains and wallets with the old
// encodings do not work with the new ones.
#[cfg(feature = "prover")]
#[test]
#[ignore = "vector generator"]
fn generate_vectors() {
	use parity_scale_codec::Encode;

	let write = |name: &str, bytes: &[u8]| {
		let path = format!("{}/tests/vectors/oom/{name}", env!("CARGO_MANIFEST_DIR"));
		std::fs::write(path, bytes).unwrap();
	};
	let secret = &secrets()[0];
	let member = Verifiable::member_from_secret(secret);
	let create = |contexts: &[&[u8]]| {
		let commitment = Verifiable::open((), &member, build_members().into_iter()).unwrap();
		Verifiable::create_multi_context(commitment, secret, contexts, MESSAGE).unwrap()
	};
	write("members.bin", &build_members().encode());
	write("signature.bin", &Verifiable::sign(secret, MESSAGE).unwrap());
	write("proof.bin", &create(&CONTEXTS[..1]).0);
	let (proof, aliases) = create(&CONTEXTS);
	write("multi-context-proof.bin", &proof);
	write("aliases.bin", &aliases.concat());
}
