//! Fixed encodings of keys, aliases, ring commitments, signatures and proofs.
//!
//! A chain stores member keys, ring commitments and aliases, and the wallets that create them
//! can use another version of this crate. The other tests create and check a value with the
//! same code, so they pass when the two sides change together. These tests do not: a failure
//! here means that existing users get other keys or aliases, or that their proofs fail.
//!
//! This is also the only test that runs without `prover`, the configuration of a runtime.

use parity_scale_codec::Decode;
use verifiable::{
	Alias, BatchProofItem, Error, GenerateVerifiable,
	ring::{RingDomainSize, bandersnatch::BandersnatchVrfVerifiable as Verifiable},
};

type Secret = <Verifiable as GenerateVerifiable>::Secret;
type Members = <Verifiable as GenerateVerifiable>::Members;
type Proof = <Verifiable as GenerateVerifiable>::Proof;

const DOMAIN: RingDomainSize = RingDomainSize::Domain11;
const CONTEXTS: [&[u8]; 3] = [b"context a", b"context b", b"context c"];
const MESSAGE: &[u8] = b"message";

const MEMBER_KEYS: [&str; 3] = [
	"dff68d8158281c3ee65e678d75c7f5c007de51d0c3a800675208b7c61d2e6f98",
	"87698bb387762c805b7f8940c72f22a5ad56c0edea8b59368ac3c38d55e42f34",
	"f141d74b5b988978cb3c112a5b9427082275a67822687d7e753a2edd62bcbb0c",
];
/// The aliases of the first member in each context of `CONTEXTS`.
const ALIASES: [&str; 3] = [
	"275a26269d1f61f47e049116cc36a29e6a9bc5bd1cb6974bbfa7c6734335cabb",
	"2038562b1845467b37bb1a12d794bc397385dc5679853d72a424a175989c7229",
	"0d9b86c2d77d01349a7e01f69cf89360903633e6b1b09fcd0ecc870598900f97",
];

const MEMBERS: &[u8] = include_bytes!("vectors/members.bin");
const SIGNATURE: &[u8; 64] = include_bytes!("vectors/signature.bin");
const PROOF: &[u8] = include_bytes!("vectors/proof.bin");
const MULTI_CONTEXT_PROOF: &[u8] = include_bytes!("vectors/multi-context-proof.bin");

fn secrets() -> [Secret; 3] {
	[0, 1, 2].map(|seed| Verifiable::new_secret([seed; 32]))
}

fn members() -> Members {
	Members::decode(&mut &MEMBERS[..]).unwrap()
}

#[cfg(any(feature = "std", feature = "builder-params"))]
fn build_members() -> Members {
	use verifiable::ring::{
		StaticChunk, bandersnatch::BandersnatchSha512Ell2, ring_verifier_builder_params,
	};

	let builder_params = ring_verifier_builder_params::<BandersnatchSha512Ell2>(DOMAIN);
	let lookup = |range: core::ops::Range<usize>| {
		let points = builder_params.0.get(range).ok_or(())?;
		Ok(points.iter().copied().map(StaticChunk).collect())
	};
	let member_keys = secrets().map(|secret| Verifiable::member_from_secret(&secret));
	let mut intermediate = Verifiable::start_members(DOMAIN);
	Verifiable::push_members(&mut intermediate, member_keys.into_iter(), lookup).unwrap();
	Verifiable::finish_members(intermediate)
}

fn proof(bytes: &[u8]) -> Proof {
	bytes.to_vec().try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_aliases(aliases: &[Alias]) -> Vec<String> {
	aliases.iter().map(|alias| hex(alias)).collect()
}

#[test]
fn member_keys_are_stable() {
	let member_keys = secrets().map(|secret| hex(&Verifiable::member_from_secret(&secret)));
	assert_eq!(member_keys, MEMBER_KEYS);
}

#[test]
fn aliases_are_stable() {
	let secret = &secrets()[0];
	let aliases = CONTEXTS.map(|context| Verifiable::alias_in_context(secret, context).unwrap());
	assert_eq!(hex_aliases(&aliases), ALIASES);
}

#[cfg(any(feature = "std", feature = "builder-params"))]
#[test]
fn ring_commitment_is_stable() {
	assert_eq!(build_members(), members());
}

#[test]
fn stored_signature_verifies() {
	let member = Verifiable::member_from_secret(&secrets()[0]);
	assert!(Verifiable::verify_signature(SIGNATURE, MESSAGE, &member));
	assert!(!Verifiable::verify_signature(SIGNATURE, b"other", &member));
}

#[test]
fn stored_proof_validates() {
	let validate =
		|message| Verifiable::validate(DOMAIN, &proof(PROOF), &members(), CONTEXTS[0], message);
	assert_eq!(hex(&validate(MESSAGE).unwrap()), ALIASES[0]);
	assert_eq!(validate(b"other"), Err(Error::VerificationFailed));
}

#[test]
fn stored_multi_context_proof_validates() {
	let aliases = Verifiable::validate_multi_context(
		DOMAIN,
		&proof(MULTI_CONTEXT_PROOF),
		&members(),
		&CONTEXTS,
		MESSAGE,
	)
	.unwrap();
	assert_eq!(hex_aliases(&aliases), ALIASES);
}

#[test]
fn stored_proof_validates_in_batch() {
	let valid = BatchProofItem {
		proof: proof(PROOF),
		config: DOMAIN,
		members: members(),
		context: CONTEXTS[0].to_vec(),
		message: MESSAGE.to_vec(),
	};
	let mut invalid = valid.clone();
	invalid.message = b"other".to_vec();

	let aliases = Verifiable::batch_validate(&[valid.clone(), valid.clone()]).unwrap();
	assert_eq!(hex_aliases(&aliases), [ALIASES[0], ALIASES[0]]);

	let results = Verifiable::batch_validate_per_item(&[valid, invalid]);
	assert_eq!(results, [Ok(aliases[0]), Err(Error::VerificationFailed)]);
}

// Run only after an intended change of the encodings. Chains and wallets with the old
// encodings do not work with the new ones.
#[cfg(feature = "std")]
#[test]
#[ignore = "vector generator"]
fn generate_vectors() {
	use parity_scale_codec::Encode;

	let write = |name: &str, bytes: &[u8]| {
		let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
		std::fs::write(path, bytes).unwrap();
	};
	let secrets = secrets();
	let member_keys = secrets.each_ref().map(Verifiable::member_from_secret);
	println!("member keys: {:#?}", member_keys.map(|key| hex(&key)));

	write("members.bin", &build_members().encode());
	write(
		"signature.bin",
		&Verifiable::sign(&secrets[0], MESSAGE).unwrap(),
	);

	let create = |contexts: &[&[u8]]| {
		let commitment =
			Verifiable::open(DOMAIN, &member_keys[0], member_keys.into_iter()).unwrap();
		Verifiable::create_multi_context(commitment, &secrets[0], contexts, MESSAGE).unwrap()
	};
	write("proof.bin", &create(&CONTEXTS[..1]).0);
	let (multi_context_proof, aliases) = create(&CONTEXTS);
	write("multi-context-proof.bin", &multi_context_proof);
	println!("aliases: {:#?}", hex_aliases(&aliases));
}
