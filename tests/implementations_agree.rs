//! Downstream crates use `Mock` in place of a real implementation in their tests, and they can
//! change from one backend to another. Where two implementations differ, those tests pass on
//! behavior that the real one does not have. So the same calls run on all of them, with the same
//! expected results.

use core::ops::Range;

use verifiable::{
	Error, GenerateVerifiable,
	mock::{MAX_MEMBERS, Mock},
	ring::{
		RingDomainSize, StaticChunk,
		bandersnatch::{BandersnatchSha512Ell2, BandersnatchVrfVerifiable},
		ring_verifier_builder_params,
	},
};

const CONTEXT: &[u8] = b"context";
const MESSAGE: &[u8] = b"message";

#[test]
fn ring_gives_expected_results() {
	let domain_size = RingDomainSize::Domain11;
	let builder_params = ring_verifier_builder_params::<BandersnatchSha512Ell2>(domain_size);
	let capacity = domain_size.max_ring_size::<BandersnatchSha512Ell2>();
	Calls::<BandersnatchVrfVerifiable, _> {
		config: domain_size,
		capacity,
		lookup: |range: Range<usize>| {
			let points = builder_params.0.get(range).ok_or(())?;
			Ok(points.iter().copied().map(StaticChunk).collect())
		},
	}
	.check();
}

#[cfg(feature = "oom")]
#[test]
fn oom_gives_expected_results() {
	use verifiable::ring::decaf448::Decaf448VrfVerifiable;

	Calls::<Decaf448VrfVerifiable<bounded_collections::ConstU32<16>>, _> {
		config: (),
		capacity: 16,
		lookup: |range: Range<usize>| Ok(vec![(); range.len()]),
	}
	.check();
}

#[test]
fn mock_gives_expected_results() {
	Calls::<Mock, _> {
		config: (),
		capacity: MAX_MEMBERS as usize,
		lookup: |range: Range<usize>| Ok(vec![(); range.len()]),
	}
	.check();
}

struct Calls<Gen: GenerateVerifiable, Lookup> {
	config: Gen::Config,
	capacity: usize,
	lookup: Lookup,
}

impl<Gen, Lookup> Calls<Gen, Lookup>
where
	Gen: GenerateVerifiable,
	Lookup: Fn(Range<usize>) -> Result<Vec<Gen::StaticChunk>, ()>,
{
	fn check(&self) {
		self.check_push();
		self.check_open();
		self.check_validate();
	}

	fn check_push(&self) {
		let mut set = self.set(0..self.capacity - 1);
		let set_before = set.clone();
		assert_eq!(self.push(&mut set, 0..2), Err(Error::SetFull));
		assert_eq!(set, set_before, "a failed push changed the set");
		assert_eq!(self.push(&mut set, 0..1), Ok(()));
		assert_eq!(self.push(&mut set, 0..1), Err(Error::SetFull));
	}

	fn check_open(&self) {
		let open = |member, ring: Range<usize>| {
			Gen::open(self.config, &key::<Gen>(member), ring.map(key::<Gen>)).map(|_| ())
		};
		assert_eq!(open(0, 0..self.capacity), Ok(()));
		assert_eq!(open(3, 0..3), Err(Error::NotInRing));
		assert_eq!(open(0, 0..self.capacity + 1), Err(Error::SetFull));
	}

	fn check_validate(&self) {
		let members = Gen::finish_members(self.set(0..3));
		let other_members = Gen::finish_members(self.set(3..6));
		let no_members = Gen::finish_members(self.set(0..0));
		let create = |contexts: &[&[u8]]| {
			let commitment =
				Gen::open(self.config, &key::<Gen>(1), (0..3).map(key::<Gen>)).unwrap();
			Gen::create_multi_context(commitment, &secret::<Gen>(1), contexts, MESSAGE)
		};
		let (proof, aliases) = create(&[CONTEXT]).unwrap();
		let validate = |members, contexts: &[&[u8]], message| {
			Gen::validate_multi_context(self.config, &proof, members, contexts, message)
		};

		assert_eq!(validate(&members, &[CONTEXT], MESSAGE), Ok(aliases));
		for (ring, context, message) in [
			(&other_members, CONTEXT, MESSAGE),
			(&no_members, CONTEXT, MESSAGE),
			(&members, b"other", MESSAGE),
			(&members, CONTEXT, b"other"),
		] {
			let result = validate(ring, &[context], message);
			assert_eq!(result, Err(Error::VerificationFailed));
		}
		for ring in [&members, &other_members] {
			for contexts in [&[][..], &[CONTEXT, CONTEXT]] {
				let result = validate(ring, contexts, MESSAGE);
				assert_eq!(result, Err(Error::ContextCountMismatch));
			}
		}
		assert_eq!(create(&[CONTEXT; 256]), Err(Error::TooManyContexts));

		let commitment = Gen::open(self.config, &key::<Gen>(1), (0..3).map(key::<Gen>)).unwrap();
		let result = Gen::create(commitment, &secret::<Gen>(0), CONTEXT, MESSAGE);
		assert_eq!(result, Err(Error::NotInRing));
	}

	fn set(&self, seeds: Range<usize>) -> Gen::Intermediate {
		let mut set = Gen::start_members(self.config);
		self.push(&mut set, seeds).unwrap();
		set
	}

	fn push(&self, set: &mut Gen::Intermediate, seeds: Range<usize>) -> Result<(), Error> {
		Gen::push_members(set, seeds.map(key::<Gen>), &self.lookup)
	}
}

fn secret<Gen: GenerateVerifiable>(seed: usize) -> Gen::Secret {
	let mut entropy = [0; 32];
	entropy[..8].copy_from_slice(&(seed as u64).to_le_bytes());
	Gen::new_secret(entropy)
}

fn key<Gen: GenerateVerifiable>(seed: usize) -> Gen::Member {
	Gen::member_from_secret(&secret::<Gen>(seed))
}
