//! Decaf448 suite for the [`oom`](super::oom) implementation.

use bounded_collections::ConstU32;
pub use vrf_ad_decaf448::Decaf448Shake256;

use super::{RingSuite, oom::OomVrfVerifiable};

/// Decaf448 ring VRF Verifiable (Decaf448Shake256 suite) for rings of at most `MaxMembers` keys.
pub type Decaf448VrfVerifiable<MaxMembers = ConstU32<1024>> =
	OomVrfVerifiable<Decaf448Shake256, MaxMembers>;

impl RingSuite for Decaf448Shake256 {
	const VRF_INPUT_DOMAIN: &[u8] = b"VerifiableDecaf448VrfInput";

	type PublicKeyBytes = [u8; 56];
	type SignatureBytes = [u8; 112];
}
