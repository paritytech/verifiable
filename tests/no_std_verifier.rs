//! Runs the verifier-only build in a `no_std` wasm module, as the runtime of a chain does.
//!
//! The other verifier tests run on a 64-bit host with std, and the wasm CI job only compiles. A
//! verifier that panics, or that gives another result, only on wasm32 would pass all of them.
//!
//! It needs the wasm32-unknown-unknown target, so it does not run in the default `std` build.
#![cfg(not(feature = "std"))]

mod wasm;

#[test]
fn verifier_gives_correct_results_in_wasm() {
	let (mut store, instance) = wasm::instantiate(&wasm::build_fixture("wasm-verifier"));
	for operation in [
		"validates_proof",
		"validates_multi_context_proof",
		"validates_batch",
		"verifies_signature",
		"builds_ring",
		"validates_oom_proofs",
		"verifies_oom_signature",
	] {
		let correct = instance
			.get_typed_func::<(), i32>(&store, operation)
			.unwrap()
			.call(&mut store, ())
			.unwrap_or_else(|trap| panic!("{operation}: {trap}"));
		assert_eq!(correct, 1, "{operation}");
	}
}
