//! Builds a crate of `tests/fixtures` for wasm32 and loads it in the `wasmi` interpreter.

use std::process::Command;

pub fn build_fixture(name: &str) -> Vec<u8> {
	let fixture_dir = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
	let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
	let status = Command::new(cargo)
		.current_dir(&fixture_dir)
		// Host flags and target dir must not leak into the nested wasm build.
		.env_remove("RUSTFLAGS")
		.env_remove("CARGO_ENCODED_RUSTFLAGS")
		.env_remove("CARGO_TARGET_DIR")
		.args(["build", "--release", "--target", "wasm32-unknown-unknown"])
		.status()
		.expect("failed to spawn cargo for the fixture build");
	assert!(
		status.success(),
		"fixture build failed; is the wasm32-unknown-unknown target installed?"
	);
	let wasm_path = format!(
		"{fixture_dir}/target/wasm32-unknown-unknown/release/{}_fixture.wasm",
		name.replace('-', "_")
	);
	std::fs::read(&wasm_path).unwrap_or_else(|e| panic!("cannot read {wasm_path}: {e}"))
}

pub fn instantiate(wasm: &[u8]) -> (wasmi::Store<()>, wasmi::Instance) {
	let engine = wasmi::Engine::default();
	let module = wasmi::Module::new(&engine, wasm).expect("fixture is valid wasm");
	let mut store = wasmi::Store::new(&engine, ());
	let linker = wasmi::Linker::<()>::new(&engine);
	let instance = linker
		.instantiate(&mut store, &module)
		.expect("fixture needs no imports")
		.start(&mut store)
		.expect("fixture start");
	(store, instance)
}
