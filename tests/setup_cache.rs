//! A consumer can validate proofs in a rayon pool while the ring setup is not yet in the cache.
//! The setup itself uses rayon. A worker that builds it and waits for a part of that work takes
//! other jobs of the pool. If such a job needs the same setup, the worker must not wait for
//! itself, because then the pool hangs until the process ends.
//!
//! The cache is empty only once in a process, so each attempt is a new process of this test.

use std::{
	env,
	process::{Command, Stdio},
	thread::sleep,
	time::{Duration, Instant},
};

use verifiable::ring::{
	RingDomainSize, VerifierCache,
	bandersnatch::{BandersnatchSha512Ell2, BandersnatchVerifierCache},
};

const DELAY_VARIABLE: &str = "SETUP_CACHE_TEST_DELAY_MS";
const TIME_LIMIT: Duration = Duration::from_secs(20);

#[test]
fn requests_during_the_first_setup_do_not_hang() {
	if let Ok(delay) = env::var(DELAY_VARIABLE) {
		return request_setup_while_it_builds(Duration::from_millis(delay.parse().unwrap()));
	}
	// The hang needs a request in the parallel part of the setup. The position of that part
	// depends on the machine, so the delays cover the full setup.
	for delay in (0..60).step_by(2) {
		assert!(
			ends_in_time(delay),
			"a request {delay} ms after the first one hangs the pool"
		);
	}
}

fn request_setup_while_it_builds(delay: Duration) {
	let request = || {
		<BandersnatchVerifierCache as VerifierCache<BandersnatchSha512Ell2>>::ring_context(
			RingDomainSize::Domain16,
		);
	};
	let pool = rayon::ThreadPoolBuilder::new()
		.num_threads(8)
		.build()
		.unwrap();
	pool.in_place_scope(|scope| {
		scope.spawn(move |_| request());
		sleep(delay);
		for _ in 0..5 {
			scope.spawn(move |_| request());
		}
	});
}

fn ends_in_time(delay: u64) -> bool {
	let mut attempt = Command::new(env::current_exe().unwrap())
		.args(["--exact", "requests_during_the_first_setup_do_not_hang"])
		.env(DELAY_VARIABLE, delay.to_string())
		.stdout(Stdio::null())
		.spawn()
		.unwrap();
	let start = Instant::now();
	while start.elapsed() < TIME_LIMIT {
		if let Some(status) = attempt.try_wait().unwrap() {
			assert!(status.success());
			return true;
		}
		sleep(Duration::from_millis(5));
	}
	attempt.kill().unwrap();
	attempt.wait().unwrap();
	false
}
