//! The cost of a new UDP session in the queues of sessions not replied to (#367): every new
//! session goes into its rule's queue and into the one of the whole process (`ALL_UNREPLIED`),
//! so all rules and shards take the same Mutex. Here each thread is a rule of its own (one
//! shard each), so the only thing they share is that process-wide lock, and the time per
//! session over 1, 2, 4 and 8 threads shows whether it holds them up: with no contention the
//! time per session (wall time / sessions of all threads) falls with the threads, with it
//! it stays or grows. `rule only` is the same without the process-wide queue (the path of
//! DPDK, `track_without_descriptor`), the baseline with no shared lock.
//! Run with `cargo bench --bench udp_sessions`.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Barrier;
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, Criterion};
use rproxy_api::l4::udp::bench_support::{Rule, Session};

/// Sessions of a thread alive at the same time (those not replied to yet).
const ALIVE: usize = 4096;

fn timed(threads: usize, iters: u64, shared: bool) -> Duration {
	let per = iters.div_ceil(threads as u64);
	let start = Barrier::new(threads + 1);
	let mut elapsed = Duration::ZERO;
	std::thread::scope(|s| {
		let handles: Vec<_> = (0..threads)
			.map(|t| {
				let start = &start;
				s.spawn(move || {
					let rule = Rule::default();
					let mut alive: VecDeque<Session> = VecDeque::with_capacity(ALIVE + 1);
					start.wait();
					for k in 0..per {
						let k = k as u32;
						let client = IpAddr::V4(Ipv4Addr::new(10, t as u8, (k >> 8) as u8, k as u8));
						alive.push_back(if shared { rule.track(client) } else { rule.track_rule_only(client) });
						if alive.len() > ALIVE {
							alive.pop_front();
						}
					}
				})
			})
			.collect();
		start.wait();
		let t0 = Instant::now();
		for h in handles {
			h.join().unwrap();
		}
		elapsed = t0.elapsed();
	});
	elapsed
}

fn new_session(c: &mut Criterion) {
	let mut g = c.benchmark_group("udp_new_session");
	for (name, shared) in [("rule_and_process", true), ("rule_only", false)] {
		for threads in [1usize, 2, 4, 8] {
			g.bench_function(format!("{name}/{threads}t"), |b| b.iter_custom(|iters| timed(threads, iters, shared)));
		}
	}
	g.finish();
}

criterion_group! {
	name = benches;
	config = Criterion::default().warm_up_time(Duration::from_millis(500)).measurement_time(Duration::from_secs(2)).sample_size(20);
	targets = new_session
}
criterion_main!(benches);
