//! Measurement harness for the steward's traffic-shaping questions (CC
//! 5.4.3 Poisson cover, 2026-10-21). Not a gate: `#[ignore]`, run with
//! `--ignored --nocapture`. Uses the PRODUCTION emission primitives
//! (`seal_envelope`, `fragment_payload`, `PoissonScheduler`, `BudgetMeter`)
//! on a virtual clock, the same loop the wheel-driven simulator runs.
use ciris_edge::emission::envelope::EmissionScopeTag;
use ciris_edge::{
    seal_envelope, unseal_envelope, BudgetMeter, BudgetState, EmissionHeader, EmissionScopeKey,
    PoissonScheduler, ENVELOPE_BYTES, MAX_PAYLOAD_BYTES,
};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

fn row_sizes() -> Vec<(String, usize)> {
    let p = std::env::var("ROW_SIZES_CSV").expect("ROW_SIZES_CSV");
    std::fs::read_to_string(p)
        .expect("read")
        .lines()
        .filter_map(|l| {
            let (d, n) = l.rsplit_once(',')?;
            Some((d.to_string(), n.trim().parse().ok()?))
        })
        .collect()
}

#[test]
#[ignore = "measurement, not a gate"]
fn m1_seal_cpu() {
    let key = [7u8; 32];
    let nonce = [9u8; 24];
    let header = EmissionHeader::cover(EmissionScopeTag::Federation, 0);
    let payload = vec![1u8; MAX_PAYLOAD_BYTES];
    let n = 20_000u32;
    let t = Instant::now();
    let mut env = None;
    for _ in 0..n {
        env = Some(seal_envelope(&key, &nonce, &header, &payload).expect("seal"));
    }
    let seal_us = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
    let env = env.unwrap();
    let t = Instant::now();
    for _ in 0..n {
        let _ = unseal_envelope(&key, &env.bytes).expect("unseal");
    }
    let unseal_us = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
    println!(
        "M1 seal_us_per_envelope={seal_us:.2} unseal_us_per_envelope={unseal_us:.2} envelope_bytes={} max_payload={}",
        ENVELOPE_BYTES, MAX_PAYLOAD_BYTES
    );
}

#[test]
#[ignore = "measurement, not a gate"]
fn m2_fragmentation_overhead() {
    let rows = row_sizes();
    let mut total_payload = 0usize;
    let mut total_wire = 0usize;
    let mut by_dim: std::collections::BTreeMap<String, (usize, usize, usize)> = Default::default();
    for (d, n) in &rows {
        let frags = n.div_ceil(MAX_PAYLOAD_BYTES);
        total_payload += n;
        total_wire += frags * ENVELOPE_BYTES;
        let e = by_dim.entry(d.clone()).or_default();
        e.0 += 1;
        e.1 += n;
        e.2 += frags * ENVELOPE_BYTES;
    }
    println!(
        "M2 rows={} payload_bytes={} wire_bytes={} overhead_ratio={:.2}",
        rows.len(),
        total_payload,
        total_wire,
        total_wire as f64 / total_payload as f64
    );
    for (d, (c, p, w)) in by_dim {
        println!(
            "M2 dim={d} n={c} mean_payload={} mean_wire={} ratio={:.2}",
            p / c,
            w / c,
            w as f64 / p as f64
        );
    }
    for (label, n) in [
        ("summary_50_refs", 2_000usize),
        ("summary_200_refs", 8_000),
        ("diff_small", 300),
        ("chat_message", 971),
    ] {
        let frags = n.div_ceil(MAX_PAYLOAD_BYTES);
        println!(
            "M2 synthetic={label} bytes={n} envelopes={frags} wire={} ratio={:.2}",
            frags * ENVELOPE_BYTES,
            (frags * ENVELOPE_BYTES) as f64 / n as f64
        );
    }
}

/// Virtual-clock queueing sim: rows arrive Poisson at rate `rho * lambda`
/// envelopes-equivalent per second; the scope timer fires Exp(lambda);
/// a fire sends the head real fragment if under budget else cover.
fn sim(
    lambda: f64,
    rho: f64,
    sizes: &[usize],
    hours: f64,
    seed: u8,
) -> (f64, f64, f64, f64, f64, u64, u64) {
    let p = PoissonScheduler::from_seed([seed; 32]);
    let scope = EmissionScopeKey::federation();
    p.set_rate(scope.clone(), lambda);
    let budget = BudgetMeter::new();
    let window = Duration::from_secs(600);
    let target = (rho * lambda * window.as_secs_f64()).ceil() as u32;
    budget.configure(scope.clone(), target, window);
    let base = Instant::now();
    let horizon = hours * 3600.0;
    // Arrivals: rows, each sized from the sample (cycled), expanded to fragments.
    let mean_frags: f64 = sizes
        .iter()
        .map(|n| n.div_ceil(MAX_PAYLOAD_BYTES) as f64)
        .sum::<f64>()
        / sizes.len() as f64;
    let row_rate = rho * lambda / mean_frags; // rows/s so that fragments/s = rho*lambda
    let mut arrivals: Vec<(f64, usize)> = Vec::new();
    // deterministic LCG for arrivals (independent of the scheduler's CSPRNG)
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ u64::from(seed);
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 11) as f64 / (1u64 << 53) as f64
    };
    let mut t = 0.0;
    let mut i = 0usize;
    while t < horizon {
        t += -(1.0 - next()).ln() / row_rate;
        arrivals.push((t, sizes[i % sizes.len()]));
        i += 1;
    }
    // queue of (arrival_t, row_idx, last_fragment)
    let mut q: VecDeque<(f64, usize, bool)> = VecDeque::new();
    let mut delays: Vec<f64> = Vec::new();
    let mut ai = 0usize;
    let mut now = 0.0f64;
    let (mut real, mut cover) = (0u64, 0u64);
    let key = [3u8; 32];
    let header_cover = EmissionHeader::cover(EmissionScopeTag::Federation, 0);
    while now < horizon {
        let d = p.next_interval(&scope).expect("rate");
        now += d.as_secs_f64();
        while ai < arrivals.len() && arrivals[ai].0 <= now {
            let (at, n) = arrivals[ai];
            let frags = n.div_ceil(MAX_PAYLOAD_BYTES);
            for f in 0..frags {
                q.push_back((at, ai, f + 1 == frags));
            }
            ai += 1;
        }
        let virt = base + Duration::from_secs_f64(now);
        let under = matches!(
            budget.query_at(&scope, virt),
            BudgetState::UnderBudget { .. }
        );
        if under {
            if let Some((at, _, last)) = q.pop_front() {
                budget.record_real_at(&scope, virt);
                real += 1;
                if last {
                    delays.push(now - at);
                }
                continue;
            }
        }
        let mut nonce = [0u8; 24];
        p.fill_bytes(&mut nonce);
        let _ = seal_envelope(&key, &nonce, &header_cover, &[0u8; 8]).expect("seal");
        budget.record_cover_at(&scope, virt);
        cover += 1;
    }
    delays.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let pct = |p: f64| {
        if delays.is_empty() {
            f64::NAN
        } else {
            delays[((delays.len() - 1) as f64 * p) as usize]
        }
    };
    let mean = delays.iter().sum::<f64>() / delays.len().max(1) as f64;
    (
        mean,
        pct(0.5),
        pct(0.95),
        pct(0.99),
        q.len() as f64,
        real,
        cover,
    )
}

#[test]
#[ignore = "measurement, not a gate"]
fn m3_poisson_queueing_latency() {
    let sizes: Vec<usize> = row_sizes().into_iter().map(|(_, n)| n).collect();
    println!("M3 lambda_per_s rho mean_s p50_s p95_s p99_s backlog_frags real cover bw_Bps");
    for lambda in [0.1f64, 0.2, 0.5, 1.0, 2.0, 5.0] {
        for rho in [0.25f64, 0.5, 0.8] {
            let (mean, p50, p95, p99, backlog, real, cover) = sim(lambda, rho, &sizes, 4.0, 11);
            println!(
                "M3 {lambda} {rho} {mean:.1} {p50:.1} {p95:.1} {p99:.1} {backlog:.0} {real} {cover} {:.0}",
                lambda * ENVELOPE_BYTES as f64
            );
        }
    }
}
