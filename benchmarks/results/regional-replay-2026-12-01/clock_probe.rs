//! Bracket Rust Instant with the same Darwin clock_gettime(CLOCK_MONOTONIC)
//! used by the pinned binaries. TSV columns: unix_ns, before_ns, elapsed_ns, after_ns.
use std::io::{self, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(not(target_os = "macos"))]
compile_error!("This probe's CLOCK_MONOTONIC identifier is specific to Darwin.");

#[repr(C)]
struct Timespec { tv_sec: i64, tv_nsec: i64 }
extern "C" { fn clock_gettime(clock: i32, value: *mut Timespec) -> i32; }

fn monotonic() -> i128 {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { clock_gettime(6, &mut ts) }, 0);
    i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec)
}

fn main() {
    let duration: u64 = std::env::args().nth(1).expect("duration in seconds").parse().unwrap();
    let start = Instant::now();
    loop {
        let unix_ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let before_ns = monotonic();
        let elapsed_ns = start.elapsed().as_nanos();
        let after_ns = monotonic();
        println!("{unix_ns}\t{before_ns}\t{elapsed_ns}\t{after_ns}");
        io::stdout().flush().unwrap();
        if elapsed_ns >= u128::from(duration) * 1_000_000_000 { break; }
        std::thread::sleep(Duration::from_secs(1));
    }
}
