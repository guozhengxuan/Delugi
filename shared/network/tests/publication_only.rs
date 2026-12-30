//! A single validator per process, like the measurement hook itself.
use shared_network::omission::{self, Action};
use std::{env, fs, process::Command};

#[test]
fn benchmark_loss_counts_only_first_publications_and_rejects_short_schedule() {
    if let Ok(n) = env::var("DELUGI_TEST_V3_LOSS") {
        let n = n.parse::<usize>().unwrap();
        omission::init_benchmark(n - 1, n, false).unwrap();
        omission::validate_window(0, 60_000_000).unwrap();
        omission::arm(50);
        for i in 0..200 {
            let peer = i % (n - 1);
            let now = 15_000_050 + i as u64;
            assert!(!omission::omit(now, peer, "FETCH", 128));
            let key = format!("b{}", i / (n - 1));
            let action = omission::publication(now, peer, "OWN_BLOCK", &key, 500, 1);
            assert_eq!(
                action,
                if i == 7 || i == 199 {
                    Action::Drop
                } else {
                    Action::Pass
                }
            );
        }
        omission::flush().unwrap();
        assert_eq!(
            omission::publication(35_000_050, 1, "OWN_BLOCK", "late", 500, 1),
            Action::Pass
        );
        omission::flush().unwrap();
        // A malformed schedule cannot wrap, interrupt transport, or yield
        // accepted evidence even if all earlier decisions were legitimate.
        assert_eq!(
            omission::publication(16_000_050, 1, "OWN_BLOCK", "extra", 500, 1),
            Action::Pass
        );
        assert!(omission::flush().is_err());
        return;
    }
    for n in [31, 50] {
        let path = env::temp_dir().join(format!("loss-v3-{}-{n}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::write(
            path.join("schedule.txt"),
            format!(
                "publication-v3 15000000 35000000 {} 1 0 0 {n}\n7 99\n",
                n - 1
            ),
        )
        .unwrap();
        let result = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "benchmark_loss_counts_only_first_publications_and_rejects_short_schedule",
            ])
            .env("DELUGI_TEST_V3_LOSS", n.to_string())
            .env("DELUGI_BENCH_PUBLICATION_DIR", &path)
            .env_remove("DELUGI_LOCAL_OMISSION_DIR")
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let rows = fs::read_to_string(path.join(format!("replica-{}.csv", n - 1))).unwrap();
        assert_eq!(rows.lines().count(), 201);
        assert_eq!(
            rows.lines().filter(|line| line.contains(",500,1,")).count(),
            2
        );
        fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn benchmark_only_validated_remote_copies() {
    const V3: &str = "DELUGI_BENCH_PUBLICATION_DIR";
    const LEGACY: &str = "DELUGI_LOCAL_OMISSION_DIR";
    if let Ok(child) = env::var("DELUGI_TEST_V3") {
        let n = child.parse::<usize>().unwrap();
        let path = env::var_os(V3).unwrap();
        assert!(omission::benchmark_requested());
        assert!(omission::init_benchmark(0, n + 1, true).is_err());
        assert!(omission::init_benchmark(n, n, true).is_err());
        assert!(omission::init_benchmark(n - 1, n, false).is_err());
        env::set_var(LEGACY, &path);
        assert!(omission::init(0, true).is_err());
        assert!(omission::init_benchmark(n - 1, n, true).is_err());
        env::remove_var(LEGACY);
        omission::init_benchmark(n - 1, n, true).unwrap();
        assert!(omission::benchmark_enabled() && omission::publications_enabled());
        assert!(omission::init_benchmark(n - 1, n, true).is_err());
        assert!(omission::validate_window(0, 20 + 500).is_err());
        omission::validate_window(0, 1000).unwrap();
        omission::arm(1000);
        let send = |t, peer, key| omission::publication(t, peer, "QS_BATCH", key, 500, 1);
        assert_eq!(send(1009, 2, "early"), Action::Pass);
        assert_eq!(send(1010, n - 1, "self"), Action::Pass);
        assert_eq!(send(1010, 0, "target"), Action::Pass);
        for peer in 1..n - 1 {
            assert_eq!(send(1010, peer, "target"), Action::Delay(500));
            assert_eq!(send(1015, peer, "other"), Action::Pass);
            assert!(!omission::omit(1011, peer, "DATA", 300));
        }
        assert_eq!(send(1020, 2, "late"), Action::Pass);
        for peer in 1..n - 1 {
            omission::released(1511, peer, "target");
        }
        omission::flush().unwrap();
        return;
    }
    for n in [4, 7, 10, 31, 50] {
        let path = env::temp_dir().join(format!("v3-{}-{n}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::write(
            path.join("schedule.txt"),
            format!("publication-v3 10 20 {} 0 0 500 {n}\n1\n", n - 1),
        )
        .unwrap();
        let result = Command::new(env::current_exe().unwrap())
            .args(["--exact", "benchmark_only_validated_remote_copies"])
            .env("DELUGI_TEST_V3", n.to_string())
            .env(V3, &path)
            .env_remove(LEGACY)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let ledger = fs::read_to_string(path.join(format!("replica-{}.csv", n - 1))).unwrap();
        assert_eq!(ledger.lines().count(), 2 * n - 2);
        let releases = fs::read_to_string(path.join(format!("release-{}.csv", n - 1))).unwrap();
        assert_eq!(releases.lines().count(), n - 1);
        fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn publication_clock_and_repair_isolation() {
    if let Ok(mode) = env::var("DELUGI_TEST_PUBLICATION") {
        assert!(omission::init(0, false).is_err());
        omission::init(0, true).unwrap();
        assert!(omission::publications_enabled());
        omission::arm(100);
        let send = |now, peer, key| omission::publication(now, peer, "BATCH", key, 300, 1);
        assert_eq!(send(109, 1, "early"), Action::Pass);
        assert_eq!(send(110, 0, "self"), Action::Pass);
        for kind in ["DATA", "FETCH", "BATCH", "PROPOSE", "quorum_store"] {
            assert!(!omission::omit(110, 7, kind, 300));
        }
        let first = send(110, 1, "chosen");
        let second = send(110, 2, "chosen");
        match mode.as_str() {
            "delay" => {
                assert_eq!((first, second), (Action::Pass, Action::Delay(500)));
                omission::released(615, 2, "chosen");
            }
            "loss" => assert_eq!((first, second), (Action::Drop, Action::Pass)),
            _ => assert_eq!((first, second), (Action::Pass, Action::Pass)),
        };
        assert_eq!(send(115, 2, "different"), Action::Pass);
        assert_eq!(send(120, 3, "restored"), Action::Pass);
        omission::flush().unwrap();
        return;
    }
    for (mode, loss, delay) in [("control", 0, 0), ("loss", 1, 0), ("delay", 0, 500)] {
        let path = env::temp_dir().join(format!("publication-{}-{mode}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::write(
            path.join("schedule.txt"),
            format!("publication-v2 10 20 0 {loss} 1 {delay}\n0\n"),
        )
        .unwrap();
        let result = Command::new(env::current_exe().unwrap())
            .args(["--exact", "publication_clock_and_repair_isolation"])
            .env("DELUGI_TEST_PUBLICATION", mode)
            .env("DELUGI_LOCAL_OMISSION_DIR", &path)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let events = fs::read_to_string(path.join("replica-0.csv")).unwrap();
        assert_eq!(events.lines().count(), 4);
        assert!(events.contains(&format!("10,0,1,BATCH,300,{loss},chosen,1,0,1")));
        assert!(events.contains(&format!("10,1,2,BATCH,300,0,chosen,1,{delay},1")));
        let releases = fs::read_to_string(path.join("release-0.csv")).unwrap();
        assert_eq!(releases.lines().count(), 1 + usize::from(mode == "delay"));
        fs::remove_dir_all(path).unwrap();
    }
}
