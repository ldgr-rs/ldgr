// Test target per 08-engineering 5.1: unwrap/expect are allowed in test code;
// clone/collect style lints are also relaxed under -D warnings.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::redundant_clone,
    clippy::needless_collect
)]
use ledger_lint::{scan_rs_files, scan_source};
use std::collections::BTreeSet;
use std::path::Path;

#[test]
fn planted_leak_patterns_flagged_by_lint() {
    let cases = [
        (
            "pub fn leaking_handler() {\n    let start = std::time::Instant::now();\n    let _ = start.elapsed();\n}",
            "Instant::now()",
        ),
        (
            "let now = std::time::SystemTime::now();",
            "SystemTime::now()",
        ),
        ("let mut rng = rand::thread_rng();", "rand::thread_rng()"),
        (
            "let handle = std::thread::spawn(|| { 42 });",
            "thread::spawn",
        ),
        (
            "let _ = std::fs::read_to_string(\"state.json\");",
            "std::fs::",
        ),
        (
            "let socket = std::net::UdpSocket::bind(\"127.0.0.1:8080\");",
            "std::net::",
        ),
        ("let seed = std::env::var(\"SEED\");", "env::var"),
        ("let _start = wasm_time::Instant::now();", "wasm_time::"),
        ("let _start = web_time::Instant::now();", "web_time::"),
        ("let _start = instant::Instant::now();", "instant::"),
        (
            "let mut buf = [0u8; 32];\ngetrandom::getrandom(&mut buf);",
            "getrandom::getrandom",
        ),
        (
            "let mut ts = std::mem::zeroed();\nlibc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);",
            "libc::clock_gettime",
        ),
        (
            "let mut tv = std::mem::zeroed();\nlibc::gettimeofday(&mut tv, std::ptr::null());",
            "libc::gettimeofday",
        ),
        (
            "let mut buf = [0u8; 32];\nlibc::getrandom(buf.as_mut_ptr(), buf.len(), 0);",
            "libc::getrandom",
        ),
        (
            "let mut buf = [0u8; 32];\nlibc::getentropy(buf.as_mut_ptr(), buf.len());",
            "libc::getentropy",
        ),
        (
            "let _secs = libc::time(std::ptr::null_mut());",
            "libc::time",
        ),
        (
            "let mut _vdso_base = 0usize;\nlet _vdso_base = libc::getauxval(libc::AT_SYSINFO_EHDR);",
            "getauxval",
        ),
        (
            "extern \"C\" {\n    fn time() -> i64;\n}\nlet _secs = unsafe { time() };",
            "fn time()",
        ),
        (
            "let mut val: u64 = 0;\nlet _ok = std::arch::x86_64::_rdrand64_step(&mut val);",
            "rdrand",
        ),
        (
            "let mut val: u64 = 0;\nlet _ok = std::arch::x86_64::_rdseed64_step(&mut val);",
            "rdseed",
        ),
        (
            "let fd = unsafe { syscall(libc::SYS_open, b\"path\".as_ptr(), libc::O_RDONLY) };",
            "syscall(",
        ),
        (
            "let _args: Vec<String> = std::env::args().collect();",
            "std::env::args",
        ),
    ];

    for (source, expected_pattern) in cases {
        let violations = scan_source(source);
        assert!(
            violations.iter().any(|v| v.pattern == expected_pattern),
            "{expected_pattern} must be flagged in: {source}"
        );
    }
}

#[test]
fn planted_leak_corpus_fully_flagged_by_directory_scan() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpora/planted-leaks");
    let result = scan_rs_files(&corpus);
    assert!(result.errors.is_empty(), "scan errors: {:?}", result.errors);
    assert_eq!(
        result.files_scanned, 15,
        "all fifteen planted leaks must be scanned"
    );
    let flagged: BTreeSet<String> = result
        .violating_files
        .iter()
        .filter_map(|(path, _)| path.file_name().and_then(|name| name.to_str()))
        .map(str::to_string)
        .collect();
    for file in [
        "wall_clock.rs",
        "system_time.rs",
        "thread_rng.rs",
        "thread_spawn.rs",
        "raw_fs.rs",
        "raw_net.rs",
        "env_var.rs",
        "wasm_time.rs",
        "instant_crate.rs",
        "getrandom_call.rs",
        "libc_clock.rs",
        "rdrand_intrinsic.rs",
        "raw_syscall.rs",
        "vdso_clock.rs",
        "ffi_wall_clock.rs",
    ] {
        assert!(flagged.contains(file), "planted leak not flagged: {file}");
    }
    assert_eq!(
        result.total_violations(),
        19,
        "each planted leak must be flagged at least once (getrandom now counts fill and bare prefix)"
    );
}

#[test]
fn allow_marked_backend_file_skipped_by_directory_scan() {
    let backend =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/ledger-sim/src/backend_tokio.rs");
    let result = scan_rs_files(&backend);
    assert!(result.errors.is_empty(), "scan errors: {:?}", result.errors);
    assert!(
        result.violating_files.is_empty(),
        "allow-marked file must be skipped"
    );
}
