//! `xmr-lez-relayer`: prints one JSON object and exits 0, 1, 2 or 3
//! (design 7.1, 7.3).

fn main() {
    // Files the relayer or its wallet create are private from the start, not
    // only after the post-run mode check (design 7.1; review-tools L3).
    // SAFETY: umask has no preconditions.
    unsafe {
        libc::umask(0o077);
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let report = xmr_lez_relayer::run_cli(&argv);
    println!("{}", report.json);
    std::process::exit(report.exit);
}
