// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause
// Onboarding for xtminer: `--check` self-test and `--wizard` first-run config.
//
// The check/wizard framework (report rendering, prompt helpers, atomic config
// write) lives in nexus::onboard; this module supplies xtminer's specific
// checks (RandomX host: huge pages, MSR, pool endpoints, API port) and the
// question list for writing a first config.toml.

use nexus::onboard::{self, Check, Report};
use nexus::wallet::{Network, PayoutCoin};
use std::io::BufRead;

use crate::config::{Config, PoolEntry};

/// Run every xtminer check against `config` and return the report.
/// Network checks use a 5 s connect timeout per endpoint.
pub fn run_check(config: &Config, n_threads: usize) -> Report {
    let mut report = Report::new("xtminer pre-flight check");
    check_pools(config, n_threads, &mut report);
    check_wallets(config, &mut report);
    check_endpoints(config, &mut report);
    check_privileges(config, &mut report);
    check_api_port(config, &mut report);
    report
}

/// Pool configuration sanity: the same rules the miner enforces at startup.
fn check_pools(config: &Config, n_threads: usize, report: &mut Report) {
    if let Err(e) = config.validate_pools() {
        report.push(Check::fail(
            "config",
            format!("pool configuration is not runnable: {e}"),
            "Fix the [[pool]] entries named above, or run --wizard to write a fresh config.",
        ));
    } else {
        report.push(Check::pass(
            "config",
            format!(
                "{} enabled pool(s), algorithm '{}', {} VM threads planned",
                config.enabled_pools().len(),
                config.active_algorithm().unwrap_or("?"),
                n_threads
            ),
        ));
    }
}

/// A stratum pool without a wallet pays nobody, and a wallet with one wrong
/// character pays nobody either. The pool's login reply is the real gate, so
/// a malformed address is a warning: it must never block a run, and it is the
/// one config mistake whose only symptom is a payout that never arrives.
fn check_wallets(config: &Config, report: &mut Report) {
    let stratum: Vec<(usize, &PoolEntry)> = config
        .pools
        .iter()
        .enumerate()
        .filter(|(_, p)| p.enabled && p.work_source == "stratum")
        .collect();

    if stratum.is_empty() {
        report.push(Check::pass(
            "wallet",
            "no stratum pool in the chain; a proxy pays the node's own address",
        ));
        return;
    }

    if let Some((index, _)) = stratum
        .iter()
        .find(|(_, p)| p.wallet_address.trim().is_empty())
    {
        report.push(Check::fail(
            "wallet",
            format!("pools[{index}] is a stratum pool with an empty wallet_address"),
            "Set pools[i].wallet_address (or re-run --wizard); pools reject logins without one.",
        ));
        return;
    }

    for (index, pool) in &stratum {
        let coin = payout_coin(&pool.algorithm);
        let verdict = nexus::wallet::check_address(&pool.wallet_address, coin);
        if !verdict.is_valid() {
            report.push(Check::warn(
                "wallet",
                format!("pools[{index}]: {}", verdict.detail()),
                verdict.hint(),
            ));
            return;
        }
    }

    let detail = match stratum.as_slice() {
        [(_, pool)] => {
            nexus::wallet::check_address(&pool.wallet_address, payout_coin(&pool.algorithm))
                .detail()
        }
        _ => "every stratum pool has a well-formed payout address".to_string(),
    };
    report.push(Check::pass("wallet", detail));
}

/// Which coin a pool pays, from its configured algorithm name. The coin of a
/// given job is decided per blob at mining time; the config name is the intent
/// a pre-flight check can read.
fn payout_coin(algorithm: &str) -> PayoutCoin {
    if crate::algo::pays_monero(algorithm) {
        PayoutCoin::Monero
    } else {
        // xtminer's pools are mainnet; there is no testnet switch in the config.
        PayoutCoin::Tari(Network::MainNet)
    }
}

/// Endpoints: can they even be reached? The first enabled pool is the primary
/// work source; the rest are failover candidates.
fn check_endpoints(config: &Config, report: &mut Report) {
    for (position, pool) in config.enabled_pools().iter().enumerate() {
        let (note, default_port) = if pool.work_source == "stratum" {
            ("stratum protocol", 3333u16)
        } else {
            ("xmrig_proxy HTTP API", 80u16)
        };
        let role = if position == 0 {
            "work source"
        } else {
            "failover pool"
        };
        report.push(onboard::endpoint_check(role, &pool.url, default_port, note));
    }
}

/// Huge pages and MSR need root: warn, never fail, and mining still works.
/// Both are Linux-only mechanisms (sysfs vm.nr_hugepages + the wrmsr kernel
/// module); on other targets there is nothing to check or warn about.
#[cfg(target_os = "linux")]
fn check_privileges(config: &Config, report: &mut Report) {
    if config.randomx.huge_pages && !is_root() {
        report.push(Check::warn(
            "huge pages",
            "not running as root; automatic vm.nr_hugepages will be skipped",
            "Run once with sudo (the setting is restored on exit), or set vm.nr_hugepages yourself. Mining still works, with lower hashrate.",
        ));
    }
    if config.randomx.wrmsr && !is_root() {
        report.push(Check::warn(
            "MSR modulation",
            "not running as root; power-management register writes will be skipped",
            "Optional: install the msr kernel module and run with sudo for higher sustained hashrate. Mining still works without it.",
        ));
    }
}

/// Windows: MSR needs elevation + the WinRing0 driver file; huge pages have
/// no sysctl to manage. Warn, never fail: mining still works.
#[cfg(target_os = "windows")]
fn check_privileges(config: &Config, report: &mut Report) {
    if config.randomx.wrmsr {
        if !is_elevated() {
            report.push(Check::warn(
                "MSR modulation",
                "not running as Administrator; power-management register writes will be skipped",
                "Run elevated with WinRing0x64.sys next to xtminer.exe. Mining still works without it (lower hashrate).",
            ));
        } else if !std::path::Path::new("WinRing0x64.sys").exists() {
            report.push(Check::warn(
                "MSR modulation",
                "WinRing0x64.sys not found next to the executable",
                "Place WinRing0x64.sys in the same directory as xtminer.exe to enable MSR modulation.",
            ));
        }
    }
    if config.randomx.huge_pages {
        // Real check, not a guess: probe whether this process can actually
        // use large pages (SeLockMemoryPrivilege). The same probe runs at
        // mining startup; memoized, so no double work.
        let probe = crate::hugepages::probe();
        if probe.available {
            report.push(Check::pass(
                "huge pages",
                format!(
                    "SeLockMemoryPrivilege active; RandomX will use {} KB large pages",
                    probe.page_size_bytes / 1024
                ),
            ));
        } else {
            report.push(Check::warn(
                "huge pages",
                "not running as Administrator (or missing the 'Lock pages in memory' right); SeLockMemoryPrivilege unavailable, RandomX will fall back to 4 KB pages",
                "Run elevated, or grant the user the 'Lock pages in memory' right. Mining still works without huge pages (lower hashrate).",
            ));
        }
    }
}

/// Elevated (Administrator) token? A plain OpenProcessToken + TokenElevation
/// query, cheap enough for `--check`, and no service open needed.
#[cfg(target_os = "windows")]
fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// API port already taken?
fn check_api_port(config: &Config, report: &mut Report) {
    if !config.api.enabled {
        return;
    }
    let addr = format!("127.0.0.1:{}", config.api.port);
    match std::net::TcpListener::bind(&addr) {
        Ok(_listener) => report.push(Check::pass(
            "API port",
            format!("{addr} is free; the status API can listen"),
        )),
        Err(_) => report.push(Check::warn(
            "API port",
            format!("{addr} is already in use; the status API may fail to start"),
            "Another xtminer (or another app) is listening. Stop it or change api.port.",
        )),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn check_privileges(_config: &Config, _report: &mut Report) {
    // No hugepages/MSR on this target: nothing to report or warn about.
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    // No libc dependency in xtminer's binary path beyond what nexus already
    // pulls; geteuid via libc (nexus depends on libc anyway). Only the
    // linux-gated check_privileges calls this.
    unsafe { libc::geteuid() == 0 }
}

/// What the user opted into at the end of the wizard.
#[derive(Debug, PartialEq, Eq)]
pub struct WizardTail {
    /// Run `--bench-sweep` after the wizard, at this many seconds per point.
    pub sweep_secs: Option<u64>,
    /// Hand off to a live mining session afterwards (re-exec of the same
    /// binary without --wizard; the caller implements the handoff).
    pub mine_now: bool,
}

/// Say so when a payout address the wizard was given does not decode as a
/// mainnet Tari address. It never re-asks and never stops the wizard: the pool
/// decides at login, and the user can fix the file later.
fn note_wallet_verdict(wallet: &str, coin: PayoutCoin) {
    let verdict = nexus::wallet::check_address(wallet, coin);
    if verdict.is_valid() {
        return;
    }
    println!("\nNote: this address does not check out as a mainnet Tari address:");
    println!("  {}", verdict.detail());
    println!("  {}", verdict.hint());
    println!("Mining still starts; the pool's login reply decides whether it accepts the address.");
}

/// Interactive first-run config: asks only what a beginner cannot guess,
/// fills everything else from `Config::default()`, writes `path` atomically,
/// and refuses to clobber an existing file.
///
/// At the end it offers (1) a `--bench-sweep` run (choice of 10/20/30 s per
/// point, Enter = skip) and (2) handing off to a live mining session after
/// the sweep (`[y/N]`, default N). The mine-now offer is gated on stdin
/// being an interactive terminal: a piped/scripted wizard run can never
/// start a session, whatever its input contains.
///
/// Returns the user's choices; the caller runs the sweep and implements the
/// mining handoff. The wizard itself never mines and never execs.
pub fn run_wizard(reader: &mut dyn BufRead, path: &str) -> Result<WizardTail, String> {
    let cfg_path = std::path::Path::new(path);
    if cfg_path.exists() {
        return Err(format!(
            "{} already exists; the wizard never overwrites a live config.\nDelete it first if you truly want to start over.",
            cfg_path.display()
        ));
    }

    println!("xtminer first-run setup");
    println!("-----------------------");
    println!("This writes {} with the settings a new miner needs;", path);
    println!("everything else keeps safe defaults. Press Enter to accept a default.\n");

    let mode = onboard::ask_with(
        reader,
        "How do you get work? [1] a mining pool directly (stratum), [2] xmrig_proxy on a local node",
        "1",
    );
    let mut config = Config::default();
    {
        let pool = &mut config.pools[0];
        if mode.trim() == "2" {
            pool.work_source = "proxy".to_string();
            // xmrig_proxy speaks HTTP: reqwest rejects a bare host:port at
            // request construction, so the stored URL must carry
            // a scheme. Normalize whatever the user typed; Config::load does
            // the same for hand-edited configs.
            let proxy_url = onboard::ask_with(
                reader,
                "xmrig_proxy URL (host:port or full http:// URL)",
                "http://127.0.0.1:18085",
            );
            pool.url = if proxy_url.contains("://") {
                proxy_url
            } else {
                format!("http://{proxy_url}")
            };
            // Proxy wallets: empty means the node's own configured address.
            println!("Proxy payout wallet (empty = the node operator's configured address, ");
            println!("that donates your shares to them; set YOUR wallet unless you mean to).");
            pool.wallet_address = onboard::ask_with(reader, "Payout wallet", "");
            if !pool.wallet_address.trim().is_empty() {
                note_wallet_verdict(&pool.wallet_address, payout_coin(&pool.algorithm));
            }
        } else {
            pool.work_source = "stratum".to_string();
            // Default is a live mainnet stratum pool (LuckyPool's Tari port):
            // the same endpoint config-sample.toml documents. A beginner who
            // presses Enter gets work out of the box; only the wallet is
            // personal and stays required.
            pool.url = onboard::ask_with(
                reader,
                "Stratum pool endpoint (host:port)",
                "ca.lproute.com:9118",
            );
            // The wallet is the one answer the miner cannot produce for the
            // user, so name its shape and the two usual sources before asking.
            println!(
                "A payout address is a Tari address: a long base58 string starting\n\
                 with 12 (or a tari: URI). Tari Universe includes a wallet, and an\n\
                 exchange that lists XTM can withdraw to one."
            );
            pool.wallet_address = onboard::ask_required(reader, "Your payout wallet address");
            note_wallet_verdict(&pool.wallet_address, payout_coin(&pool.algorithm));
            pool.worker_id =
                onboard::ask_with(reader, "Rig name (shown on pool stats pages)", "XTMiner");
        }
    }

    // Donations: the default is 1% of mining time, split between the
    // developers and the Tari community. Say so here rather than only in the
    // startup block, and let the first run change or drop it.
    let donation = onboard::ask_with(
        reader,
        "Donation percent (1 = one percent of mining time, shared by the developers \
         and the Tari community; 0 = off)",
        "1",
    );
    match donation.trim().parse::<f64>() {
        Ok(pct) if (0.0..=100.0).contains(&pct) => config.donations.percent = pct,
        _ => println!(
            "Not a percentage in 0..100; keeping {}%.",
            config.donations.percent
        ),
    }

    // Serialize the full config: the wizard output is the same schema the
    // miner loads, so `xtminer --check` can immediately validate it.
    let toml_text =
        toml::to_string_pretty(&config).map_err(|e| format!("failed to serialize config: {e}"))?;
    onboard::write_config_atomic(cfg_path, &toml_text)?;

    println!("\nWrote {}.", path);

    // First-run tuning offer: the same menu the miner shows on first load
    // when no verdict exists. Answer is returned to the caller, which runs
    // the sweep (the wizard itself never mines).
    let sweep_secs = {
        let (brand, physical, logical) = crate::numa::topology_fingerprint();
        if !brand.is_empty() && logical >= 1 {
            let header = format!(
                "Optional, recommended once: let xtminer measure this CPU and pick\n\
                 its best number of mining VMs. The count is written into {path} as\n\
                 [tuning] and applied automatically on later runs. This will fully\n\
                 occupy the CPU while it measures.\n"
            );
            print!("{}", crate::sweep_menu_text(physical, logical, &header));
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            crate::sweep_choice_for(&line)
        } else {
            None
        }
    };

    // Mine-now offer: hands off to a live session after this (and after the
    // sweep, if chosen). Default NO; only an interactive terminal can opt in,
    // so piped or scripted wizard runs can never start a session.
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let mine_now = if interactive {
        println!();
        println!(
            "Start mining right away{}? [y/N]",
            if sweep_secs.is_some() {
                " (after the sweep)"
            } else {
                ""
            }
        );
        println!(
            "Note: full hashrate wants root/Administrator (huge pages, MSR); \
             mining without them works at a lower rate."
        );
        print!("Answer [y/N]: ");
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    } else {
        false
    };

    if !mine_now {
        println!("Next: run  xtminer --check  to verify this machine is ready to mine.");
        println!("Then:  xtminer -c {path}  to start mining.");
    }
    // Shares show up in minutes, money does not: pools pay when the balance
    // reaches their minimum. Saying so here stops a working miner from being
    // read as a broken one during the first quiet days.
    println!(
        "Pools pay out when your balance reaches their minimum, which on a desktop\n\
         CPU can take days; a zero balance in the first days is normal."
    );
    Ok(WizardTail {
        sweep_secs,
        mine_now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ConfigLoad};

    #[test]
    fn check_flags_missing_wallet_on_stratum_only() {
        let mut c = Config::default();
        c.pools[0].work_source = "stratum".to_string();
        c.pools[0].url = "127.0.0.1:19999".to_string(); // closed port → fail, no network need
        c.pools[0].wallet_address = String::new();
        let r = run_check(&c, 4);
        let wallet_fail = r
            .checks
            .iter()
            .any(|k| k.name == "wallet" && k.status == nexus::onboard::Status::Fail);
        assert!(wallet_fail);

        c.pools[0].wallet_address = nexus::donation::DEVELOPERS_ADDRESS.to_string();
        let r = run_check(&c, 4);
        let wallet_ok = r
            .checks
            .iter()
            .any(|k| k.name == "wallet" && k.status == nexus::onboard::Status::Pass);
        assert!(wallet_ok);
    }

    #[test]
    fn check_reads_the_coin_from_the_pool_algorithm() {
        // xtminer mines both coins, so the wallet row follows the pool's
        // configured algorithm instead of assuming Tari.
        let monero = format!("4{}", "A".repeat(94));
        let mut c = Config::default();
        c.pools[0].work_source = "stratum".to_string();
        c.pools[0].url = "127.0.0.1:19999".to_string();
        c.pools[0].algorithm = "rx/0".to_string();
        c.pools[0].wallet_address = monero.clone();

        let r = run_check(&c, 4);
        let wallet = r
            .checks
            .iter()
            .find(|k| k.name == "wallet")
            .expect("wallet row");
        assert_eq!(
            wallet.status,
            nexus::onboard::Status::Pass,
            "detail: {}",
            wallet.detail
        );
        assert!(
            wallet.detail.contains("Monero"),
            "detail: {}",
            wallet.detail
        );

        // The same address on a Tari pool is the wrong coin.
        c.pools[0].algorithm = "rx/tari".to_string();
        let r = run_check(&c, 4);
        let wallet = r
            .checks
            .iter()
            .find(|k| k.name == "wallet")
            .expect("wallet row");
        assert_eq!(wallet.status, nexus::onboard::Status::Warn);
        assert!(
            wallet.detail.contains("pays Tari"),
            "detail: {}",
            wallet.detail
        );

        // And a Tari address on a Monero pool likewise.
        c.pools[0].algorithm = "rx/0".to_string();
        c.pools[0].wallet_address = nexus::donation::DEVELOPERS_ADDRESS.to_string();
        let r = run_check(&c, 4);
        let wallet = r
            .checks
            .iter()
            .find(|k| k.name == "wallet")
            .expect("wallet row");
        assert_eq!(wallet.status, nexus::onboard::Status::Warn);
        assert!(
            wallet.detail.contains("pays Monero"),
            "detail: {}",
            wallet.detail
        );
    }

    #[test]
    fn check_warns_on_a_broken_wallet_without_failing_the_run() {
        // One wrong character is the mistake the checksum exists for, and the
        // pool's login reply is still the real gate: the row must be a warning
        // and the report must stay free of failures.
        let address = nexus::donation::DEVELOPERS_ADDRESS;
        let broken = format!("{}{}", &address[..40], &address[41..]);

        let mut c = Config::default();
        c.pools[0].work_source = "stratum".to_string();
        c.pools[0].url = "127.0.0.1:19999".to_string();
        c.pools[0].wallet_address = broken;

        let r = run_check(&c, 4);
        let wallet = r
            .checks
            .iter()
            .find(|k| k.name == "wallet")
            .expect("wallet row");
        assert_eq!(wallet.status, nexus::onboard::Status::Warn);
        assert!(
            wallet.detail.contains("pools[0]"),
            "detail: {}",
            wallet.detail
        );
        assert!(!wallet.hint.is_empty());
        // The closed test endpoint fails on its own; the address must not add
        // a second failure.
        assert!(
            !r.checks
                .iter()
                .any(|k| k.name == "wallet" && k.status == nexus::onboard::Status::Fail),
            "a malformed address must not fail the pre-flight"
        );
    }

    #[test]
    fn check_reports_unreachable_endpoint_as_fail() {
        let mut c = Config::default();
        c.pools[0].url = "127.0.0.1:1".to_string(); // port 1: nothing listens
        let r = run_check(&c, 4);
        assert!(r.failures() >= 1);
        assert!(r.render().contains("did not accept a connection"));
    }

    #[test]
    fn check_validates_pool_chain() {
        let mut c = Config::default();
        c.pools.push(crate::config::PoolEntry {
            url: "http://127.0.0.1:1".to_string(),
            ..crate::config::PoolEntry::default()
        });
        // Two enabled pools disagreeing on algorithm → validate_pools error.
        c.pools[0].algorithm = "rx/tari".to_string();
        c.pools[1].algorithm = "not-an-algo".to_string();
        let r = run_check(&c, 4);
        assert!(r
            .checks
            .iter()
            .any(|k| k.name == "config" && k.status == nexus::onboard::Status::Fail));
    }

    #[test]
    fn wizard_writes_parseable_config_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let path_s = path.to_str().unwrap().to_string();

        // The trailing empty lines answer the donation question (Enter = the
        // 1% default), the sweep offer (Enter = skip) and the mine-now offer
        // (Enter = N; piped input cannot mine anyway, because the TTY gate
        // forces mine_now = false).
        let input = b"1\npool.example:3333\ntari:wallet\nMyRig\n\n\n\n";
        let tail = run_wizard(&mut &input[..], &path_s).expect("wizard should succeed");
        assert_eq!(
            tail,
            WizardTail {
                sweep_secs: None,
                mine_now: false,
            },
            "Enter must skip both offers"
        );

        // What it wrote must round-trip through the real Config parser with
        // the answers in the right slots.
        let cfg = match Config::load(&path_s) {
            ConfigLoad::Loaded(c) => c,
            other => panic!("wizard output did not parse: {other:?}"),
        };
        assert_eq!(cfg.pools[0].work_source, "stratum");
        assert_eq!(cfg.pools[0].url, "pool.example:3333");
        assert_eq!(cfg.pools[0].wallet_address, "tari:wallet");
        assert_eq!(cfg.pools[0].worker_id, "MyRig");
        assert_eq!(cfg.donations.percent, 1.0);

        // Second run must refuse (never clobber a live config).
        let err = run_wizard(&mut &b"1\npool.example:3333\nw\n"[..], &path_s).unwrap_err();
        assert!(err.contains("already exists"));
    }

    #[test]
    fn wizard_offer_accepts_sweep_choice() {
        // An existing file errors before the question; use a fresh dir.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let path_s = path.to_str().unwrap().to_string();
        // Answering "2" opts into a 20 s-per-point post-wizard sweep; the
        // caller (main) runs it. The final "\n" answers the mine-now offer
        // (N), and a piped run can never mine regardless.
        let input = b"1\npool.example:3333\ntari:wallet\nMyRig\n\n2\n\n";
        let tail = run_wizard(&mut &input[..], &path_s).expect("wizard should succeed");
        assert_eq!(
            tail,
            WizardTail {
                sweep_secs: Some(20),
                mine_now: false,
            }
        );
    }

    #[test]
    fn wizard_mine_now_never_fires_without_a_tty() {
        // The automation risk: a scripted wizard that answers
        // "y" to the mine-now question must still not start a session: the
        // TTY gate wins over the answer. (These tests run piped, so stdin is
        // not a terminal.)
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let path_s = path.to_str().unwrap().to_string();
        let input = b"1\npool.example:3333\ntari:wallet\nMyRig\n\n\ny\n";
        let tail = run_wizard(&mut &input[..], &path_s).expect("wizard should succeed");
        assert!(
            !tail.mine_now,
            "piped input answered 'y' but must never mine"
        );
        assert_eq!(tail.sweep_secs, None);
    }

    #[test]
    fn wizard_defaults_are_runnable_endpoints() {
        // Pressing Enter everywhere must yield URLs the
        // miner can actually use: a live stratum pool for mode 1 (LuckyPool),
        // and an http://-prefixed proxy URL for mode 2 (reqwest rejects bare
        // host:port at request construction). Bare host:port input in mode 2
        // must be stored with the scheme added.
        let dir = tempfile::tempdir().unwrap();

        // Mode 1: Enter on the pool prompt -> the LuckyPool default; wallet stays
        // required (typed); worker/sweep/mine-now all Enter.
        let path1 = dir.path().join("c1.toml");
        let input = b"1\n\ntari:wallet\n\n0\n\n";
        run_wizard(&mut &input[..], path1.to_str().unwrap()).expect("wizard ok (mode 1)");
        let cfg = match Config::load(path1.to_str().unwrap()) {
            ConfigLoad::Loaded(c) => c,
            other => panic!("wizard output did not parse: {other:?}"),
        };
        assert_eq!(cfg.pools[0].work_source, "stratum");
        assert_eq!(cfg.pools[0].url, "ca.lproute.com:9118");
        // The donation answer reaches the config: 0 turns it off.
        assert_eq!(cfg.donations.percent, 0.0);
        assert_eq!(cfg.pools[0].worker_separator, ".");

        // Mode 2: bare host:port input → stored with an http:// scheme.
        let path2 = dir.path().join("c2.toml");
        let input = b"2\n192.168.1.5:18085\ntari:wallet\n\n\n\n";
        run_wizard(&mut &input[..], path2.to_str().unwrap()).expect("wizard ok (mode 2)");
        let cfg = match Config::load(path2.to_str().unwrap()) {
            ConfigLoad::Loaded(c) => c,
            other => panic!("wizard output did not parse: {other:?}"),
        };
        assert_eq!(cfg.pools[0].work_source, "proxy");
        assert_eq!(cfg.pools[0].url, "http://192.168.1.5:18085");

        // Mode 2 all-Enter → the default proxy URL carries a scheme too.
        let path3 = dir.path().join("c3.toml");
        let input = b"2\n\n\n\n\n\n";
        run_wizard(&mut &input[..], path3.to_str().unwrap()).expect("wizard ok (mode 2 defaults)");
        let cfg = match Config::load(path3.to_str().unwrap()) {
            ConfigLoad::Loaded(c) => c,
            other => panic!("wizard output did not parse: {other:?}"),
        };
        assert_eq!(cfg.pools[0].url, "http://127.0.0.1:18085");
    }
}
