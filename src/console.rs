// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Curated console output shared by both drivers (proxy and stratum).
//!
//! Console output is curated eprintln! only (nexus::logging): tracing is
//! file-only, so these helpers write the console themselves (plain when
//! stderr is not a tty, styled when it is) and keep a tracing companion so
//! the file stays detailed. One line per sink, never two on either. The red
//! variants are split by severity: `warn_red` for bad events that don't stop
//! mining (a rejected share or block), `error_red` for events that disrupt it
//! (the proxy connection is gone).
//!
//! SGR color taxonomy: every `stderr_colored` code in this crate belongs to
//! one of these classes:
//! - `1;32` bold green: accepted or submitted work events (share or block).
//! - `1;31` bold red: failure events that touch mining (rejected share or
//!   block, proxy connection lost), never for status lines.
//! - `32` plain green: startup tuning OK (MSR applied, huge pages active).
//! - `1;33` bold amber: degraded or blocked states, i.e. tuning failures and
//!   runtime fallbacks (mining without huge pages): visible, not alarming.
//! - `2` dim: low-priority status (off by config, kernel limitations).
//! - `1` bold: structural headers (section titles, SOLUTION FOUND, BENCH).
//! - `1;34`/`34` blue: donation info. `1;35` magenta: first-run note.

/// Console: dim line. File: info entry.
pub fn info_dim(line: &str) {
    nexus::logging::stderr_colored(line, "2");
    tracing::info!("{}", line);
}

/// Console: bold line. File: info entry.
pub fn info_bold(line: &str) {
    nexus::logging::stderr_colored(line, "1");
    tracing::info!("{}", line);
}

/// Console: styled line (e.g. green for a submitted block). File: info entry.
pub fn info_highlight(line: &str, code: &str) {
    nexus::logging::stderr_colored(line, code);
    tracing::info!("{}", line);
}

/// Console: bold red line. File: warn entry, for a bad event that does not
/// stop mining (a rejected share or block).
pub fn warn_red(line: &str) {
    nexus::logging::stderr_colored(line, "1;31");
    tracing::warn!("{}", line);
}

/// Console: bold red line. File: error entry, for an event that disrupts
/// mining (e.g. the proxy connection is gone).
pub fn error_red(line: &str) {
    nexus::logging::stderr_colored(line, "1;31");
    tracing::error!("{}", line);
}

/// Console + file: a section title in the startup banner.
pub fn print_section(title: &str) {
    info_bold(title);
}

/// Console + file: an indented `label: value` line in the startup banner.
pub fn print_info(label: &str, value: &str) {
    let line = format!("  {label}: {value}");
    nexus::logging::stderr_colored(&line, "");
    tracing::info!("{}", line);
}
