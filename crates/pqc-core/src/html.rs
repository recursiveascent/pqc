//! Self-contained HTML reports, on one machine or a fleet: a worklist for the
//! operator.
//!
//! Pure functions of their arguments: no clock, I/O, or external assets. All
//! dynamic strings are HTML-escaped.

use crate::discover::{is_legacy_local, is_own_listener};
use crate::evidence::{Role, Snapshot};
use crate::fleet::{
    FleetIssue, FleetReport, HostIssue, HostStatus, HostStatusRow, KeyAcceptor, KnownHostLink, KnownHostStatus, PIN_ACTIVE,
    PIN_RETIRED, SHARED_KEY, SharedKeyJoin, age_text, join_issue_id, render_fleet_prompt,
};
use crate::policy::{Assessment, Finding, Gate, GateStatus};
use crate::report::{
    Domain, Issue, Report, Section, alg_name, issue_prompt, issues_prompt, plural, severity_word, ssh_fingerprint, step_segments,
};
use crate::scope::{Mode, Target, Transport};
use crate::{H, Tier, Verdict};
use std::fmt::Write as _;

/// Delta compared with the previous snapshot of the same target set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SinceLast {
    pub snapshot_id: i64,
    pub captured_at: i64,
    pub fixed: usize,
    pub new: usize,
    pub unobserved: usize,
}

/// Display metadata supplied by the caller (CLI or host app).
#[derive(Clone, Debug, Default)]
pub struct HtmlOptions<'a> {
    pub snapshot_id: i64,
    pub captured_at: i64,
    pub targets_label: &'a [String],
    pub notes: &'a [String],
    pub since_last: Option<SinceLast>,
}

/// An issue with its number, which is also the argument to `pqc prompt`.
type Numbered<'a> = (usize, &'a Issue);

/// Evidence lines shown before the rest fold away.
const FOUND_VISIBLE: usize = 6;
const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const PROFILES_URL: &str = concat!(env!("CARGO_PKG_REPOSITORY"), "#policy-profiles-and-core-rules");
const AUTO_NOTE: &str = "Config changes and upgrades. No keys to distribute.";
const OPERATOR_NOTE: &str = "Key, certificate or data changes to coordinate.";
const GIT_SHA: Option<&str> = option_env!("PQC_GIT_SHA");

/// Render a standalone HTML5 report for an operator assessment.
pub fn render_html(
    snapshot: &Snapshot,
    assessment: &Assessment,
    report: &Report,
    gate: &Gate,
    opts: &HtmlOptions<'_>,
) -> String {
    let mut o = String::with_capacity(64 * 1024);

    let targets = target_names(snapshot, opts.targets_label);
    let show_targets = opts.targets_label.len() > 1;

    let (accepted, current): (Vec<Numbered>, Vec<Numbered>) =
        report.issues.iter().enumerate().map(|(i, issue)| (i + 1, issue)).partition(|(_, issue)| issue.accepted(gate));
    let in_section = |s: Section| -> Vec<Numbered> { current.iter().copied().filter(|(_, i)| i.section() == s).collect() };
    let auto = in_section(Section::Automatic);
    let operator = in_section(Section::OperatorAction);
    let check = in_section(Section::CheckManually);
    let waiting = in_section(Section::WaitingOnOthers);
    let fix = auto.len() + operator.len();

    let (not_root, notes): (Vec<&String>, Vec<&String>) = opts.notes.iter().partition(|n| n.starts_with("Not running as root"));

    open_page(&mut o, &format!("pqc report: {}", targets.join(", ")));
    o.push_str("<div class=\"page\">\n<header>\n");

    // Verdict
    write_verdict(&mut o, gate.status, &headline(report, gate, fix, &targets));

    // Counts
    if !report.issues.is_empty() {
        o.push_str("<div class=\"bar\"><p>");
        let counts = [
            ("sec-auto", &auto, "automatic"),
            ("sec-operator", &operator, "operator action"),
            ("sec-check", &check, "to check"),
            ("sec-waiting", &waiting, "waiting on others"),
            ("sec-accepted", &accepted, "accepted"),
        ];
        let links: Vec<String> = counts
            .iter()
            .filter(|(_, items, _)| !items.is_empty())
            .map(|(id, items, label)| format!("<a href=\"#{id}\">{} {label}</a>", items.len()))
            .collect();
        o.push_str(&links.join(" · "));
        o.push_str("</p><button type=\"button\" class=\"link js-only\" id=\"expand-toggle\">Expand all</button></div>\n");
    } else if gate.status == GateStatus::Pass {
        let _ = writeln!(o, "<div class=\"bar\"><p>{}</p></div>", plural(report.ok, "check OK", "checks OK"));
    }

    // Metadata
    let _ = write!(
        o,
        "<p class=\"meta\">Check #{} · {} · <a href=\"{PROFILES_URL}\">{}</a>",
        opts.snapshot_id,
        format_utc(opts.captured_at),
        assessment.profile.as_str()
    );
    if gate.strict {
        o.push_str(" · strict");
    }
    if !gate.accepted.is_empty() {
        let _ = write!(o, " · {}", plural(gate.accepted.len(), "active waiver", "active waivers"));
    }
    if !gate.expired.is_empty() {
        let _ = write!(o, " · <span class=\"v-partial\">{}</span>", plural(gate.expired.len(), "expired waiver", "expired waivers"));
    }
    if let Some(s) = &opts.since_last {
        let changes: Vec<String> = [(s.fixed, "fixed"), (s.new, "new"), (s.unobserved, "no longer observed")]
            .iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, what)| format!("{n} {what}"))
            .collect();
        if !changes.is_empty() {
            let _ = write!(o, " · Since check #{}: {}", s.snapshot_id, changes.join(", "));
        }
    }
    o.push_str("</p>\n");

    // Coverage, which qualifies the verdict
    let mut missed: Vec<String> = vec![];
    if !not_root.is_empty() {
        missed.push("not run as root".into());
    }
    if report.unreadable > 0 {
        missed.push(format!("{} unreadable", plural(report.unreadable, "private file", "private files")));
    }
    let root_helps = !missed.is_empty();
    if !report.unchecked.is_empty() {
        missed.push(format!("<a href=\"#sec-could-not-check\">{} could not run</a>", plural(report.unchecked.len(), "check", "checks")));
    }
    if !missed.is_empty() {
        let _ = write!(o, "<p class=\"meta\">Partial view: {}.", missed.join("; "));
        if root_helps {
            o.push_str(" Run <code>sudo pqc</code>");
        }
        o.push_str("</p>\n");
    }
    o.push_str("</header>\n<main>\n");

    // Issues to fix
    let write_row = |o: &mut String, (n, item): Numbered, with_prompt: bool| {
        let prompt = with_prompt.then(|| issue_prompt(item, assessment.profile, Some(opts.snapshot_id)));
        write_issue(o, n, item, prompt.as_deref(), with_prompt && fix == 1, show_targets);
    };
    for (slug, heading, note, items) in [
        ("auto", "Automatic fixes", AUTO_NOTE, &auto),
        ("operator", "Operator action", OPERATOR_NOTE, &operator),
    ] {
        if items.is_empty() {
            continue;
        }
        let _ = write!(o, "<section class=\"group\" id=\"sec-{slug}\">\n<div class=\"head\">");
        write_heading(&mut o, heading, items.len(), note);
        let _ = write!(o, "<button type=\"button\" class=\"btn copy\" data-from=\"prompt-{slug}\">Copy agent prompt</button></div>\n<pre id=\"prompt-{slug}\" class=\"no-print\" hidden>");
        let issues: Vec<&Issue> = items.iter().map(|(_, i)| *i).collect();
        write_escaped(&mut o, &issues_prompt(&issues, assessment.profile, Some(opts.snapshot_id), Some(&targets.join(", "))));
        o.push_str("</pre>\n");
        for &item in items {
            write_row(&mut o, item, true);
        }
        o.push_str("</section>\n");
    }
    if fix > 0 {
        o.push_str("<p class=\"meta\">When finished, re-run the pqc command that made this report.</p>\n");
    }

    // Everything else
    if !check.is_empty() {
        o.push_str("<section class=\"group quiet\" id=\"sec-check\">\n<div class=\"head\">");
        write_heading(&mut o, "Check manually", check.len(), "May not be in use.");
        o.push_str("</div>\n");
        for &item in &check {
            write_row(&mut o, item, false);
        }
        o.push_str("</section>\n");
    }
    for (id, heading, note, items, open) in [
        ("sec-waiting", "Waiting on others", "Nothing to change yet.", &waiting, gate.strict),
        ("sec-accepted", "Accepted risks", "", &accepted, false),
    ] {
        if items.is_empty() {
            continue;
        }
        open_fold(&mut o, id, heading, Some(items.len()), note, open);
        for &item in items {
            write_row(&mut o, item, false);
        }
        o.push_str("</details>\n");
    }
    if !report.unchecked.is_empty() || !notes.is_empty() {
        let heading = if report.unchecked.is_empty() { "Notes" } else { "Could not check" };
        open_fold(&mut o, "sec-could-not-check", heading, None, "", gate.status == GateStatus::Partial);
        o.push_str("<ul class=\"plain\">\n");
        for u in &report.unchecked {
            o.push_str("<li>");
            write_escaped(&mut o, u);
            o.push_str("</li>\n");
        }
        for note in notes {
            o.push_str("<li>");
            write_rich_text(&mut o, note);
            o.push_str("</li>\n");
        }
        o.push_str("</ul>\n</details>\n");
    }
    write_appendix(&mut o, snapshot, assessment);
    o.push_str("</main>\n");

    close_page(&mut o, "");
    o
}

/// What to call the machines in a report. The caller may not know the name of
/// the one that was scanned.
fn target_names(snapshot: &Snapshot, labels: &[String]) -> Vec<String> {
    const UNNAMED: &str = "this machine";
    let local = snapshot.targets.iter().find(|t| t.local.is_some() && !is_legacy_local(&t.id)).map(|t| t.id.as_str());
    let mut names: Vec<String> = if labels.is_empty() {
        // A named machine's listeners are part of it.
        let shown = snapshot.targets.iter().filter(|t| local.is_none() || !is_own_listener(t));
        shown.map(|t| t.id.clone()).collect()
    } else {
        labels.iter().map(|l| if l == UNNAMED { local.unwrap_or(l).to_string() } else { l.clone() }).collect()
    };
    if names.is_empty() {
        names.push(UNNAMED.into());
    }
    names
}

/// Start a document, up to the top of its body.
fn open_page(o: &mut String, title: &str) {
    o.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    o.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>");
    write_escaped(o, title);
    o.push_str("</title>\n<style>\n");
    o.push_str(STYLESHEET);
    o.push_str("</style>\n</head>\n<body>\n");
    o.push_str(SYMBOLS);
}

/// The footer, and the end of the page and document.
fn close_page(o: &mut String, script: &str) {
    let _ = write!(o, "<footer class=\"no-print\"><span>Made by <a href=\"{REPO_URL}\">pqc</a>");
    if let Some(sha) = GIT_SHA.filter(|s| !s.is_empty()) {
        let short = sha.get(..7).unwrap_or(sha);
        o.push_str(" · <a href=\"");
        write_escaped(o, REPO_URL);
        o.push_str("/commit/");
        write_escaped(o, sha);
        o.push_str("\"><code>");
        write_escaped(o, short);
        o.push_str("</code></a>");
    }
    o.push_str("</span>");
    o.push_str("<button type=\"button\" class=\"link js-only\" id=\"theme-toggle\">Dark mode</button>");
    o.push_str("<button type=\"button\" class=\"link js-only\" id=\"print\">Print</button></footer>\n");
    o.push_str("<div class=\"vh\" role=\"status\" aria-live=\"polite\" id=\"copy-status\"></div>\n</div>\n<script>\n");
    o.push_str(SCRIPT);
    o.push_str(script);
    o.push_str("</script>\n</body>\n</html>\n");
}

fn write_verdict(o: &mut String, status: GateStatus, headline: &str) {
    let (class, word) = match status {
        GateStatus::Pass => ("pass", "PASS"),
        GateStatus::Fail => ("fail", "FAIL"),
        GateStatus::Partial => ("partial", "INCOMPLETE"),
    };
    let _ = write!(o, "<h1><span class=\"v-{class}\">{word}</span> ");
    write_escaped(o, headline);
    o.push_str("</h1>\n");
}

/// The sentence after the verdict word. Only a passing gate may say that
/// there is nothing to fix.
fn headline(report: &Report, gate: &Gate, fix: usize, targets: &[String]) -> String {
    let on = match targets {
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [first, rest @ ..] => format!("{first} and {} more", rest.len()),
        [] => "this machine".into(),
    };
    let to_fix = plural(fix, "issue to fix", "issues to fix");
    match (gate.status, fix) {
        (GateStatus::Partial, 0) => format!("Some checks could not run on {on}"),
        (GateStatus::Partial, _) => format!("{to_fix} on {on}; some checks could not run"),
        (GateStatus::Fail, 0) => {
            let open = report.issues.iter().filter(|i| i.findings.iter().any(|f| gate.open.contains(f) || gate.expired.contains(f))).count();
            format!("{} on {on}", plural(open, "open issue", "open issues"))
        }
        (GateStatus::Fail, _) => format!("{to_fix} on {on}"),
        (GateStatus::Pass, 0) => format!("Nothing to fix on {on}"),
        (GateStatus::Pass, _) => format!("{} on {on}", plural(fix, "optional fix", "optional fixes")),
    }
}

// ---- fleet ----

/// Render a standalone HTML5 report on a fleet. Of `opts`, only the notes and,
/// if set, the time apply.
pub fn render_fleet_html(report: &FleetReport, opts: &HtmlOptions<'_>) -> String {
    let mut o = String::with_capacity(64 * 1024);
    let gate = &report.gate;
    let (accepted, current): (Vec<&FleetIssue>, Vec<&FleetIssue>) = report.issues.iter().partition(|i| i.accepted());
    let in_section = |s: Section| -> Vec<&FleetIssue> { current.iter().copied().filter(|i| i.section() == s).collect() };
    let auto = in_section(Section::Automatic);
    let operator = in_section(Section::OperatorAction);
    let check = in_section(Section::CheckManually);
    let waiting = in_section(Section::WaitingOnOthers);

    let hosts = plural(gate.total_hosts, "host", "hosts");
    open_page(&mut o, &format!("pqc fleet report: {hosts}"));
    o.push_str("<div class=\"page\">\n<header>\n");
    write_verdict(&mut o, gate.status, &fleet_headline(report, auto.len() + operator.len()));

    let counts = [
        ("sec-auto", auto.len(), "automatic"),
        ("sec-operator", operator.len(), "operator action"),
        ("sec-check", check.len(), "to check"),
        ("sec-waiting", waiting.len(), "waiting on others"),
        ("sec-accepted", accepted.len(), "accepted"),
    ];
    if !report.issues.is_empty() {
        let links: Vec<String> =
            counts.iter().filter(|c| c.1 > 0).map(|(id, n, label)| format!("<a href=\"#{id}\">{n} {label}</a>")).collect();
        let _ = writeln!(
            o,
            "<div class=\"bar\"><p class=\"all-hosts\">{}</p><button type=\"button\" class=\"link js-only\" id=\"expand-toggle\">Expand all</button></div>",
            links.join(" · ")
        );
    }
    let at = if opts.captured_at > 0 { opts.captured_at } else { report.as_of };
    let _ = write!(o, "<p class=\"meta\">{} · <a href=\"{PROFILES_URL}\">{}</a>", format_utc(at), report.profile.as_str());
    if report.strict {
        o.push_str(" · strict");
    }
    let _ = write!(o, " · {hosts}");
    let totals = [
        (gate.failing_hosts, "failing"),
        (gate.stale_hosts, "stale"),
        (gate.incomplete_hosts, "incomplete"),
    ];
    for (n, what) in totals.iter().filter(|(n, _)| *n > 0) {
        let _ = write!(o, ", {n} {what}");
    }
    if report.redacted {
        o.push_str(" · key relationships between hosts left out");
    }
    o.push_str("</p>\n</header>\n<main>\n");

    write_host_matrix(&mut o, &report.hosts);
    for (slug, heading, note, items) in
        [("auto", "Automatic fixes", AUTO_NOTE, &auto), ("operator", "Operator action", OPERATOR_NOTE, &operator)]
    {
        if items.is_empty() {
            continue;
        }
        let _ = write!(o, "<section class=\"group\" id=\"sec-{slug}\">\n<div class=\"head\">");
        write_heading(&mut o, heading, items.len(), note);
        let ids: Vec<H> = items.iter().map(|i| i.id.clone()).collect();
        let prompt = render_fleet_prompt(report, &ids, None, false).unwrap_or_default();
        let _ = write!(o, "<button type=\"button\" class=\"btn copy all-hosts\" data-from=\"prompt-{slug}\">Copy agent prompt</button></div>\n<pre id=\"prompt-{slug}\" class=\"no-print\" hidden>");
        write_escaped(&mut o, &prompt);
        o.push_str("</pre>\n");
        for i in items {
            write_fleet_issue(&mut o, report, i, true);
        }
        o.push_str("</section>\n");
    }
    if !check.is_empty() {
        o.push_str("<section class=\"group quiet\" id=\"sec-check\">\n<div class=\"head\">");
        write_heading(&mut o, "Check manually", check.len(), "May not be in use.");
        o.push_str("</div>\n");
        for i in &check {
            write_fleet_issue(&mut o, report, i, false);
        }
        o.push_str("</section>\n");
    }
    for (id, heading, note, items, open) in [
        ("sec-waiting", "Waiting on others", "Nothing to change yet.", &waiting, report.strict),
        ("sec-accepted", "Accepted risks", "", &accepted, false),
    ] {
        if items.is_empty() {
            continue;
        }
        open_fold(&mut o, id, heading, Some(items.len()), note, open);
        for i in items {
            write_fleet_issue(&mut o, report, i, false);
        }
        o.push_str("</details>\n");
    }
    write_shared_keys(&mut o, report);
    write_known_hosts(&mut o, report);
    if !opts.notes.is_empty() {
        open_fold(&mut o, "sec-notes", "Notes", None, "", false);
        o.push_str("<ul class=\"plain\">\n");
        for note in opts.notes {
            o.push_str("<li>");
            write_rich_text(&mut o, note);
            o.push_str("</li>\n");
        }
        o.push_str("</ul>\n</details>\n");
    }
    o.push_str("</main>\n");
    close_page(&mut o, FILTER_SCRIPT);
    o
}

fn fleet_headline(report: &FleetReport, fix: usize) -> String {
    let total = report.gate.total_hosts;
    let hosts = plural(total, "host", "hosts");
    let unsure = report.hosts.iter().filter(|h| !matches!(h.status, HostStatus::Pass | HostStatus::Fail)).count();
    let to_fix = plural(fix, "issue to fix", "issues to fix");
    let need = if unsure == 1 { "needs" } else { "need" };
    match (report.gate.status, fix) {
        _ if total == 0 => "No hosts in the fleet".into(),
        (GateStatus::Partial, 0) => format!("{unsure} of {hosts} {need} a complete, recent scan"),
        (GateStatus::Partial, _) => format!("{to_fix}; {unsure} of {hosts} {need} a complete, recent scan"),
        (GateStatus::Fail, 0) => format!("Open findings on {} of {hosts}", report.gate.failing_hosts),
        (GateStatus::Fail, _) => format!("{to_fix}; {} of {hosts} failing", report.gate.failing_hosts),
        (GateStatus::Pass, 0) => format!("Nothing to fix on {hosts}"),
        (GateStatus::Pass, _) => format!("{} on {hosts}", plural(fix, "optional fix", "optional fixes")),
    }
}

/// A `data-hosts` attribute, by which the page can be filtered.
fn data_hosts<'a>(ids: impl IntoIterator<Item = &'a String>) -> String {
    let mut value = String::new();
    write_escaped(&mut value, &ids.into_iter().map(String::as_str).collect::<Vec<_>>().join(" "));
    format!(" data-hosts=\"{value}\"")
}

fn write_host_matrix(o: &mut String, hosts: &[HostStatusRow]) {
    if hosts.is_empty() {
        return;
    }
    o.push_str("<section class=\"hosts\" id=\"sec-hosts\">\n");
    if hosts.len() > 1 {
        o.push_str("<div class=\"pills js-only no-print\" role=\"group\" aria-label=\"Show one host\">");
        o.push_str("<button type=\"button\" class=\"pill\" data-filter=\"\" aria-pressed=\"true\">All hosts</button>");
        for h in hosts {
            o.push_str("<button type=\"button\" class=\"pill\" data-filter=\"");
            write_escaped(o, &h.host_id);
            o.push_str("\" aria-pressed=\"false\">");
            write_escaped(o, &h.host_id);
            o.push_str("</button>");
        }
        o.push_str("</div>\n");
    }
    o.push_str("<div class=\"table-wrap\"><table>\n<thead><tr><th>Host</th><th>Status</th><th>To fix</th><th>System</th><th>Seen from</th><th>Run as</th><th>Scanned</th><th>Problems</th></tr></thead>\n<tbody>\n");
    for h in hosts {
        let class = match h.status {
            HostStatus::Pass => "pass",
            HostStatus::Fail => "fail",
            HostStatus::Partial | HostStatus::Stale | HostStatus::Unreachable => "partial",
        };
        let _ = write!(o, "<tr{}><td>", data_hosts([&h.host_id]));
        write_escaped(o, &h.host_id);
        let _ = write!(o, "</td><td><strong class=\"v-{class}\">{}</strong></td><td>{}</td><td>", h.status.as_str(), h.actionable_count);
        write_escaped(o, &system(h));
        o.push_str("</td><td>");
        write_escaped(o, &h.vantage_label);
        let privilege = match h.is_root {
            Some(true) => "root",
            Some(false) => "non-root",
            None => "–",
        };
        let stale = if h.status == HostStatus::Stale { " — stale" } else { "" };
        let age = match h.age_secs {
            None => "never".into(),
            Some(s) if s < 60 => "just now".into(),
            Some(s) => format!("{} ago{stale}", age_text(s)),
        };
        let _ = write!(o, "</td><td>{privilege}</td><td>{age}</td><td class=\"loc\">");
        write_problems(o, h);
        o.push_str("</td></tr>\n");
    }
    o.push_str("</tbody>\n</table></div>\n</section>\n");
}

/// A host's OS and architecture.
fn system(h: &HostStatusRow) -> String {
    let name = |v: Result<serde_json::Value, _>| v.ok().and_then(|v| v.as_str().map(str::to_string));
    let (os, arch) = (name(serde_json::to_value(h.os)), name(serde_json::to_value(h.arch)));
    match (os, arch) {
        (Some(os), Some(arch)) => format!("{os}/{arch}"),
        _ => "–".into(),
    }
}

fn write_problems(o: &mut String, h: &HostStatusRow) {
    if let Some(e) = &h.last_error {
        o.push_str("Last attempt failed: ");
        write_escaped(o, e);
    }
    let list = |o: &mut String| {
        o.push_str("<ul class=\"plain\">");
        for g in &h.gaps {
            o.push_str("<li>");
            write_escaped(o, g);
            o.push_str("</li>");
        }
        o.push_str("</ul>");
    };
    match h.gaps.len() {
        0 => {}
        1 => list(o),
        n => {
            let _ = write!(o, "<details class=\"more\"><summary>{n} gaps</summary>");
            list(o);
            o.push_str("</details>");
        }
    }
}

/// An issue's display ID as part of an HTML ID.
fn short_id(i: &FleetIssue) -> &str {
    i.display_id.trim_start_matches('#')
}

fn write_fleet_issue(o: &mut String, report: &FleetReport, i: &FleetIssue, with_prompt: bool) {
    let mut chips = String::from("<span class=\"chips\">");
    for h in &i.hosts {
        chips.push_str("<span class=\"chip\">");
        write_escaped(&mut chips, &h.host_id);
        if h.accepted && !i.accepted() {
            chips.push_str(" (accepted)");
        }
        chips.push_str("</span>");
    }
    chips.push_str("</span>");
    let attrs = data_hosts(i.hosts.iter().map(|h| &h.host_id));
    open_issue(o, short_id(i), &attrs, &i.display_id, &i.title, i.lead(), &chips);

    let first = &i.hosts[0].issue;
    let same_steps = i.hosts.iter().all(|h| (&h.issue.fix, &h.issue.caution) == (&first.fix, &first.caution));
    if same_steps {
        write_steps(o, first);
    }
    match i.hosts.as_slice() {
        [one] => write_details(o, &one.issue),
        hosts => {
            o.push_str("<h4>Hosts</h4>\n");
            hosts.iter().for_each(|h| write_host_details(o, h, !same_steps));
        }
    }
    if with_prompt && let Ok(prompt) = render_fleet_prompt(report, std::slice::from_ref(&i.id), None, false) {
        let class = if i.hosts.len() > 1 { " all-hosts" } else { "" };
        write_prompt(o, short_id(i), class, &prompt);
    }
    o.push_str("</div>\n</details>\n");
}

fn write_host_details(o: &mut String, h: &HostIssue, steps: bool) {
    let _ = write!(o, "<details class=\"host\"{}><summary>", data_hosts([&h.host_id]));
    write_escaped(o, &h.host_id);
    o.push_str("</summary>\n");
    if steps {
        write_steps(o, &h.issue);
    }
    write_details(o, &h.issue);
    o.push_str("</details>\n");
}

/// A link to a join's issue, if it has one.
fn write_issue_link(o: &mut String, report: &FleetReport, id: &H) {
    if let Some(i) = report.issues.iter().find(|i| i.id == *id) {
        let _ = write!(o, "<a href=\"#issue-{}\">{}</a>", short_id(i), i.display_id);
    }
}

fn open_table(o: &mut String, headings: &[&str]) {
    o.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
    for h in headings {
        let _ = write!(o, "<th>{h}</th>");
    }
    o.push_str("</tr></thead>\n<tbody>\n");
}

fn write_shared_keys(o: &mut String, report: &FleetReport) {
    if report.shared_keys.is_empty() {
        return;
    }
    open_fold(o, "sec-shared-keys", "Shared keys", Some(report.shared_keys.len()), "Weak keys on more than one host.", false);
    open_table(o, &["Issue", "Key", "Private key on", "Public key on", "Accepted for login by", "Trusted as a CA by"]);
    for j in &report.shared_keys {
        let SharedKeyJoin { fingerprint, algorithm, confirmed_holders, public_references, .. } = j;
        let ids = |list: &[KeyAcceptor]| list.iter().map(|a| a.host_id.clone()).collect::<Vec<_>>();
        let columns = [confirmed_holders.clone(), public_references.clone(), ids(&j.user_auth_acceptors), ids(&j.user_ca_acceptors)];
        let mut hosts: Vec<&String> = columns.iter().flatten().collect();
        hosts.sort();
        hosts.dedup();
        let _ = write!(o, "<tr{}><td>", data_hosts(hosts));
        write_issue_link(o, report, &join_issue_id(SHARED_KEY, fingerprint));
        o.push_str("</td><td class=\"loc\">");
        write_escaped(o, &format!("{} {}", alg_name(algorithm), ssh_fingerprint(fingerprint)));
        for c in &columns {
            o.push_str("</td><td>");
            write_escaped(o, &c.join(", "));
        }
        o.push_str("</td></tr>\n");
    }
    o.push_str("</tbody>\n</table></div>\n</details>\n");
}

fn write_known_hosts(o: &mut String, report: &FleetReport) {
    if report.known_hosts_links.is_empty() {
        return;
    }
    let note = "Weak keys of fleet hosts that other fleet hosts trust.";
    open_fold(o, "sec-known-hosts", "Known hosts", Some(report.known_hosts_links.len()), note, false);
    open_table(o, &["Issue", "Client", "Server", "Server's key", "Advice"]);
    for l in &report.known_hosts_links {
        let KnownHostLink { fingerprint, client_host, server_host, .. } = l;
        let (tag, status) = match l.status {
            KnownHostStatus::ActiveConfirmed => (PIN_ACTIVE, "in use"),
            KnownHostStatus::ActiveReportedOnly => (PIN_ACTIVE, "not verified"),
            KnownHostStatus::RetiredReadyToRemove | KnownHostStatus::RetiredNeedsReplacementPin => (PIN_RETIRED, "retired"),
        };
        let _ = write!(o, "<tr{}><td>", data_hosts([client_host, server_host]));
        if l.verified {
            write_issue_link(o, report, &join_issue_id(tag, fingerprint));
        }
        o.push_str("</td><td>");
        write_escaped(o, client_host);
        o.push_str("</td><td>");
        write_escaped(o, server_host);
        let _ = write!(o, "</td><td>{status}</td><td class=\"loc\">");
        write_rich_text(o, &l.advice);
        o.push_str("</td></tr>\n");
    }
    o.push_str("</tbody>\n</table></div>\n</details>\n");
}

fn write_heading(o: &mut String, heading: &str, count: usize, note: &str) {
    let _ = write!(o, "<h2>{heading} <span class=\"count\">{count}</span></h2><span class=\"note\">{note}</span>");
}

/// Start a collapsible section; the caller closes the `<details>`.
fn open_fold(o: &mut String, id: &str, heading: &str, count: Option<usize>, note: &str, open: bool) {
    let open = if open { " open" } else { "" };
    let count = count.map(|n| format!(" <span class=\"count\">{n}</span>")).unwrap_or_default();
    let _ = writeln!(
        o,
        "<details class=\"group-fold quiet\" id=\"{id}\"{open}>\n<summary class=\"head\"><h2>{heading}{count}</h2><span class=\"note\">{note}</span>{CHEVRON}</summary>"
    );
}

const CHEVRON: &str = "<svg class=\"chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>";

/// Symbol id and spoken name of a domain.
fn domain_meta(d: Domain) -> (&'static str, &'static str) {
    match d {
        Domain::Ssh => ("ssh", "SSH"),
        Domain::Tls => ("tls", "HTTPS / TLS"),
        Domain::Web => ("web", "Web server"),
        Domain::Certificates => ("certs", "Certificates"),
        Domain::Tailscale => ("tailscale", "Tailscale"),
        Domain::WireGuard => ("wireguard", "WireGuard"),
        Domain::Vpn => ("vpn", "VPN"),
        Domain::Age => ("age", "age / sops"),
        Domain::Signing => ("signing", "Signing / PGP"),
    }
}

/// Color class and label of an issue's severity.
fn severity_meta(s: Option<Tier>) -> (&'static str, &'static str) {
    match s {
        Some(Tier::P0) => (" sev-p0", "Critical"),
        Some(Tier::P1) => (" sev-p1", "High"),
        None => (" sev-p1", "Not allowed"),
        Some(Tier::P2) => ("", "Medium"),
        Some(Tier::P3) => ("", "Info"),
    }
}

fn write_issue(o: &mut String, n: usize, item: &Issue, prompt: Option<&str>, open: bool, show_targets: bool) {
    let mut under = String::new();
    if show_targets {
        under.push_str("<span class=\"targets\">");
        write_escaped(&mut under, &item.targets.join(", "));
        under.push_str("</span>");
    }
    let attrs = if open { " open" } else { "" };
    open_issue(o, &n.to_string(), attrs, &format!("#{n}"), &item.title, item, &under);
    write_steps(o, item);
    write_details(o, item);
    if let Some(p) = prompt {
        write_prompt(o, &n.to_string(), "", p);
    }
    o.push_str("</div>\n</details>\n");
}

/// Start an issue's row and body; the caller closes the `<div>` and
/// `<details>`. `id` and `attrs` must need no escaping, and `under` is HTML.
fn open_issue(o: &mut String, id: &str, attrs: &str, number: &str, title: &str, item: &Issue, under: &str) {
    let (slug, domain) = domain_meta(item.domain);
    let (sev_class, sev) = severity_meta(item.severity);
    let (cond_class, cond) = if item.conditional { (" sev-cond", " if in use") } else { ("", "") };
    let _ = write!(
        o,
        "<details class=\"issue\" id=\"issue-{id}\"{attrs}>\n<summary>\
         <svg class=\"icon icon-{slug}\" aria-hidden=\"true\"><use href=\"#i-{slug}\"/></svg>\
         <h3 class=\"title\"><span class=\"num\">{number}</span> <span class=\"vh\">{domain}: </span>"
    );
    write_escaped(o, title);
    o.push_str("</h3><span class=\"issue-action\">");
    write_rich_text(o, &item.summary);
    let _ = writeln!(o, "{under}</span><span class=\"sev{sev_class}{cond_class}\">{sev}{cond}</span>{CHEVRON}</summary>\n<div class=\"body\">");
}

fn write_steps(o: &mut String, item: &Issue) {
    if let Some(c) = &item.caution {
        o.push_str("<p class=\"caution\"><strong>Before you start:</strong> ");
        write_rich_text(o, c);
        o.push_str("</p>\n");
    }
    if !item.fix.is_empty() {
        o.push_str("<h4>Steps</h4>\n<ol class=\"steps\">\n");
        for step in &item.fix {
            o.push_str("<li>");
            write_step(o, step);
            o.push_str("</li>\n");
        }
        o.push_str("</ol>\n");
    }
}

fn write_details(o: &mut String, item: &Issue) {
    if !item.details.is_empty() {
        o.push_str("<h4>Found</h4>\n");
        let (shown, rest) = item.details.split_at(item.details.len().min(FOUND_VISIBLE));
        write_found(o, shown);
        if !rest.is_empty() {
            let _ = writeln!(o, "<details class=\"more\"><summary>Show {} more</summary>", rest.len());
            write_found(o, rest);
            o.push_str("</details>\n");
        }
    }
}

/// An issue's prompt; `class` is added to its container's.
fn write_prompt(o: &mut String, id: &str, class: &str, prompt: &str) {
    let _ = write!(
        o,
        "<div class=\"prompt no-print{class}\"><button type=\"button\" class=\"btn copy\" data-from=\"prompt-{id}\">Copy agent prompt</button>\
         <details><summary>Show agent prompt</summary><pre id=\"prompt-{id}\">"
    );
    write_escaped(o, prompt);
    o.push_str("</pre></details></div>\n");
}

/// One step: prose, with each fenced block as a copyable command.
fn write_step(o: &mut String, step: &str) {
    for (code, text) in step_segments(step) {
        if code {
            o.push_str("<div class=\"cmd\"><pre><code>");
            write_escaped(o, text);
            o.push_str("</code></pre><button type=\"button\" class=\"copy\">Copy</button></div>");
        } else {
            write_rich_text(o, text);
        }
    }
}

fn write_found(o: &mut String, lines: &[String]) {
    o.push_str("<ul class=\"found\">\n");
    for l in lines {
        o.push_str("<li>");
        write_rich_text(o, l);
        o.push_str("</li>\n");
    }
    o.push_str("</ul>\n");
}

fn write_appendix(o: &mut String, snapshot: &Snapshot, assessment: &Assessment) {
    let note = format!(
        "{}, {}",
        plural(snapshot.targets.len(), "target", "targets"),
        plural(assessment.findings.len(), "finding", "findings")
    );
    open_fold(o, "sec-appendix", "Technical appendix", None, &note, false);
    o.push_str("<h3>Targets</h3>\n<div class=\"table-wrap\"><table>\n<thead><tr><th>Target ID</th><th>Owner</th><th>Modes</th><th>Scope / Endpoint</th></tr></thead>\n<tbody>\n");
    for t in &snapshot.targets {
        write_target_row(o, t);
    }
    o.push_str("</tbody>\n</table></div>\n<h3>Hashes</h3>\n<ul class=\"found\"><li>Evidence: ");
    write_escaped(o, &assessment.evidence_hash);
    o.push_str("</li><li>Policy: ");
    write_escaped(o, &assessment.policy_hash);
    o.push_str("</li></ul>\n<h3>Findings</h3>\n");
    if assessment.findings.is_empty() {
        o.push_str("<p class=\"meta\">No findings recorded.</p>\n");
    } else {
        o.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
        o.push_str("<th>Severity</th><th>Verdict</th><th>Rule</th><th>Role</th><th>Algorithm</th><th>Target</th><th>Location</th><th>Key</th>");
        o.push_str("</tr></thead>\n<tbody>\n");
        for f in &assessment.findings {
            write_finding_row(o, f);
        }
        o.push_str("</tbody>\n</table></div>\n");
    }
    o.push_str("</details>\n");
}

fn write_target_row(o: &mut String, t: &Target) {
    o.push_str("<tr><td><code>");
    write_escaped(o, &t.id);
    o.push_str("</code></td><td>");
    write_escaped(o, &t.owner);
    o.push_str("</td><td>");
    let modes = t
        .modes
        .iter()
        .map(|m| match m {
            Mode::Local => "local",
            Mode::Active => "active",
            Mode::Imported => "imported",
        })
        .collect::<Vec<_>>()
        .join(", ");
    o.push_str(&modes);
    o.push_str("</td><td>");
    let mut parts: Vec<String> = vec![];
    if let Some(ep) = &t.endpoint {
        let tr = match ep.transport {
            Transport::Tls => "tls",
            Transport::Ssh => "ssh",
        };
        parts.push(format!("{tr}://{}:{}", ep.host, ep.port));
    }
    if let Some(loc) = &t.local {
        for r in &loc.roots {
            parts.push(r.display().to_string());
        }
        for ts in &loc.trust_stores {
            parts.push(format!("trust: {}", ts.display()));
        }
        if let Some(st) = &loc.sshd_t {
            parts.push(format!("sshd -T: {}", st.display()));
        }
        if loc.sshd_t_inline.is_some() {
            parts.push("sshd -T".into());
        }
    }
    write_escaped(o, &parts.join(" · "));
    o.push_str("</td></tr>\n");
}

fn write_finding_row(o: &mut String, f: &Finding) {
    let sev = match f.severity.filter(|_| f.verdict != Verdict::Unknown).or(f.conditional_severity) {
        None if f.verdict == Verdict::Pass => "none",
        s => severity_word(s),
    };
    let alg = f.algorithm.as_deref().map(alg_name).unwrap_or_default();
    let _ = write!(o, "<tr><td>{sev}</td><td>{}</td><td>", f.verdict.as_str());
    write_escaped(o, &f.rule);
    let _ = write!(o, "</td><td>{}</td><td>", role_label(f.role));
    write_escaped(o, &alg);
    o.push_str("</td><td>");
    write_escaped(o, &f.target);
    o.push_str("</td><td class=\"loc\">");
    write_escaped(o, &f.locator);
    o.push_str("</td><td><code title=\"");
    write_escaped(o, &f.key);
    o.push_str("\">");
    write_escaped(o, f.key.get(..12).unwrap_or(&f.key));
    o.push_str("</code></td></tr>\n");
}

fn role_label(r: Role) -> &'static str {
    match r {
        Role::SshUserAuth => "SSH user auth",
        Role::SshKnownHost => "SSH known_hosts",
        Role::SshHostCa => "SSH host CA",
        Role::SshHostKey => "SSH host key",
        Role::SshClientKey => "SSH client key",
        Role::SshKex => "SSH KEX",
        Role::SshClientKex => "SSH client KEX",
        Role::SshUserCa => "SSH user CA",
        Role::FileEncryptionKey => "age identity",
        Role::GitSigningKey => "Git signing key",
        Role::OpenPgpKey => "OpenPGP key",
        Role::VpnKex => "VPN",
        Role::ManagedVpnKex => "Tailscale",
        Role::TlsKex => "TLS KEX",
        Role::TlsVersion => "TLS version",
        Role::TlsLeaf => "TLS leaf cert",
        Role::TlsChain => "TLS chain cert",
        Role::X509Anchor => "Trust anchor",
        Role::X509Cert => "X.509 cert",
        Role::Software => "Software",
    }
}

/// Escape text for safe inclusion in HTML text nodes and double-quoted attributes.
fn write_escaped(o: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#x27;"),
            _ => o.push(ch),
        }
    }
}

/// Render plain text with paired `` `code` `` spans; all content is HTML-escaped.
fn write_rich_text(o: &mut String, s: &str) {
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        write_escaped(o, &rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('`') {
            o.push_str("<code>");
            write_escaped(o, &after[..end]);
            o.push_str("</code>");
            rest = &after[end + 1..];
        } else {
            // Unmatched backtick: render literally.
            o.push('`');
            rest = after;
        }
    }
    write_escaped(o, rest);
}

/// Format Unix seconds as `YYYY-MM-DD HH:MM:SS UTC` using integer calendar math.
pub(crate) fn format_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let hour = secs / 3600;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC")
}

/// Each icon once, referenced by rows with `<use>`.
const SYMBOLS: &str = r##"<svg width="0" height="0" style="position:absolute" aria-hidden="true">
<symbol id="i-ssh" viewBox="0 0 24 24"><g fill="none" stroke="#4ade80" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5.5 7.5 10.5 12l-5 4.5"/><path d="M13 17h6"/></g></symbol>
<symbol id="i-tls" viewBox="0 0 24 24"><g fill="none" stroke="#fff" stroke-width="2"><rect x="5.5" y="10.5" width="13" height="9" rx="2.4"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5" stroke-linecap="round"/></g><circle cx="12" cy="15" r="1.3" fill="#fff"/></symbol>
<symbol id="i-web" viewBox="0 0 24 24"><g fill="none" stroke="#fff" stroke-width="1.9"><rect x="4.5" y="5" width="15" height="6" rx="1.5"/><rect x="4.5" y="13" width="15" height="6" rx="1.5"/></g><circle cx="8" cy="8" r="1.1" fill="#fff"/><circle cx="8" cy="16" r="1.1" fill="#fff"/></symbol>
<symbol id="i-certs" viewBox="0 0 24 24"><g fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="9" r="4.75"/><path d="M9 13.5 8 20l4-2.2 4 2.2-1-6.5"/></g></symbol>
<symbol id="i-tailscale" viewBox="0 0 24 24"><g fill="#fff"><g opacity=".42"><circle cx="6" cy="6" r="2.1"/><circle cx="12" cy="6" r="2.1"/><circle cx="18" cy="6" r="2.1"/><circle cx="6" cy="18" r="2.1"/><circle cx="18" cy="18" r="2.1"/></g><circle cx="6" cy="12" r="2.1"/><circle cx="12" cy="12" r="2.1"/><circle cx="18" cy="12" r="2.1"/><circle cx="12" cy="18" r="2.1"/></g></symbol>
<symbol id="i-wireguard" viewBox="0 0 24 24"><path d="M12 4l6.75 2.75v5.5c0 4-2.9 6.75-6.75 8-3.85-1.25-6.75-4-6.75-8v-5.5z" fill="none" stroke="#fff" stroke-width="2" stroke-linejoin="round"/></symbol>
<symbol id="i-vpn" viewBox="0 0 24 24"><path d="M12 4l6.75 2.75v5.5c0 4-2.9 6.75-6.75 8-3.85-1.25-6.75-4-6.75-8v-5.5z" fill="none" stroke="#fff" stroke-width="2" stroke-linejoin="round"/></symbol>
<symbol id="i-age" viewBox="0 0 24 24"><g fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="12" r="4"/><path d="M12 12h8.5M16.5 12v3.25M20 12v2.5"/></g></symbol>
<symbol id="i-signing" viewBox="0 0 24 24"><g fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="12" r="4"/><path d="M12 12h8.5M16.5 12v3.25M20 12v2.5"/></g></symbol>
<symbol id="i-chev" viewBox="0 0 16 16"><path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></symbol>
</svg>
"##;

const STYLESHEET: &str = r#":root {
  color-scheme: light dark;
  --bg: light-dark(#ffffff, #17191c);
  --inset: light-dark(#f3f4f6, #212429);
  --rule: light-dark(#e1e4e8, #32363c);
  --ctl: light-dark(#858c96, #707782);
  --ink: light-dark(#1a1d21, #e4e6e9);
  --muted: light-dark(#59616b, #a0a7b1);
  --bad: light-dark(#b3261e, #ff8a80);
  --warn: light-dark(#855400, #e3b341);
  --good: light-dark(#1a6e3c, #6cc58c);
  --focus: light-dark(#0b57d0, #8ab4f8);
  --sans: system-ui, -apple-system, "Segoe UI", "Noto Sans", sans-serif;
  --mono: ui-monospace, "SF Mono", "Cascadia Mono", "DejaVu Sans Mono", Menlo, Consolas, monospace;
  --small: .8125rem;
}
:root[data-theme="light"] { color-scheme: light; }
:root[data-theme="dark"] { color-scheme: dark; }

*, *::before, *::after { box-sizing: border-box; }
[hidden], html:not(.js) .copy, html:not(.js) .js-only { display: none !important; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 400 .9375rem/1.467 var(--sans); overflow-wrap: anywhere; }
.page { max-width: 55rem; margin: 0 auto; padding: 32px 24px 48px; }
code, pre, .found { font-family: var(--mono); font-size: var(--small); line-height: 1.54; font-variant-ligatures: none; }
code code, pre code, .found code { font-size: inherit; }
pre { margin: 0; white-space: pre-wrap; }
button { font: inherit; color: inherit; cursor: pointer; }
summary { cursor: pointer; }
:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; border-radius: 2px; }
[id] { scroll-margin-top: 16px; }
.vh { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

h1 { margin: 0; font-size: 1.5rem; line-height: 1.25; font-weight: 600; letter-spacing: -.01em; text-wrap: balance; }
h1 span { margin-right: .2em; }
.v-fail { color: var(--bad); }
.v-partial { color: var(--warn); }
.v-pass { color: var(--good); }
.bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 4px 16px; margin-top: 8px; }
.bar p { margin: 0; }
.bar a { white-space: nowrap; }
a { color: inherit; text-decoration-color: var(--ctl); text-underline-offset: 3px; }
a:hover { text-decoration-color: currentColor; }
.meta { margin: 4px 0 0; font-size: var(--small); line-height: 1.54; color: var(--muted); }
.meta code { user-select: all; }
.link { min-height: 24px; padding: 0; border: 0; background: none; font-size: var(--small); color: var(--muted); }
.link:hover { color: var(--ink); text-decoration: underline; text-underline-offset: 3px; }
.btn { min-height: 28px; min-width: 10.5em; padding: 0 12px; border: 1px solid var(--ctl); border-radius: 6px; background: none; font-size: var(--small); }
.btn:hover { background: var(--inset); }

.group, .group-fold { margin-top: 32px; }
.group-fold + .group-fold { margin-top: 12px; }
.head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 12px; margin-bottom: 8px; }
.group-fold:not([open]) > .head { margin-bottom: 0; }
h2 { margin: 0; font-size: 1.0625rem; line-height: 1.41; font-weight: 600; }
.count { font-weight: 400; color: var(--muted); }
.note { margin-right: auto; font-size: var(--small); color: var(--muted); }
summary.head, .issue > summary { list-style: none; }
summary.head::-webkit-details-marker, .issue > summary::-webkit-details-marker { display: none; }
summary.head { margin-left: -8px; margin-right: -8px; padding: 4px 8px; }
.issue > summary:hover, summary.head:hover { background: var(--inset); }
.chev { width: 16px; height: 16px; color: var(--muted); transition: transform 120ms ease-out; }
summary.head .chev { align-self: center; }
details[open] > summary > .chev { transform: rotate(90deg); }

.issue { border-top: 1px solid var(--rule); }
.issue:last-of-type { border-bottom: 1px solid var(--rule); }
.issue > summary {
  display: grid; grid-template: "icon title sev chev" auto "icon action sev chev" auto / 28px minmax(0, 1fr) auto 16px;
  column-gap: 12px; align-items: start; margin: 0 -8px; padding: 10px 8px;
}
.issue > summary:focus-visible, summary.head:focus-visible { outline-offset: -2px; }
.icon {
  grid-area: icon; width: 28px; height: 28px; margin-top: 6px; padding: 4px; border-radius: 7px;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, .18), inset 0 0 0 1px light-dark(transparent, rgba(255, 255, 255, .14)); print-color-adjust: exact; -webkit-print-color-adjust: exact;
}
.icon-ssh { background: #1f2633; }
.icon-tls { background: #0f766e; }
.icon-web { background: #4338ca; }
.icon-certs { background: #c2410c; }
.icon-tailscale { background: #1d4ed8; }
.icon-wireguard { background: #b91c1c; }
.icon-vpn { background: #0369a1; }
.icon-age { background: #6d28d9; }
.icon-signing { background: #4f46e5; }
.title { grid-area: title; margin: 0; font-size: inherit; font-weight: 600; }
.num { font-weight: 400; color: var(--muted); font-variant-numeric: tabular-nums; }
.issue-action { grid-area: action; font-size: var(--small); line-height: 1.54; color: var(--muted); }
.targets { margin-left: 12px; }
.sev { grid-area: sev; font-size: var(--small); line-height: 22px; text-align: right; color: var(--muted); }
.sev-p0 { color: var(--bad); font-weight: 600; }
.sev-p1 { color: var(--warn); font-weight: 600; }
.sev-cond { font-weight: 400; }
.issue > summary .chev { grid-area: chev; margin-top: 3px; }
.quiet .title { font-weight: 400; }
.quiet .sev { color: var(--muted); font-weight: 400; }

.hosts { margin-top: 24px; }
.pills, .chips { display: flex; flex-wrap: wrap; gap: 4px; }
.pills { margin-bottom: 12px; }
.pill { min-height: 28px; padding: 0 12px; border: 1px solid var(--ctl); border-radius: 14px; background: none; font-size: var(--small); }
.pill:hover { background: var(--inset); }
.pill[aria-pressed="true"] { border-color: var(--ink); background: var(--ink); color: var(--bg); }
.chips { margin-top: 4px; }
.chip { padding: 0 8px; border-radius: 10px; background: var(--inset); color: var(--ink); }
.host { margin-top: 4px; }
.host > :not(summary) { margin-left: 16px; }

.body { padding: 8px 28px 24px 40px; }
h4 { margin: 16px 0 4px; font-size: var(--small); font-weight: 600; }
.body > h4:first-child { margin-top: 0; }
.caution { margin: 0; padding: 2px 0 2px 12px; border-left: 3px solid var(--warn); max-width: 68ch; }
.steps { margin: 0; padding-left: 24px; }
.steps li { margin-top: 8px; max-width: 68ch; }
.steps li:has(.cmd) { max-width: none; }
.steps li::marker { color: var(--muted); font-variant-numeric: tabular-nums; }
.steps code { user-select: all; }
.found, .plain { margin: 0; padding: 0; list-style: none; }
.found li { padding-left: 2ch; text-indent: -2ch; }
.plain { font-size: var(--small); }
.plain li { margin-top: 4px; }
.more > summary, .prompt summary { font-size: var(--small); color: var(--muted); }

.cmd { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: start; margin: 4px 0 8px; background: var(--inset); border-radius: 6px; }
.cmd pre { padding: 8px 0 8px 12px; }
.cmd .copy { min-width: 5.5em; padding: 8px 12px; border: 0; border-radius: 6px; background: none; font-size: var(--small); line-height: 1.54; color: var(--muted); text-align: right; }
.cmd .copy:hover { color: var(--ink); }
.copy.copied, .cmd .copy.copied { color: var(--good); }
.prompt { margin-top: 20px; }
.prompt details { margin-top: 8px; }
pre[id] { margin: 8px 0 16px; padding: 12px; max-height: 22rem; overflow: auto; background: var(--inset); border-radius: 6px; }

#sec-appendix h3 { margin: 16px 0 4px; font-size: var(--small); font-weight: 600; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: var(--small); text-align: left; }
th, td { padding: 4px 16px 4px 0; border-bottom: 1px solid var(--rule); vertical-align: top; }
th { font-weight: 600; white-space: nowrap; }
td { overflow-wrap: normal; }
td.loc { min-width: 16rem; overflow-wrap: anywhere; }
footer { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 16px; margin-top: 40px; font-size: var(--small); color: var(--muted); }
footer span { margin-right: auto; }

@media (max-width: 600px) {
  .page { padding: 24px 16px 40px; }
  .note { flex-basis: 100%; order: 1; }
  .head .btn { order: 2; }
  .head .chev { margin-left: auto; }
  .issue > summary { grid-template: "icon title chev" auto "icon action action" auto "icon sev sev" auto / 28px minmax(0, 1fr) 16px; }
  .sev { text-align: left; }
  .body { padding-left: 0; padding-right: 0; }
}
@media (prefers-reduced-motion: reduce) { .chev { transition: none; } }
@media print {
  @page { margin: 16mm; }
  :root, :root[data-theme] { color-scheme: light; font-size: 13px; }
  .no-print, .chev, .copy, .link, .more > summary, #sec-appendix:not([open]) { display: none !important; }
  .page { max-width: none; padding: 0; }
  .issue > summary, summary.head { margin-left: 0; margin-right: 0; padding-left: 0; padding-right: 0; }
  .cmd { border: 1px solid var(--ctl); background: none; }
  .issue > summary, .head, h3, h4 { break-after: avoid; }
  .cmd, .steps li { break-inside: avoid; }
}
"#;

const SCRIPT: &str = r##"(function () {
  "use strict";
  var root = document.documentElement;
  var FOLDS = "details.issue, details.host, details.group-fold:not(#sec-appendix)";
  function id(name) { return document.getElementById(name); }
  function all(sel) { return Array.from(document.querySelectorAll(sel)); }
  function openAncestors(el) {
    for (; el; el = el.parentElement) if (el.tagName === "DETAILS") el.open = true;
  }
  root.classList.add("js");

  // Copy
  var status = id("copy-status");
  function flash(btn, message, ok) {
    btn.dataset.label = btn.dataset.label || btn.textContent;
    clearTimeout(btn.timer);
    btn.textContent = status.textContent = message;
    btn.classList.toggle("copied", ok);
    btn.timer = setTimeout(function () {
      btn.textContent = btn.dataset.label;
      btn.classList.remove("copied");
      status.textContent = "";
    }, 1400);
  }
  function copy(btn) {
    var src = btn.dataset.from ? id(btn.dataset.from) : btn.parentNode.querySelector("code");
    function selectInstead() {
      src.hidden = false;
      openAncestors(src);
      getSelection().selectAllChildren(src);
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (_) {}
      flash(btn, ok ? "Copied" : "Press Ctrl/Cmd-C", ok);
    }
    if (!navigator.clipboard) return selectInstead();
    navigator.clipboard.writeText(src.textContent).then(function () { flash(btn, "Copied", true); }, selectInstead);
  }

  // Links into folded sections
  function reveal(hash) {
    var el = hash && id(hash.slice(1));
    if (!el) return;
    openAncestors(el);
    el.scrollIntoView();
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest(".copy");
    if (btn) return copy(btn);
    var link = ev.target.closest('a[href^="#"]');
    if (link) reveal(link.hash);
  });
  window.addEventListener("hashchange", function () { reveal(location.hash); });
  reveal(location.hash);

  // Expand all
  var expand = id("expand-toggle");
  if (expand) {
    var opened = false;
    expand.addEventListener("click", function () {
      opened = !opened;
      all(FOLDS).forEach(function (d) { d.open = opened; });
      expand.textContent = opened ? "Collapse all" : "Expand all";
    });
  }

  // Theme
  var theme = id("theme-toggle");
  var system = matchMedia("(prefers-color-scheme: dark)");
  function isDark() { return root.dataset.theme ? root.dataset.theme === "dark" : system.matches; }
  function labelTheme() { theme.textContent = isDark() ? "Light mode" : "Dark mode"; }
  theme.addEventListener("click", function () {
    root.dataset.theme = isDark() ? "light" : "dark";
    labelTheme();
  });
  system.addEventListener("change", labelTheme);
  labelTheme();

  // Print
  var before = null;
  id("print").addEventListener("click", function () { window.print(); });
  window.addEventListener("beforeprint", function () {
    before = before || all(FOLDS + ", details.more").map(function (d) { return [d, d.open]; });
    before.forEach(function (p) { p[0].open = true; });
  });
  window.addEventListener("afterprint", function () {
    (before || []).forEach(function (p) { p[0].open = p[1]; });
    before = null;
  });
})();
"##;

/// Shows only what concerns one host, in fleet reports.
const FILTER_SCRIPT: &str = r##"(function () {
  "use strict";
  function all(sel, from) { return Array.from((from || document).querySelectorAll(sel)); }
  var pills = all("[data-filter]");
  function show(host) {
    pills.forEach(function (p) { p.setAttribute("aria-pressed", String(p.dataset.filter === host)); });
    all("[data-hosts]").forEach(function (el) {
      el.hidden = host !== "" && el.dataset.hosts.split(" ").indexOf(host) < 0;
    });
    // Prompts and counts that cover other hosts too
    all(".all-hosts").forEach(function (el) { el.hidden = host !== ""; });
    all(".group, .group-fold").forEach(function (group) {
      var items = all(".issue, tbody > tr", group);
      if (!items.length) return;
      var left = items.filter(function (el) { return !el.hidden; }).length;
      var count = group.querySelector(".count");
      if (count) count.textContent = left;
      group.hidden = !left;
    });
  }
  pills.forEach(function (p) { p.addEventListener("click", function () { show(p.dataset.filter); }); });
})();
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Axis, Binding, Check, Coverage, Evidence, Facts, Outcome, Reason, Role};
    use crate::policy::{GateStatus, Policy, disposition, evaluate};
    use crate::report::report;
    use crate::scope::Inventory;
    use crate::Profile;

    fn sample_snapshot() -> Snapshot {
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[
                {"id":"this-machine","owner":"ops","modes":["local"],"local":{"roots":["/x"]}},
                {"id":"this-machine-ssh-22","owner":"ops","modes":["active"],"endpoint":{"transport":"ssh","host":"127.0.0.1","port":22,"allowed_ips":["127.0.0.1"]}}
            ]}"#,
        )
        .unwrap();
        let mut ev = Evidence::default();
        let ak = crate::evidence::context("file", &["/x/authorized_keys"]);
        ev.observe(
            "this-machine",
            &ak,
            "/x/authorized_keys:3",
            Role::SshUserAuth,
            Facts::Key {
                algorithm: "ssh-key:ssh-ed25519".into(),
                bits: None,
                fingerprint: "f0".into(),
                binding: Binding::Accepted,
                set: Some(ak.clone()),
            },
        );
        let kh = crate::evidence::context("file", &["/x/known_hosts"]);
        ev.observe(
            "this-machine",
            &kh,
            "/x/known_hosts:1",
            Role::SshKnownHost,
            Facts::Key {
                algorithm: "ssh-key:ssh-ed25519".into(),
                bits: None,
                fingerprint: "k0".into(),
                binding: Binding::Accepted,
                set: Some("h1".into()),
            },
        );
        let ep = crate::evidence::context("ssh-endpoint", &["127.0.0.1:22"]);
        for alg in ["ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256"] {
            ev.observe(
                "this-machine-ssh-22",
                &ep,
                "127.0.0.1:22",
                Role::SshKex,
                Facts::Offer {
                    row: "ssh-kexinit".into(),
                    axis: Axis::Kex,
                    offered: vec![],
                    selected: Some(alg.into()),
                    outcome: Outcome::Advertised,
                },
            );
        }
        ev.cover(
            "this-machine",
            &ak,
            "/etc/ssh/ssh_host_ed25519_key",
            Check::FileRead,
            false,
            false,
            Reason::AccessDenied,
        );
        Snapshot::seal(inv.hash(), "plan-hash".into(), inv.targets.clone(), ev)
    }

    #[test]
    fn formats_unix_timestamps_as_utc_iso8601() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(1_709_251_199), "2024-02-29 23:59:59 UTC");
        assert_eq!(format_utc(1_796_253_814), "2026-12-02 23:23:34 UTC");
    }

    #[test]
    fn renders_passing_report_with_zero_issues() {
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"this-machine","owner":"ops","modes":["local"],"local":{"roots":["/x"]}}]}"#,
        )
        .unwrap();
        let mut ev = Evidence::default();
        let ak = crate::evidence::context("file", &["/x/authorized_keys"]);
        ev.observe(
            "this-machine",
            &ak,
            "/x/authorized_keys:1",
            Role::SshUserAuth,
            Facts::Key {
                algorithm: "ssh-key:ecdsa-sha2-nistp384".into(),
                bits: None,
                fingerprint: "ok1".into(),
                binding: Binding::Accepted,
                set: Some(ak.clone()),
            },
        );
        let snap = Snapshot::seal(inv.hash(), "p".into(), inv.targets.clone(), ev);
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        let r = report(&snap, &a);
        let gate = disposition(&a, &[], 1_796_253_814, false);
        assert_eq!(gate.status, GateStatus::Pass);

        let targets = vec!["this machine".to_string()];
        let html = render_html(
            &snap,
            &a,
            &r,
            &gate,
            &HtmlOptions {
                snapshot_id: 7,
                captured_at: 1_796_253_814,
                targets_label: &targets,
                notes: &[],
                since_last: None,
            },
        );
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("PASS"));
        assert!(html.contains(&format!("<a href=\"{PROFILES_URL}\">IMMEDIATE_HYBRID</a>")));
        assert!(html.contains(&format!("Made by <a href=\"{REPO_URL}\">pqc</a>")));
        let sha = GIT_SHA.expect("git build stamps PQC_GIT_SHA");
        assert!(html.contains(&format!("{REPO_URL}/commit/{sha}\"><code>{}</code></a>", &sha[..7])));
        assert!(html.contains("Nothing to fix on this machine"));
        assert!(html.contains("1 check OK"));
        assert!(html.contains("2026-12-02 23:23:34 UTC"));
        assert!(!html.contains("Copy agent prompt"));
        // Still self-contained: no external scripts, stylesheets, or images.
        for asset in ["<script src=", "<link ", "<img ", "url(http"] {
            assert!(!html.contains(asset), "{asset}");
        }
    }

    #[test]
    fn renders_fail_report_categories_delta_and_appendix() {
        let snap = sample_snapshot();
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        let r = report(&snap, &a);
        let gate = disposition(&a, &[], 1_796_253_814, false);
        assert_eq!(gate.status, GateStatus::Fail);

        let targets = vec!["this machine".to_string(), "example.com".to_string()];
        let notes = vec!["Run with sudo to inspect sshd -T.".to_string()];
        let html = render_html(
            &snap,
            &a,
            &r,
            &gate,
            &HtmlOptions {
                snapshot_id: 12,
                captured_at: 1_796_253_814,
                targets_label: &targets,
                notes: &notes,
                since_last: Some(SinceLast {
                    snapshot_id: 11,
                    captured_at: 1_796_250_214,
                    fixed: 2,
                    new: 1,
                    unobserved: 1,
                }),
            },
        );
        assert!(html.contains("FAIL"));
        assert!(html.contains("</span> 2 issues to fix on this machine and example.com</h1>"));
        assert!(html.contains("Automatic fixes"));
        assert!(html.contains("Operator action"));
        assert!(html.contains("Waiting on others"));
        for absent in ["Fix Now", "quick-copy-btn", "(automatic fixes)", "(all fixes)", "(s)", "data-copy"] {
            assert!(!html.contains(absent), "{absent}");
        }
        assert!(html.contains("Check #12"));
        assert!(html.contains("2 fixed"));
        assert!(html.contains("1 new"));
        assert!(html.contains("1 no longer observed"));
        assert!(html.contains("1 private file unreadable"));
        assert!(html.contains("Run with sudo to inspect sshd -T."));
        assert!(html.contains("<code>KexAlgorithms mlkem768x25519-sha256</code>"));
        assert!(html.contains("Copy agent prompt"));
        assert!(html.contains("<details class=\"issue\" id=\"issue-1\">"));
        assert!(html.contains("icon-ssh"));
        assert!(html.contains("class=\"issue-action\""));
        assert!(html.contains("id=\"expand-toggle\""));
        // One prompt per issue to fix and one per section; none for known_hosts.
        for id in ["prompt-1", "prompt-2", "prompt-auto", "prompt-operator"] {
            assert_eq!(html.matches(&format!("<pre id=\"{id}\"")).count(), 1, "{id}");
        }
        assert_eq!(html.matches("<pre id=\"prompt-").count(), 4);
        assert!(html.contains("pqc diff --from 12 --to &lt;NEW_SNAPSHOT_ID&gt; --profile IMMEDIATE_HYBRID"));
        assert!(html.contains("Technical appendix"));
        assert!(html.contains("this-machine-ssh-22"));
        assert!(html.contains("KEX_CURVE25519") || html.contains("PQ_SILENT_FALLBACK"));
        assert!(html.contains("<details"));
        assert!(html.contains("@media print"));
    }

    #[test]
    fn renders_partial_gate_status_and_unchecked_gaps() {
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"this-machine","owner":"ops","modes":["local"],"local":{"roots":["/x"]}}]}"#,
        )
        .unwrap();
        let mut ev = Evidence::default();
        ev.coverage.push(Coverage {
            id: "c1".into(),
            target: "this-machine".into(),
            context: "ctx".into(),
            locator: "/etc/ssh/sshd_config".into(),
            check: Check::FileRead,
            required: true,
            complete: false,
            reason: Reason::AccessDenied,
        });
        let snap = Snapshot::seal(inv.hash(), "p".into(), inv.targets.clone(), ev);
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        let r = report(&snap, &a);
        let gate = disposition(&a, &[], 1_796_253_814, false);
        assert_eq!(gate.status, GateStatus::Partial);

        let html = render_html(
            &snap,
            &a,
            &r,
            &gate,
            &HtmlOptions {
                snapshot_id: 3,
                captured_at: 1_796_253_814,
                targets_label: &[],
                notes: &[],
                since_last: None,
            },
        );
        assert!(html.contains("INCOMPLETE"));
        assert!(html.contains("Some checks could not run on this-machine"));
        assert!(!html.contains("Nothing to fix"));
        assert!(!html.contains("No problems"));
        assert!(html.contains("id=\"sec-could-not-check\" open"));
        assert!(html.contains("/etc/ssh/sshd_config: permission denied"));
    }

    #[test]
    fn escapes_hostile_html_in_all_fields() {
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"this-machine","owner":"ops<script>","modes":["local"],"local":{"roots":["/tmp/<xss>"]}}]}"#,
        )
        .unwrap();
        let mut ev = Evidence::default();
        let ak = crate::evidence::context("file", &["/tmp/<xss>/authorized_keys"]);
        ev.observe(
            "this-machine",
            &ak,
            "/tmp/<xss>/authorized_keys:1",
            Role::SshUserAuth,
            Facts::Key {
                algorithm: "ssh-key:ssh-ed25519".into(),
                bits: None,
                fingerprint: "f1".into(),
                binding: Binding::Accepted,
                set: Some(ak.clone()),
            },
        );
        let snap = Snapshot::seal(inv.hash(), "p".into(), inv.targets.clone(), ev);
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        let r = report(&snap, &a);
        let gate = disposition(&a, &[], 1_796_253_814, false);

        let targets = vec!["<b>evil\"host'&</b>".to_string()];
        let notes = vec!["<img src=x onerror=alert(1)>".to_string()];
        let html = render_html(
            &snap,
            &a,
            &r,
            &gate,
            &HtmlOptions {
                snapshot_id: 1,
                captured_at: 1_796_253_814,
                targets_label: &targets,
                notes: &notes,
                since_last: None,
            },
        );
        assert!(!html.contains("<xss>"));
        assert!(!html.contains("ops<script>"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<b>evil"));
        assert!(html.contains("&lt;xss&gt;"));
        assert!(html.contains("ops&lt;script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;b&gt;evil&quot;host&#x27;&amp;&lt;/b&gt;"));
    }

    #[test]
    fn accepted_issues_move_to_their_own_section_and_leave_prompts() {
        let snap = sample_snapshot();
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        let r = report(&snap, &a);
        let targets = vec!["this machine".to_string()];
        let opts = HtmlOptions { snapshot_id: 1, captured_at: 1_796_253_814, targets_label: &targets, ..HtmlOptions::default() };

        // Issue #2 (authorized_keys) is waived, so #1 is the only one to fix.
        let waived = &r.issues[1];
        assert!(waived.title.contains("authorized_keys"));
        let mut gate = disposition(&a, &[], 1_796_253_814, false);
        gate.open.retain(|k| !waived.findings.contains(k));
        gate.accepted = waived.findings.clone();
        let html = render_html(&snap, &a, &r, &gate, &opts);
        assert!(html.contains("1 issue to fix on this machine"));
        assert!(html.contains("<details class=\"issue\" id=\"issue-1\" open>"));
        let section = &html[html.find("id=\"sec-accepted\"").expect("accepted section")..];
        assert!(section.contains("id=\"issue-2\""), "keeps its number");
        assert!(!html.contains("id=\"sec-operator\""));
        assert_eq!(html.matches("<pre id=\"prompt-").count(), 2);
        for p in html.split("<pre id=\"prompt-").skip(1) {
            assert!(!p[..p.find("</pre>").unwrap()].contains("/x/authorized_keys"));
        }

        // One expired waiver puts the whole issue back on the list.
        gate.expired = vec![gate.accepted.pop().unwrap()];
        let html = render_html(&snap, &a, &r, &gate, &opts);
        assert!(!html.contains("id=\"sec-accepted\""));
        assert!(html.contains("id=\"sec-operator\""));
        assert!(html.contains("2 issues to fix on this machine"));
    }

    #[test]
    fn caution_precedes_steps() {
        let snap = sample_snapshot();
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        let r = report(&snap, &a);
        let kex = &r.issues[0];
        let caution = kex.caution.as_deref().expect("SSH key exchange has a caution");

        let mut row = String::new();
        write_issue(&mut row, 1, kex, None, false, false);
        assert!(row.find(caution).unwrap() < row.find("<h4>Steps</h4>").unwrap());
        assert!(row.find("<h4>Steps</h4>").unwrap() < row.find("<h4>Found</h4>").unwrap());

        let prompt = issue_prompt(kex, Profile::ImmediateHybrid, None);
        assert!(prompt.find(caution).unwrap() < prompt.find("Steps:").unwrap());
    }

    #[test]
    fn fenced_step_is_one_copyable_escaped_block() {
        let mut o = String::new();
        write_step(&mut o, "Add to `~/.ssh/config`:\n```\nHost *\n  Name <script>alert(1)</script>\n```");
        assert_eq!(
            o,
            "Add to <code>~/.ssh/config</code>:<div class=\"cmd\"><pre><code>Host *\n  Name &lt;script&gt;alert(1)&lt;/script&gt;</code></pre>\
             <button type=\"button\" class=\"copy\">Copy</button></div>"
        );
    }
}
