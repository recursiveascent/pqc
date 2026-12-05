//! Self-contained HTML report renderer.
//!
//! Pure function of snapshot, assessment, grouped operator report, gate, and
//! display metadata: no clock, I/O, or external assets. All dynamic strings
//! are HTML-escaped.

use crate::evidence::{Role, Snapshot};
use crate::policy::{Assessment, Finding, Gate, GateStatus};
use crate::report::{Category, Domain, Issue, Remediation, Report, Section, alg_name, batch_auto_prompt, batch_prompt, issue_prompt, severity_word};
use crate::scope::{Mode, Target, Transport};
use crate::{Tier, Verdict};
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

/// Render a standalone HTML5 report for an operator assessment.
pub fn render_html(
    snapshot: &Snapshot,
    assessment: &Assessment,
    report: &Report,
    gate: &Gate,
    opts: &HtmlOptions<'_>,
) -> String {
    let mut o = String::with_capacity(24 * 1024);

    let (status_class, status_label, status_sub) = match gate.status {
        GateStatus::Pass => ("pass", "PASS", "No blocking post-quantum issues under this profile"),
        GateStatus::Fail => ("fail", "FAIL", "Blocking post-quantum issues require remediation"),
        GateStatus::Partial => ("partial", "INCOMPLETE", "Some required checks could not run"),
    };

    let heading_targets = if !opts.targets_label.is_empty() {
        opts.targets_label.join(", ")
    } else if !snapshot.targets.is_empty() {
        snapshot.targets.iter().map(|t| t.id.as_str()).collect::<Vec<_>>().join(", ")
    } else {
        "this machine".to_string()
    };

    let count_sec = |s: Section| report.issues.iter().filter(|i| i.section() == s).count();
    let n_auto = count_sec(Section::Automatic);
    let n_operator = count_sec(Section::OperatorAction);
    let n_waiting = count_sec(Section::WaitingOnOthers);
    let n_check = count_sec(Section::CheckManually);
    let total_issues = report.issues.len();
    let blocking_count = gate.open.len() + gate.expired.len();
    let readiness_total = report.ok + blocking_count;
    let readiness_pct = if readiness_total == 0 {
        if gate.status == GateStatus::Pass { 100 } else { 0 }
    } else {
        (report.ok * 100) / readiness_total
    };

    let timestamp = format_utc(opts.captured_at);
    let short_ev = short_hash(&assessment.evidence_hash);
    let short_pol = short_hash(&assessment.policy_hash);
    let all_prompt = batch_prompt(report, assessment.profile, Some(opts.snapshot_id), Some(&heading_targets));
    let auto_prompt = batch_auto_prompt(report, assessment.profile, Some(opts.snapshot_id), Some(&heading_targets));

    // Document head
    o.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    o.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    o.push_str("<title>pqc report — ");
    write_escaped(&mut o, &heading_targets);
    o.push_str("</title>\n<style>\n");
    o.push_str(STYLESHEET);
    o.push_str("\n</style>\n</head>\n<body class=\"status-");
    o.push_str(status_class);
    o.push_str("\">\n<div class=\"page\">\n");

    // Top bar
    o.push_str("<header class=\"topbar\">\n<div class=\"brand\">");
    o.push_str("<span class=\"brand-mark\">pqc</span>");
    o.push_str("<span class=\"brand-sub\">Post-Quantum Readiness Report</span>");
    o.push_str("</div>\n<div class=\"topbar-actions no-print\">");
    if let Some(prompt) = &auto_prompt
        && n_operator > 0
    {
        o.push_str("<button type=\"button\" class=\"btn btn-primary copy-btn\" data-label=\"Copy agent prompt (automatic fixes)\" data-copy=\"");
        write_escaped(&mut o, prompt);
        o.push_str("\">Copy agent prompt (automatic fixes)</button>");
    }
    if let Some(prompt) = &all_prompt {
        let btn_cls = if auto_prompt.is_some() && n_operator > 0 { "btn copy-btn" } else { "btn btn-primary copy-btn" };
        let _ = write!(o, "<button type=\"button\" class=\"{btn_cls}\" data-label=\"Copy agent prompt (all fixes)\" data-copy=\"");
        write_escaped(&mut o, prompt);
        o.push_str("\">Copy agent prompt (all fixes)</button>");
    }
    o.push_str("<button type=\"button\" class=\"btn\" id=\"theme-toggle\" aria-label=\"Toggle color theme\">Theme</button>");
    o.push_str("<button type=\"button\" class=\"btn\" onclick=\"window.print()\">Print / PDF</button>");
    o.push_str("</div>\n</header>\n");

    // Hero verdict card
    let _ = write!(o, "<section class=\"hero hero-{status_class}\">\n<div class=\"hero-top\">\n<div>\n");
    let _ = write!(
        o,
        "<div class=\"verdict-row\"><span class=\"verdict-pill pill-{status_class}\">{}<span>{status_label}</span></span>",
        status_icon(gate.status)
    );
    let _ = write!(
        o,
        "<span class=\"profile-pill\">{}</span>",
        assessment.profile.as_str()
    );
    if gate.strict {
        o.push_str("<span class=\"strict-pill\">STRICT</span>");
    }
    o.push_str("</div>\n<h1 class=\"hero-title\">");
    write_escaped(&mut o, &heading_targets);
    o.push_str("</h1>\n<p class=\"hero-sub\">");
    o.push_str(status_sub);
    o.push_str("</p>\n</div>\n");

    // Readiness ring/bar summary
    let _ = writeln!(
        o,
        "<div class=\"readiness-box\" aria-label=\"Check readiness\">\
         <div class=\"readiness-val\">{readiness_pct}%</div>\
         <div class=\"readiness-lbl\">{} OK / {blocking_count} blocking</div>\
         <div class=\"progress-track\"><div class=\"progress-fill fill-{status_class}\" style=\"width:{readiness_pct}%\"></div></div>\
         </div>",
        report.ok
    );
    o.push_str("</div>\n");

    // Metadata strip
    o.push_str("<div class=\"meta-strip\">");
    let _ = write!(o, "<span class=\"meta-item\"><strong>Check #{}</strong></span>", opts.snapshot_id);
    let _ = write!(o, "<span class=\"meta-item\">Captured <strong>{timestamp}</strong></span>");
    let _ = write!(
        o,
        "<span class=\"meta-item\">Evidence <code title=\"{}\">{}</code></span>",
        escape_html(&assessment.evidence_hash),
        escape_html(short_ev)
    );
    let _ = write!(
        o,
        "<span class=\"meta-item\">Policy <code title=\"{}\">{}</code></span>",
        escape_html(&assessment.policy_hash),
        escape_html(short_pol)
    );
    if !gate.accepted.is_empty() {
        let _ = write!(
            o,
            "<span class=\"meta-item\">Accepted waivers: <strong>{}</strong></span>",
            gate.accepted.len()
        );
    }
    if !gate.expired.is_empty() {
        let _ = write!(
            o,
            "<span class=\"meta-item meta-warn\">Expired waivers: <strong>{}</strong></span>",
            gate.expired.len()
        );
    }
    o.push_str("</div>\n</section>\n");

    // KPI strip
    o.push_str("<section class=\"kpi-grid\" aria-label=\"Summary counts\">\n");
    write_kpi(&mut o, "auto", "Automatic Fixes", n_auto, "No key distribution or migration", Some("auto"));
    write_kpi(&mut o, "operator", "Operator Action", n_operator, "Key rotation or migration", Some("operator"));
    let waiting_hint = if gate.strict { "Counted (--strict)" } else { "Not blocking gate" };
    write_kpi(&mut o, "waiting", "Waiting on Others", n_waiting, waiting_hint, Some("waiting"));
    write_kpi(&mut o, "check", "Check Manually", n_check, "Verify if in use", Some("check"));
    write_kpi(&mut o, "ok", "OK / Acceptable", report.ok, "Passing checks", None);
    o.push_str("</section>\n");

    // Since-last-check delta banner
    if let Some(s) = &opts.since_last {
        o.push_str("<section class=\"delta-banner\" aria-label=\"Changes since previous check\">\n");
        let _ = write!(
            o,
            "<span class=\"delta-title\">Since check #{} ({})</span><div class=\"delta-pills\">",
            s.snapshot_id,
            format_utc(s.captured_at)
        );
        let _ = write!(o, "<span class=\"delta-pill delta-fixed\">{} fixed</span>", s.fixed);
        let _ = write!(o, "<span class=\"delta-pill delta-new\">{} new</span>", s.new);
        if s.unobserved > 0 {
            let _ = write!(
                o,
                "<span class=\"delta-pill delta-unobs\">{} no longer observed</span>",
                s.unobserved
            );
        }
        o.push_str("</div>\n</section>\n");
    }

    // Batch agent remediation prompt preview
    if let Some(prompt) = &all_prompt {
        let fix_count = n_auto + n_operator;
        o.push_str("<details class=\"prompt-panel no-print\">\n<summary class=\"prompt-summary\">\n");
        let breakdown = if n_auto > 0 && n_operator > 0 {
            format!("{n_auto} automatic, {n_operator} operator action")
        } else if n_auto > 0 {
            format!("{n_auto} automatic fix{}", if n_auto == 1 { "" } else { "es" })
        } else {
            format!("{fix_count} operator-action fix{}", if fix_count == 1 { "" } else { "es" })
        };
        let _ = write!(
            o,
            "<span>Agent remediation prompt <span class=\"prompt-meta\">({breakdown})</span></span>"
        );
        o.push_str("<button type=\"button\" class=\"copy-btn prompt-copy-btn\" data-label=\"Copy agent prompt\" data-copy=\"");
        write_escaped(&mut o, prompt);
        o.push_str("\">Copy agent prompt</button>\n</summary>\n<pre class=\"prompt-pre\">");
        write_escaped(&mut o, prompt);
        o.push_str("</pre>\n</details>\n");
    }

    // Main issues section
    if report.issues.is_empty() {
        o.push_str("<section class=\"empty-pass\">\n<div class=\"empty-pass-icon\">");
        o.push_str(status_icon(GateStatus::Pass));
        o.push_str("</div>\n<h2>No problems found under this profile.</h2>\n");
        let _ = writeln!(
            o,
            "<p>{} item(s) checked and confirmed OK or acceptable under <code>{}</code>.</p>",
            report.ok,
            assessment.profile.as_str()
        );
        o.push_str("</section>\n");
    } else {
        // Filter bar
        o.push_str("<section class=\"controls no-print\" aria-label=\"Filter issues\">\n");
        o.push_str("<div class=\"chip-row\" role=\"group\" aria-label=\"Filter by category\">");
        write_cat_chip(&mut o, "all", "All", total_issues, true);
        if n_auto > 0 {
            write_cat_chip(&mut o, "auto", "Automatic Fixes", n_auto, false);
        }
        if n_operator > 0 {
            write_cat_chip(&mut o, "operator", "Operator Action", n_operator, false);
        }
        if n_waiting > 0 {
            write_cat_chip(&mut o, "waiting", "Waiting on Others", n_waiting, false);
        }
        if n_check > 0 {
            write_cat_chip(&mut o, "check", "Check Manually", n_check, false);
        }
        o.push_str("</div>\n<div class=\"controls-right\">");
        o.push_str("<div class=\"chip-row\" role=\"group\" aria-label=\"Filter by severity\">");
        for (val, lbl, active) in [
            ("all", "Any severity", true),
            ("p0", "Critical", false),
            ("p1", "High", false),
            ("p2", "Medium", false),
            ("p3", "Info", false),
        ] {
            let cls = if active { "chip sev-chip active" } else { "chip sev-chip" };
            let _ = write!(
                o,
                "<button type=\"button\" class=\"{cls}\" data-sev=\"{val}\">{lbl}</button>"
            );
        }
        o.push_str("</div>\n<input type=\"search\" id=\"issue-search\" class=\"search-input\" placeholder=\"Search hosts, paths, algorithms…\" aria-label=\"Search issues\">");
        o.push_str("<button type=\"button\" class=\"btn btn-sm\" id=\"expand-toggle\" aria-expanded=\"false\">Expand all</button>");
        o.push_str("</div>\n</section>\n");

        // Grouped sections
        let sections = [
            (Section::Automatic, "auto", "Automatic Fixes", "Local upgrades and config changes — no key distribution or migration", "Remediation steps"),
            (Section::OperatorAction, "operator", "Requires Operator Action", "Key rotation, distribution, or data migration", "Remediation steps"),
            (Section::WaitingOnOthers, "waiting", "Waiting on Others", "", "What you can do"),
            (Section::CheckManually, "check", "Check Manually", "", "What to verify"),
        ];
        o.push_str("<main id=\"issues-root\">\n");
        let mut idx = 0usize;
        for (sec, cat_slug, heading, subtitle, fix_label) in sections {
            let items: Vec<&Issue> = report.issues.iter().filter(|i| i.section() == sec).collect();
            if items.is_empty() {
                continue;
            }
            let _ = write!(
                o,
                "<section class=\"issue-group\" data-group-cat=\"{cat_slug}\">\n\
                 <div class=\"group-header\"><h2 class=\"group-title group-{cat_slug}\">{heading}</h2>\
                 <span class=\"group-count\">{}</span>",
                items.len()
            );
            if !subtitle.is_empty() {
                let _ = write!(o, "<span class=\"group-sub\">{subtitle}</span>");
            }
            o.push_str("</div>\n");
            for item in items {
                idx += 1;
                let prompt = (item.category != Category::WaitingOnOthers)
                    .then(|| issue_prompt(item, assessment.profile, Some(opts.snapshot_id)));
                write_issue_card(&mut o, idx, cat_slug, fix_label, item, prompt.as_deref());
            }
            o.push_str("</section>\n");
        }
        o.push_str("<div id=\"no-matches\" class=\"empty-filter\" hidden>No issues match the current filter.</div>\n");
        o.push_str("</main>\n");
    }

    // Coverage gaps & notes
    if !report.unchecked.is_empty() || report.unreadable > 0 || !opts.notes.is_empty() {
        o.push_str("<section class=\"callout-panel\" aria-label=\"Coverage and notes\">\n");
        if !report.unchecked.is_empty() || report.unreadable > 0 {
            o.push_str("<div class=\"callout-block\">\n<h3>Could Not Check</h3>\n<ul class=\"callout-list\">\n");
            for u in &report.unchecked {
                o.push_str("<li>");
                write_escaped(&mut o, u);
                o.push_str("</li>\n");
            }
            if report.unreadable > 0 {
                let _ = write!(
                    o,
                    "<li>{} private file(s) were unreadable without root (run ",
                    report.unreadable
                );
                write_rich_text(&mut o, "`sudo pqc`");
                o.push_str(")</li>\n");
            }
            o.push_str("</ul>\n</div>\n");
        }
        if !opts.notes.is_empty() {
            o.push_str("<div class=\"callout-block\">\n<h3>Notes</h3>\n<ul class=\"callout-list\">\n");
            for note in opts.notes {
                o.push_str("<li>");
                write_rich_text(&mut o, note);
                o.push_str("</li>\n");
            }
            o.push_str("</ul>\n</div>\n");
        }
        o.push_str("</section>\n");
    }

    // Collapsible technical appendix
    o.push_str("<details class=\"appendix\">\n<summary class=\"appendix-summary\">");
    let _ = write!(
        o,
        "<span>Technical Appendix</span><span class=\"appendix-meta\">{} target(s) · {} finding(s)</span>",
        snapshot.targets.len(),
        assessment.findings.len()
    );
    o.push_str("</summary>\n<div class=\"appendix-body\">\n");

    // Target inventory table
    o.push_str("<h3>Target Inventory</h3>\n<div class=\"table-wrap\"><table>\n<thead><tr>");
    o.push_str("<th>Target ID</th><th>Owner</th><th>Modes</th><th>Scope / Endpoint</th>");
    o.push_str("</tr></thead>\n<tbody>\n");
    for t in &snapshot.targets {
        write_target_row(&mut o, t);
    }
    o.push_str("</tbody>\n</table></div>\n");

    // Raw findings table
    o.push_str("<h3>Raw Findings</h3>\n");
    if assessment.findings.is_empty() {
        o.push_str("<p class=\"muted\">No findings recorded.</p>\n");
    } else {
        o.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
        o.push_str("<th>Severity</th><th>Verdict</th><th>Rule</th><th>Role</th><th>Algorithm</th><th>Target</th><th>Locator</th><th>Key</th>");
        o.push_str("</tr></thead>\n<tbody>\n");
        for f in &assessment.findings {
            write_finding_row(&mut o, f);
        }
        o.push_str("</tbody>\n</table></div>\n");
    }
    o.push_str("</div>\n</details>\n");

    // Footer
    o.push_str("<footer class=\"footer\">\n<span>Generated by <strong>pqc</strong> — self-contained offline report</span>\n");
    let _ = writeln!(
        o,
        "<span>Profile <code>{}</code> · Snapshot #{}</span>",
        assessment.profile.as_str(),
        opts.snapshot_id
    );
    o.push_str("</footer>\n</div>\n<script>\n");
    o.push_str(SCRIPT);
    o.push_str("\n</script>\n</body>\n</html>\n");
    o
}

fn write_kpi(o: &mut String, slug: &str, label: &str, count: usize, hint: &str, filter_cat: Option<&str>) {
    let dimmed = if count == 0 && filter_cat.is_some() { " kpi-zero" } else { "" };
    if let Some(cat) = filter_cat {
        let _ = writeln!(
            o,
            "<button type=\"button\" class=\"kpi kpi-{slug}{dimmed}\" data-kpi-cat=\"{cat}\">\
             <span class=\"kpi-label\">{label}</span>\
             <span class=\"kpi-value\">{count}</span>\
             <span class=\"kpi-hint\">{hint}</span>\
             </button>"
        );
    } else {
        let _ = writeln!(
            o,
            "<div class=\"kpi kpi-{slug}\">\
             <span class=\"kpi-label\">{label}</span>\
             <span class=\"kpi-value\">{count}</span>\
             <span class=\"kpi-hint\">{hint}</span>\
             </div>"
        );
    }
}

fn write_cat_chip(o: &mut String, slug: &str, label: &str, count: usize, active: bool) {
    let cls = if active { "chip cat-chip active" } else { "chip cat-chip" };
    let _ = write!(
        o,
        "<button type=\"button\" class=\"{cls}\" data-cat=\"{slug}\">{label} <span class=\"chip-count\">{count}</span></button>"
    );
}

fn domain_meta(d: Domain) -> (&'static str, &'static str, &'static str) {
    match d {
        Domain::Ssh => (
            "ssh",
            "SSH",
            "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" aria-hidden=\"true\"><path d=\"M6 8.5L10.5 12L6 15.5\" stroke=\"#4ade80\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/><path d=\"M12.5 15.5H18\" stroke=\"#4ade80\" stroke-width=\"2.2\" stroke-linecap=\"round\"/></svg>",
        ),
        Domain::Tls => (
            "tls",
            "HTTPS / TLS",
            "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" aria-hidden=\"true\"><rect x=\"5.5\" y=\"10.5\" width=\"13\" height=\"9\" rx=\"2.4\" stroke=\"#ffffff\" stroke-width=\"2\"/><path d=\"M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5\" stroke=\"#ffffff\" stroke-width=\"2\" stroke-linecap=\"round\"/><circle cx=\"12\" cy=\"15\" r=\"1.3\" fill=\"#ffffff\"/></svg>",
        ),
        Domain::Web => (
            "web",
            "Web Server",
            "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" aria-hidden=\"true\"><rect x=\"4.5\" y=\"5.5\" width=\"15\" height=\"5\" rx=\"1.5\" stroke=\"#ffffff\" stroke-width=\"1.9\"/><rect x=\"4.5\" y=\"13.5\" width=\"15\" height=\"5\" rx=\"1.5\" stroke=\"#ffffff\" stroke-width=\"1.9\"/><circle cx=\"8\" cy=\"8\" r=\"1\" fill=\"#ffffff\"/><circle cx=\"8\" cy=\"16\" r=\"1\" fill=\"#ffffff\"/><path d=\"M12 8h4.5M12 16h4.5\" stroke=\"#ffffff\" stroke-width=\"1.7\" stroke-linecap=\"round\"/></svg>",
        ),
        Domain::Certificates => (
            "certs",
            "Certificates",
            "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"9.5\" r=\"4.5\" stroke=\"#ffffff\" stroke-width=\"2\"/><path d=\"M9.5 13.5L8.2 19.5L12 17.6L15.8 19.5L14.5 13.5\" stroke=\"#ffffff\" stroke-width=\"1.9\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>",
        ),
        Domain::Tailscale => (
            "tailscale",
            "Tailscale",
            "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"7\" cy=\"7\" r=\"1.7\" fill=\"rgba(255,255,255,0.42)\"/><circle cx=\"12\" cy=\"7\" r=\"1.7\" fill=\"rgba(255,255,255,0.42)\"/><circle cx=\"17\" cy=\"7\" r=\"1.7\" fill=\"rgba(255,255,255,0.42)\"/><circle cx=\"7\" cy=\"12\" r=\"1.85\" fill=\"#ffffff\"/><circle cx=\"12\" cy=\"12\" r=\"1.85\" fill=\"#ffffff\"/><circle cx=\"17\" cy=\"12\" r=\"1.85\" fill=\"#ffffff\"/><circle cx=\"7\" cy=\"17\" r=\"1.7\" fill=\"rgba(255,255,255,0.42)\"/><circle cx=\"12\" cy=\"17\" r=\"1.85\" fill=\"#ffffff\"/><circle cx=\"17\" cy=\"17\" r=\"1.7\" fill=\"rgba(255,255,255,0.42)\"/></svg>",
        ),
        Domain::WireGuard => (
            "wireguard",
            "WireGuard",
            "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" aria-hidden=\"true\"><path d=\"M12 4.5L18.5 7.2V12.2C18.5 16.1 15.7 18.9 12 20.2C8.3 18.9 5.5 16.1 5.5 12.2V7.2L12 4.5Z\" stroke=\"#ffffff\" stroke-width=\"2\" stroke-linejoin=\"round\"/><path d=\"M9 12.2C9 10.6 10.3 9.3 12 9.3C13.7 9.3 15 10.6 15 12.2\" stroke=\"#ffffff\" stroke-width=\"1.9\" stroke-linecap=\"round\"/><circle cx=\"12\" cy=\"14.2\" r=\"1.3\" fill=\"#ffffff\"/></svg>",
        ),
        Domain::Age => (
            "age",
            "age / sops",
            "<svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"9\" cy=\"12\" r=\"3.6\" stroke=\"#ffffff\" stroke-width=\"2\"/><path d=\"M12.6 12H19.5M16.5 12V15M19 12V14.5\" stroke=\"#ffffff\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>",
        ),
    }
}

fn category_label(c: Category) -> &'static str {
    match c {
        Category::FixNow => "Fix Now",
        Category::FixSoon => "Fix Soon",
        Category::WaitingOnOthers => "Waiting on Others",
        Category::CheckManually => "Check Manually",
    }
}

fn write_issue_card(
    o: &mut String,
    index: usize,
    cat_slug: &str,
    fix_label: &str,
    item: &Issue,
    prompt: Option<&str>,
) {
    let sev_slug = severity_slug(item.severity);
    let sev_text = severity_word(item.severity).to_uppercase();
    let cat_label = category_label(item.category);
    let (dom_slug, dom_label, dom_svg) = domain_meta(item.domain);
    let _ = write!(
        o,
        "<details class=\"issue-card sev-{sev_slug}\" data-cat=\"{cat_slug}\" data-sev=\"{sev_slug}\" data-domain=\"{dom_slug}\">\n\
         <summary class=\"issue-summary\">\n\
         <span class=\"domain-tile domain-{dom_slug}\" title=\"{dom_label}\" aria-hidden=\"true\">{dom_svg}</span>\n\
         <div class=\"issue-main\">\n\
         <div class=\"issue-top-row\">\n\
         <span class=\"issue-num\">#{index}</span>\n\
         <h3 class=\"issue-title\">"
    );
    write_escaped(o, &item.title);
    o.push_str("</h3>\n</div>\n<p class=\"issue-quint\">");
    write_escaped(o, &item.summary);
    let _ = write!(
        o,
        "</p>\n<div class=\"issue-badges\">\n\
         <span class=\"badge badge-{sev_slug}\">{sev_text}</span>"
    );
    if item.conditional {
        o.push_str("<span class=\"badge badge-cond\">IF IN USE</span>");
    }
    let _ = write!(o, "<span class=\"badge badge-cat\">{cat_label}</span>");
    if item.is_actionable() {
        let (rem_cls, rem_lbl) = match item.remediation {
            Remediation::Automatic => ("badge-auto", "Automatic"),
            Remediation::OperatorAction => ("badge-operator", "Operator Action"),
        };
        let _ = write!(o, "<span class=\"badge {rem_cls}\">{rem_lbl}</span>");
    }
    let _ = write!(o, "<span class=\"badge badge-domain\">{dom_label}</span>");
    for t in &item.targets {
        o.push_str("<span class=\"target-tag\">");
        write_escaped(o, t);
        o.push_str("</span>");
    }
    o.push_str("\n</div>\n</div>\n<div class=\"issue-right no-print\">");
    if let Some(p) = prompt {
        o.push_str("<button type=\"button\" class=\"copy-btn quick-copy-btn\" data-label=\"Copy prompt\" data-copy=\"");
        write_escaped(o, p);
        o.push_str("\">Copy prompt</button>");
    }
    o.push_str("<span class=\"issue-chevron\" aria-hidden=\"true\">&#x203A;</span></div>\n</summary>\n<div class=\"issue-body\">\n");

    if !item.details.is_empty() {
        o.push_str("<div class=\"issue-section\">\n<div class=\"section-label\">Observed</div>\n<ul class=\"detail-list\">\n");
        for d in &item.details {
            o.push_str("<li>");
            write_escaped(o, d);
            o.push_str("</li>\n");
        }
        o.push_str("</ul>\n</div>\n");
    }

    if !item.fix.is_empty() {
        let _ = write!(
            o,
            "<div class=\"issue-section fix-box\">\n<div class=\"section-label\">{fix_label}</div>\n<ol class=\"fix-list\">\n"
        );
        for f in &item.fix {
            o.push_str("<li>");
            write_rich_text(o, f);
            o.push_str("</li>\n");
        }
        o.push_str("</ol>\n</div>\n");
    }

    if let Some(prompt) = prompt {
        o.push_str("<div class=\"issue-prompt no-print\">\n<details class=\"prompt-details\">\n<summary class=\"prompt-summary\">\n");
        o.push_str("<span>Agent remediation prompt</span>");
        o.push_str("<button type=\"button\" class=\"copy-btn prompt-copy-btn\" data-label=\"Copy agent prompt\" data-copy=\"");
        write_escaped(o, prompt);
        o.push_str("\">Copy agent prompt</button>\n</summary>\n<pre class=\"prompt-pre\">");
        write_escaped(o, prompt);
        o.push_str("</pre>\n</details>\n</div>\n");
    }

    o.push_str("</div>\n</details>\n");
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
    }
    write_escaped(o, &parts.join(" · "));
    o.push_str("</td></tr>\n");
}

fn write_finding_row(o: &mut String, f: &Finding) {
    let eff_sev = f.severity.filter(|_| f.verdict != Verdict::Unknown).or(f.conditional_severity);
    let sev_slug = severity_slug(eff_sev);
    let sev_word = severity_word(eff_sev).to_uppercase();
    let alg = f.algorithm.as_deref().map(alg_name).unwrap_or_else(|| "—".to_string());
    let verdict_cls = match f.verdict {
        Verdict::Pass | Verdict::Stopgap => "verdict-ok",
        Verdict::Fail | Verdict::LegacyException => "verdict-bad",
        Verdict::Transitional | Verdict::Unknown => "verdict-warn",
    };

    o.push_str("<tr><td><span class=\"badge badge-sm badge-");
    o.push_str(sev_slug);
    o.push_str("\">");
    o.push_str(&sev_word);
    o.push_str("</span></td><td><span class=\"verdict-text ");
    o.push_str(verdict_cls);
    o.push_str("\">");
    o.push_str(f.verdict.as_str());
    o.push_str("</span></td><td><code>");
    write_escaped(o, &f.rule);
    o.push_str("</code></td><td>");
    o.push_str(role_label(f.role));
    o.push_str("</td><td>");
    write_escaped(o, &alg);
    o.push_str("</td><td><code>");
    write_escaped(o, &f.target);
    o.push_str("</code></td><td class=\"loc-cell\"><code>");
    write_escaped(o, &f.locator);
    o.push_str("</code></td><td><code title=\"");
    write_escaped(o, &f.key);
    o.push_str("\">");
    write_escaped(o, short_hash(&f.key));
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
        Role::VpnKex => "WireGuard",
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

fn severity_slug(s: Option<Tier>) -> &'static str {
    match s {
        Some(Tier::P0) => "p0",
        Some(Tier::P1) => "p1",
        Some(Tier::P2) => "p2",
        Some(Tier::P3) => "p3",
        None => "p1",
    }
}

fn short_hash(h: &str) -> &str {
    h.get(..12).unwrap_or(h)
}

fn status_icon(status: GateStatus) -> &'static str {
    match status {
        GateStatus::Pass => "<svg width=\"16\" height=\"16\" viewBox=\"0 0 16 16\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"8\" cy=\"8\" r=\"7\" stroke=\"currentColor\" stroke-width=\"1.7\"/><path d=\"M5 8.2l2 2 4-4.2\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>",
        GateStatus::Fail => "<svg width=\"16\" height=\"16\" viewBox=\"0 0 16 16\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"8\" cy=\"8\" r=\"7\" stroke=\"currentColor\" stroke-width=\"1.7\"/><path d=\"M5.5 5.5l5 5M10.5 5.5l-5 5\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\"/></svg>",
        GateStatus::Partial => "<svg width=\"16\" height=\"16\" viewBox=\"0 0 16 16\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"8\" cy=\"8\" r=\"7\" stroke=\"currentColor\" stroke-width=\"1.7\"/><path d=\"M8 4.8v3.8M8 11.2h.01\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\"/></svg>",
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

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    write_escaped(&mut out, s);
    out
}

/// Render plain text with paired `` `code` `` spans. Multi-token commands and
/// config directives receive an inline copy button; all content is HTML-escaped.
fn write_rich_text(o: &mut String, s: &str) {
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        write_escaped(o, &rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('`') {
            let code = &after[..end];
            if !code.is_empty() {
                let copyable = code.contains(' ') || code.contains('/') || code.contains(';') || code.contains('-');
                if copyable {
                    o.push_str("<span class=\"cmd-wrap\"><code>");
                    write_escaped(o, code);
                    o.push_str("</code><button type=\"button\" class=\"copy-btn no-print\" data-copy=\"");
                    write_escaped(o, code);
                    o.push_str("\" aria-label=\"Copy command\">Copy</button></span>");
                } else {
                    o.push_str("<code>");
                    write_escaped(o, code);
                    o.push_str("</code>");
                }
            }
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

const STYLESHEET: &str = r#":root {
  --bg: #f6f7fa;
  --surface: #ffffff;
  --surface-subtle: #f1f4f9;
  --border: #e1e6ef;
  --border-strong: #cbd3e1;
  --ink: #111827;
  --ink-muted: #556074;
  --code-bg: #eef2f8;
  --code-ink: #1e293b;
  --pass: #059669;
  --pass-bg: #ecfdf5;
  --pass-bd: #a7f3d0;
  --fail: #dc2626;
  --fail-bg: #fef2f2;
  --fail-bd: #fecaca;
  --partial: #d97706;
  --partial-bg: #fffbeb;
  --partial-bd: #fde68a;
  --p0: #dc2626;
  --p0-bg: #fef2f2;
  --p1: #ea580c;
  --p1-bg: #fff7ed;
  --p2: #ca8a04;
  --p2-bg: #fefce8;
  --p3: #2563eb;
  --p3-bg: #eff6ff;
  --waiting: #4f46e5;
  --shadow: 0 1px 2px rgba(15, 23, 42, 0.05), 0 4px 14px rgba(15, 23, 42, 0.04);
  --radius: 12px;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #0b0f17;
    --surface: #131a26;
    --surface-subtle: #1a2333;
    --border: #253146;
    --border-strong: #34445f;
    --ink: #f1f5f9;
    --ink-muted: #94a3b8;
    --code-bg: #1e293b;
    --code-ink: #e2e8f0;
    --pass: #34d399;
    --pass-bg: rgba(16, 185, 129, 0.14);
    --pass-bd: rgba(52, 211, 153, 0.35);
    --fail: #f87171;
    --fail-bg: rgba(239, 68, 68, 0.14);
    --fail-bd: rgba(248, 113, 113, 0.35);
    --partial: #fbbf24;
    --partial-bg: rgba(245, 158, 11, 0.14);
    --partial-bd: rgba(251, 191, 36, 0.35);
    --p0: #f87171;
    --p0-bg: rgba(239, 68, 68, 0.16);
    --p1: #fb923c;
    --p1-bg: rgba(249, 115, 22, 0.16);
    --p2: #facc15;
    --p2-bg: rgba(234, 179, 8, 0.15);
    --p3: #60a5fa;
    --p3-bg: rgba(59, 130, 246, 0.16);
    --waiting: #818cf8;
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.3), 0 8px 24px rgba(0, 0, 0, 0.25);
  }
}
:root[data-theme="dark"] {
  --bg: #0b0f17;
  --surface: #131a26;
  --surface-subtle: #1a2333;
  --border: #253146;
  --border-strong: #34445f;
  --ink: #f1f5f9;
  --ink-muted: #94a3b8;
  --code-bg: #1e293b;
  --code-ink: #e2e8f0;
  --pass: #34d399;
  --pass-bg: rgba(16, 185, 129, 0.14);
  --pass-bd: rgba(52, 211, 153, 0.35);
  --fail: #f87171;
  --fail-bg: rgba(239, 68, 68, 0.14);
  --fail-bd: rgba(248, 113, 113, 0.35);
  --partial: #fbbf24;
  --partial-bg: rgba(245, 158, 11, 0.14);
  --partial-bd: rgba(251, 191, 36, 0.35);
  --p0: #f87171;
  --p0-bg: rgba(239, 68, 68, 0.16);
  --p1: #fb923c;
  --p1-bg: rgba(249, 115, 22, 0.16);
  --p2: #facc15;
  --p2-bg: rgba(234, 179, 8, 0.15);
  --p3: #60a5fa;
  --p3-bg: rgba(59, 130, 246, 0.16);
  --waiting: #818cf8;
  --shadow: 0 1px 2px rgba(0, 0, 0, 0.3), 0 8px 24px rgba(0, 0, 0, 0.25);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
  font-size: 15px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
code {
  font-family: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
  font-size: 0.87em;
  background: var(--code-bg);
  color: var(--code-ink);
  padding: 0.12em 0.42em;
  border-radius: 5px;
  word-break: break-word;
}
.page { max-width: 1060px; margin: 0 auto; padding: 24px 20px 56px; }
.topbar {
  display: flex; align-items: center; justify-content: space-between;
  gap: 16px; margin-bottom: 18px; flex-wrap: wrap;
}
.brand { display: flex; align-items: center; gap: 10px; }
.brand-mark {
  font-family: ui-monospace, "SFMono-Regular", Menlo, monospace;
  font-weight: 700; font-size: 13px; letter-spacing: 0.04em;
  padding: 4px 9px; border-radius: 7px;
  background: var(--ink); color: var(--bg);
}
.brand-sub { font-weight: 600; color: var(--ink-muted); font-size: 14px; }
.topbar-actions { display: flex; gap: 8px; }
.btn {
  appearance: none; border: 1px solid var(--border); background: var(--surface);
  color: var(--ink); font: inherit; font-size: 13px; font-weight: 500;
  padding: 6px 12px; border-radius: 8px; cursor: pointer;
  transition: border-color 0.15s, background 0.15s;
}
.btn:hover { border-color: var(--border-strong); background: var(--surface-subtle); }
.btn-sm { font-size: 12.5px; padding: 5px 10px; }
.hero {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 16px; padding: 24px 26px 20px; box-shadow: var(--shadow);
  position: relative; overflow: hidden; margin-bottom: 18px;
}
.hero::before {
  content: ""; position: absolute; inset: 0 0 auto 0; height: 4px;
}
.hero-pass::before { background: var(--pass); }
.hero-fail::before { background: var(--fail); }
.hero-partial::before { background: var(--partial); }
.hero-top {
  display: flex; justify-content: space-between; align-items: flex-start;
  gap: 24px; flex-wrap: wrap;
}
.verdict-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
.verdict-pill {
  display: inline-flex; align-items: center; gap: 6px;
  font-weight: 700; font-size: 12px; letter-spacing: 0.06em;
  padding: 4px 10px; border-radius: 999px; border: 1px solid transparent;
}
.pill-pass { color: var(--pass); background: var(--pass-bg); border-color: var(--pass-bd); }
.pill-fail { color: var(--fail); background: var(--fail-bg); border-color: var(--fail-bd); }
.pill-partial { color: var(--partial); background: var(--partial-bg); border-color: var(--partial-bd); }
.profile-pill, .strict-pill {
  font-family: ui-monospace, "SFMono-Regular", Menlo, monospace;
  font-size: 11.5px; font-weight: 600; padding: 4px 9px; border-radius: 999px;
  background: var(--surface-subtle); border: 1px solid var(--border); color: var(--ink-muted);
}
.strict-pill { color: var(--p1); border-color: var(--p1); background: var(--p1-bg); }
.hero-title { margin: 0 0 4px; font-size: 24px; font-weight: 700; letter-spacing: -0.02em; line-height: 1.25; }
.hero-sub { margin: 0; color: var(--ink-muted); font-size: 14px; }
.readiness-box {
  min-width: 190px; background: var(--surface-subtle); border: 1px solid var(--border);
  border-radius: 12px; padding: 12px 16px;
}
.readiness-val { font-size: 26px; font-weight: 700; letter-spacing: -0.02em; line-height: 1.1; }
.readiness-lbl { font-size: 12.5px; color: var(--ink-muted); margin: 2px 0 8px; }
.progress-track { height: 7px; border-radius: 999px; background: var(--border); overflow: hidden; }
.progress-fill { height: 100%; border-radius: 999px; }
.fill-pass { background: var(--pass); }
.fill-fail { background: var(--fail); }
.fill-partial { background: var(--partial); }
.meta-strip {
  display: flex; flex-wrap: wrap; gap: 10px 18px;
  margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--border);
  font-size: 13px; color: var(--ink-muted);
}
.meta-item strong { color: var(--ink); font-weight: 600; }
.meta-warn strong { color: var(--fail); }
.kpi-grid {
  display: grid; grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 12px; margin-bottom: 18px;
}
@media (max-width: 820px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.kpi {
  display: flex; flex-direction: column; align-items: flex-start; text-align: left;
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 14px 16px; box-shadow: var(--shadow); font: inherit; color: var(--ink);
  transition: transform 0.12s, border-color 0.15s;
}
button.kpi { cursor: pointer; }
button.kpi:hover { border-color: var(--border-strong); transform: translateY(-1px); }
.kpi-zero { opacity: 0.65; }
.kpi-label { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ink-muted); }
.kpi-value { font-size: 28px; font-weight: 700; letter-spacing: -0.02em; line-height: 1.2; margin: 4px 0 2px; }
.kpi-hint { font-size: 12px; color: var(--ink-muted); }
.kpi-auto .kpi-value { color: var(--p3); }
.kpi-operator .kpi-value { color: var(--p0); }
.kpi-waiting .kpi-value { color: var(--waiting); }
.kpi-check .kpi-value { color: var(--p2); }
.kpi-ok .kpi-value { color: var(--pass); }
.delta-banner {
  display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap;
  gap: 10px; background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 12px 16px; margin-bottom: 18px; font-size: 13.5px;
}
.delta-title { color: var(--ink-muted); font-weight: 500; }
.delta-pills { display: flex; gap: 8px; flex-wrap: wrap; }
.delta-pill { font-weight: 600; font-size: 12.5px; padding: 3px 10px; border-radius: 999px; }
.delta-fixed { color: var(--pass); background: var(--pass-bg); }
.delta-new { color: var(--fail); background: var(--fail-bg); }
.delta-unobs { color: var(--partial); background: var(--partial-bg); }
.controls {
  display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap;
  gap: 10px; margin-bottom: 18px; padding: 12px 14px;
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
}
.controls-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.chip-row { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  appearance: none; border: 1px solid var(--border); background: var(--surface-subtle);
  color: var(--ink-muted); font: inherit; font-size: 12.5px; font-weight: 600;
  padding: 5px 10px; border-radius: 999px; cursor: pointer;
  display: inline-flex; align-items: center; gap: 5px;
}
.chip:hover { color: var(--ink); border-color: var(--border-strong); }
.chip.active { background: var(--ink); color: var(--bg); border-color: var(--ink); }
.chip-count { opacity: 0.75; font-size: 11.5px; }
.search-input {
  border: 1px solid var(--border); background: var(--bg); color: var(--ink);
  font: inherit; font-size: 13px; padding: 6px 11px; border-radius: 8px; min-width: 210px;
}
.search-input:focus { outline: 2px solid var(--p3); outline-offset: 1px; }
.issue-group { margin-bottom: 24px; }
.group-header { display: flex; align-items: baseline; flex-wrap: wrap; gap: 6px 10px; margin: 0 0 12px; }
.group-title { margin: 0; font-size: 15px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; }
.group-auto { color: var(--p3); }
.group-operator { color: var(--p0); }
.group-waiting { color: var(--waiting); }
.group-check { color: var(--p2); }
.group-sub { font-size: 13px; color: var(--ink-muted); }
.group-count {
  font-size: 12px; font-weight: 700; padding: 2px 8px; border-radius: 999px;
  background: var(--surface-subtle); border: 1px solid var(--border); color: var(--ink-muted);
}
.issue-card {
  background: var(--surface); border: 1px solid var(--border);
  border-left: 4px solid var(--border-strong); border-radius: var(--radius);
  margin-bottom: 10px; box-shadow: var(--shadow);
  transition: border-color 0.15s, box-shadow 0.15s;
}
.issue-card:hover { border-color: var(--border-strong); }
.issue-card.sev-p0 { border-left-color: var(--p0); }
.issue-card.sev-p1 { border-left-color: var(--p1); }
.issue-card.sev-p2 { border-left-color: var(--p2); }
.issue-card.sev-p3 { border-left-color: var(--p3); }
.issue-summary {
  display: flex; align-items: flex-start; gap: 14px;
  padding: 14px 16px; cursor: pointer; list-style: none;
  border-radius: var(--radius);
}
.issue-summary::-webkit-details-marker { display: none; }
.issue-card[open] > .issue-summary {
  border-bottom: 1px solid var(--border);
  border-radius: var(--radius) var(--radius) 0 0;
}
.domain-tile {
  width: 38px; height: 38px; border-radius: 10px; flex-shrink: 0;
  display: inline-flex; align-items: center; justify-content: center;
  margin-top: 1px;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.24), 0 1px 3px rgba(15, 23, 42, 0.2);
}
.domain-ssh { background: linear-gradient(160deg, #27303f, #131822); }
.domain-tls { background: linear-gradient(160deg, #0d9488, #0f766e); }
.domain-web { background: linear-gradient(160deg, #6366f1, #4338ca); }
.domain-certs { background: linear-gradient(160deg, #ea580c, #c2410c); }
.domain-tailscale { background: linear-gradient(160deg, #2563eb, #1d4ed8); }
.domain-wireguard { background: linear-gradient(160deg, #dc2626, #991b1b); }
.domain-age { background: linear-gradient(160deg, #7c3aed, #5b21b6); }
.issue-main { flex: 1; min-width: 0; }
.issue-top-row { display: flex; align-items: baseline; gap: 8px; }
.issue-num { font-family: ui-monospace, Menlo, monospace; font-size: 12px; font-weight: 600; color: var(--ink-muted); flex-shrink: 0; }
.issue-title { margin: 0; font-size: 15.5px; font-weight: 650; line-height: 1.32; color: var(--ink); }
.issue-quint { margin: 3px 0 8px; font-size: 13.5px; color: var(--ink-muted); line-height: 1.4; }
.issue-badges { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.issue-right {
  display: flex; align-items: center; gap: 8px; flex-shrink: 0; margin-top: 2px;
}
.quick-copy-btn { padding: 4px 9px; font-size: 12px; }
.issue-chevron {
  display: inline-flex; align-items: center; justify-content: center;
  width: 24px; height: 24px; border-radius: 6px;
  font-size: 18px; line-height: 1; color: var(--ink-muted);
  transition: transform 0.16s ease, background 0.15s;
}
.issue-summary:hover .issue-chevron { background: var(--surface-subtle); color: var(--ink); }
.issue-card[open] > .issue-summary .issue-chevron { transform: rotate(90deg); }
.issue-body { padding: 14px 18px 16px 68px; }
@media (max-width: 640px) {
  .issue-summary { flex-wrap: wrap; }
  .issue-body { padding: 12px 14px 14px; }
}
.badge {
  font-size: 10.5px; font-weight: 700; letter-spacing: 0.05em;
  padding: 2px 7px; border-radius: 6px; text-transform: uppercase;
}
.badge-sm { font-size: 10.5px; padding: 1px 6px; }
.badge-p0 { color: var(--p0); background: var(--p0-bg); }
.badge-p1 { color: var(--p1); background: var(--p1-bg); }
.badge-p2 { color: var(--p2); background: var(--p2-bg); }
.badge-p3 { color: var(--p3); background: var(--p3-bg); }
.badge-cond { color: var(--ink-muted); background: var(--surface-subtle); border: 1px solid var(--border); }
.badge-cat { color: var(--ink-muted); background: transparent; border: 1px solid var(--border); font-weight: 600; }
.badge-domain { color: var(--ink-muted); background: var(--surface-subtle); font-weight: 600; }
.badge-auto { color: var(--p3); background: var(--p3-bg); }
.badge-operator { color: var(--p1); background: var(--p1-bg); }
.target-tag {
  font-family: ui-monospace, Menlo, monospace; font-size: 11px;
  color: var(--ink-muted); background: var(--surface-subtle);
  padding: 2px 7px; border-radius: 5px;
}
.issue-section { margin-top: 10px; }
.issue-section:first-child { margin-top: 0; }
.section-label {
  font-size: 11.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em;
  color: var(--ink-muted); margin-bottom: 6px;
}
.detail-list {
  margin: 0; padding-left: 18px; font-size: 13.5px; color: var(--ink-muted);
}
.detail-list li { margin-bottom: 3px; font-family: ui-monospace, "SFMono-Regular", Menlo, monospace; font-size: 12.8px; color: var(--ink); }
.fix-box {
  background: var(--surface-subtle); border: 1px solid var(--border);
  border-radius: 10px; padding: 12px 14px;
}
.fix-list { margin: 0; padding-left: 20px; font-size: 14px; }
.fix-list li { margin-bottom: 6px; }
.fix-list li:last-child { margin-bottom: 0; }
.cmd-wrap { display: inline-flex; align-items: center; gap: 4px; vertical-align: baseline; max-width: 100%; flex-wrap: wrap; }
.copy-btn {
  appearance: none; border: 1px solid var(--border-strong); background: var(--surface);
  color: var(--ink-muted); font: inherit; font-size: 11px; font-weight: 600;
  padding: 1px 6px; border-radius: 5px; cursor: pointer;
}
.copy-btn:hover { color: var(--ink); border-color: var(--ink-muted); }
.copy-btn.copied { color: var(--pass); border-color: var(--pass); }
.btn-primary {
  background: var(--ink); color: var(--bg); border-color: var(--ink);
}
.btn-primary:hover { opacity: 0.88; background: var(--ink); color: var(--bg); border-color: var(--ink); }
.btn-primary.copied { background: var(--pass); border-color: var(--pass); color: #ffffff; }
.prompt-panel {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); margin-bottom: 16px; box-shadow: var(--shadow);
}
.issue-prompt { margin-top: 10px; }
.prompt-details {
  border: 1px solid var(--border); border-radius: 10px; background: var(--surface-subtle);
}
.prompt-summary {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 9px 12px; cursor: pointer; font-size: 13px; font-weight: 600;
  color: var(--ink); list-style: none; flex-wrap: wrap;
}
.prompt-summary::-webkit-details-marker { display: none; }
.prompt-summary > span::before {
  content: "▸"; display: inline-block; margin-right: 7px; color: var(--ink-muted); transition: transform 0.15s;
}
.prompt-panel[open] > .prompt-summary > span::before,
.prompt-details[open] > .prompt-summary > span::before { transform: rotate(90deg); }
.prompt-meta { font-weight: 500; color: var(--ink-muted); }
.prompt-copy-btn { padding: 3px 9px; font-size: 12px; }
.prompt-pre {
  margin: 0; padding: 12px 14px; border-top: 1px solid var(--border);
  font-family: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
  font-size: 12px; line-height: 1.5; white-space: pre-wrap; word-break: break-word;
  background: var(--code-bg); color: var(--code-ink); border-radius: 0 0 10px 10px;
  max-height: 360px; overflow-y: auto;
}
.empty-pass {
  text-align: center; background: var(--surface); border: 1px solid var(--pass-bd);
  border-radius: 16px; padding: 36px 24px; margin-bottom: 20px; box-shadow: var(--shadow);
}
.empty-pass-icon {
  display: inline-flex; align-items: center; justify-content: center;
  width: 44px; height: 44px; border-radius: 50%;
  background: var(--pass-bg); color: var(--pass); margin-bottom: 10px;
}
.empty-pass h2 { margin: 0 0 6px; font-size: 19px; }
.empty-pass p { margin: 0; color: var(--ink-muted); }
.empty-filter {
  text-align: center; padding: 28px; background: var(--surface);
  border: 1px dashed var(--border-strong); border-radius: var(--radius); color: var(--ink-muted);
}
.callout-panel {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 16px 20px; margin: 20px 0;
  display: grid; gap: 14px;
}
.callout-block h3 {
  margin: 0 0 6px; font-size: 13px; font-weight: 700; text-transform: uppercase;
  letter-spacing: 0.05em; color: var(--ink-muted);
}
.callout-list { margin: 0; padding-left: 18px; font-size: 13.5px; }
.callout-list li { margin-bottom: 4px; }
.appendix {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); margin-top: 22px; box-shadow: var(--shadow);
}
.appendix-summary {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 14px 18px; cursor: pointer; font-weight: 650; list-style: none;
}
.appendix-summary::-webkit-details-marker { display: none; }
.appendix-summary::before {
  content: "▸"; display: inline-block; margin-right: 8px; transition: transform 0.15s; color: var(--ink-muted);
}
.appendix[open] .appendix-summary::before { transform: rotate(90deg); }
.appendix-meta { font-size: 12.5px; font-weight: 500; color: var(--ink-muted); margin-left: auto; }
.appendix-body { padding: 4px 18px 18px; border-top: 1px solid var(--border); }
.appendix-body h3 { font-size: 13.5px; font-weight: 700; margin: 14px 0 8px; color: var(--ink-muted); text-transform: uppercase; letter-spacing: 0.05em; }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
th, td { padding: 8px 11px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { background: var(--surface-subtle); font-size: 11.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ink-muted); white-space: nowrap; }
tr:last-child td { border-bottom: none; }
.loc-cell { max-width: 260px; word-break: break-all; }
.verdict-text { font-family: ui-monospace, Menlo, monospace; font-size: 11.5px; font-weight: 700; }
.verdict-ok { color: var(--pass); }
.verdict-bad { color: var(--fail); }
.verdict-warn { color: var(--partial); }
.muted { color: var(--ink-muted); font-size: 13.5px; }
.footer {
  display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
  margin-top: 28px; padding-top: 14px; border-top: 1px solid var(--border);
  font-size: 12.5px; color: var(--ink-muted);
}
@media print {
  :root, :root[data-theme="dark"] {
    --bg: #ffffff; --surface: #ffffff; --surface-subtle: #f8fafc;
    --border: #d1d5db; --border-strong: #9ca3af; --ink: #111827; --ink-muted: #4b5563;
    --code-bg: #f3f4f6; --code-ink: #111827; --shadow: none;
  }
  .no-print { display: none !important; }
  .page { max-width: none; padding: 0; }
  .issue-card, .hero, .callout-panel { break-inside: avoid; box-shadow: none; }
}"#;

const SCRIPT: &str = r#"(function () {
  var root = document.documentElement;
  var toggle = document.getElementById("theme-toggle");
  function currentTheme() {
    var attr = root.getAttribute("data-theme");
    if (attr) return attr;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  function syncToggle() {
    if (toggle) toggle.textContent = currentTheme() === "dark" ? "Light mode" : "Dark mode";
  }
  syncToggle();
  if (toggle) {
    toggle.addEventListener("click", function () {
      root.setAttribute("data-theme", currentTheme() === "dark" ? "light" : "dark");
      syncToggle();
    });
  }

  var activeCat = "all";
  var activeSev = "all";
  var query = "";
  var cards = Array.prototype.slice.call(document.querySelectorAll(".issue-card"));
  var groups = Array.prototype.slice.call(document.querySelectorAll(".issue-group"));
  var noMatches = document.getElementById("no-matches");

  function applyFilters() {
    var visible = 0;
    cards.forEach(function (card) {
      var catOk = activeCat === "all" || card.getAttribute("data-cat") === activeCat;
      var sevOk = activeSev === "all" || card.getAttribute("data-sev") === activeSev;
      var textOk = !query || card.textContent.toLowerCase().indexOf(query) !== -1;
      var show = catOk && sevOk && textOk;
      card.hidden = !show;
      if (show) visible++;
    });
    groups.forEach(function (g) {
      var any = g.querySelector(".issue-card:not([hidden])") !== null;
      g.hidden = !any;
    });
    if (noMatches) noMatches.hidden = visible > 0;
    syncExpand();
  }

  function setCat(cat) {
    activeCat = cat;
    document.querySelectorAll(".cat-chip").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-cat") === cat);
    });
    applyFilters();
  }

  document.querySelectorAll(".cat-chip").forEach(function (b) {
    b.addEventListener("click", function () { setCat(b.getAttribute("data-cat")); });
  });
  document.querySelectorAll("[data-kpi-cat]").forEach(function (b) {
    b.addEventListener("click", function () {
      var c = b.getAttribute("data-kpi-cat");
      setCat(activeCat === c ? "all" : c);
    });
  });
  document.querySelectorAll(".sev-chip").forEach(function (b) {
    b.addEventListener("click", function () {
      activeSev = b.getAttribute("data-sev");
      document.querySelectorAll(".sev-chip").forEach(function (x) {
        x.classList.toggle("active", x === b);
      });
      applyFilters();
    });
  });
  var search = document.getElementById("issue-search");
  if (search) {
    search.addEventListener("input", function () {
      query = search.value.trim().toLowerCase();
      applyFilters();
    });
  }
  var expandBtn = document.getElementById("expand-toggle");
  function syncExpand() {
    if (!expandBtn) return;
    var vis = cards.filter(function (c) { return !c.hidden; });
    var allOpen = vis.length > 0 && vis.every(function (c) { return c.open; });
    expandBtn.textContent = allOpen ? "Collapse all" : "Expand all";
    expandBtn.setAttribute("aria-expanded", allOpen ? "true" : "false");
  }
  if (expandBtn) {
    expandBtn.addEventListener("click", function () {
      var vis = cards.filter(function (c) { return !c.hidden; });
      var openNext = !vis.every(function (c) { return c.open; });
      vis.forEach(function (c) { c.open = openNext; });
      syncExpand();
    });
    cards.forEach(function (c) { c.addEventListener("toggle", syncExpand); });
  }
  window.addEventListener("beforeprint", function () {
    cards.forEach(function (c) { if (!c.hidden) c.open = true; });
  });

  function copyText(text, onDone) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(onDone, function () { fallbackCopy(text, onDone); });
    } else {
      fallbackCopy(text, onDone);
    }
  }
  function fallbackCopy(text, onDone) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      if (document.execCommand("copy")) onDone();
    } catch (_) {}
    document.body.removeChild(ta);
  }

  document.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest(".copy-btn") : null;
    if (!btn) return;
    ev.preventDefault();
    ev.stopPropagation();
    var text = btn.getAttribute("data-copy") || "";
    var orig = btn.getAttribute("data-label") || "Copy";
    copyText(text, function () {
      btn.textContent = "Copied";
      btn.classList.add("copied");
      setTimeout(function () {
        btn.textContent = orig;
        btn.classList.remove("copied");
      }, 1400);
    });
  });
})();"#;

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
        assert!(html.contains("IMMEDIATE_HYBRID"));
        assert!(html.contains("No problems found under this profile"));
        assert!(html.contains("2026-12-02 23:23:34 UTC"));
        assert!(!html.contains("Copy agent prompt"));
        assert!(!html.contains("<details class=\"prompt-panel"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("http://"));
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
        assert!(html.contains("Automatic Fixes"));
        assert!(html.contains("Requires Operator Action"));
        assert!(html.contains("Fix Now"));
        assert!(html.contains("Waiting on Others"));
        assert!(html.contains("Check #12"));
        assert!(html.contains("2 fixed"));
        assert!(html.contains("1 new"));
        assert!(html.contains("1 no longer observed"));
        assert!(html.contains("1 private file(s) were unreadable without root"));
        assert!(html.contains("Run with sudo to inspect sshd -T."));
        assert!(html.contains("<code>KexAlgorithms mlkem768x25519-sha256</code>"));
        assert!(html.contains("copy-btn"));
        assert!(html.contains("Copy agent prompt (automatic fixes)"));
        assert!(html.contains("Copy agent prompt (all fixes)"));
        assert!(html.contains("Copy agent prompt"));
        assert!(html.contains("<details class=\"issue-card"));
        assert!(html.contains("domain-tile domain-ssh"));
        assert!(html.contains("class=\"issue-quint\""));
        assert!(html.contains("id=\"expand-toggle\""));
        assert!(html.contains("quick-copy-btn"));
        // 2 FixNow cards get per-issue prompts; WaitingOnOthers (known_hosts) does not.
        assert_eq!(html.matches("<div class=\"issue-prompt").count(), 2);
        assert!(html.contains("pqc diff --from 12 --to &lt;NEW_SNAPSHOT_ID&gt; --profile IMMEDIATE_HYBRID"));
        assert!(html.contains("Technical Appendix"));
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
}
