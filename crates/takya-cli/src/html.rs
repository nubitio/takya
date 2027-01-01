//! Self-contained HTML rendering of a protection report (`takya protect --report-html`).
//!
//! The page is one file with inline CSS, no scripts and no network requests, so it can be
//! attached to a CI run or sent to someone outside the team. It deliberately leaves out
//! the seed-derived runtime names: those stay in the private JSON report.
//!
//! Class names, method names and messages come from the app being protected, so every
//! value is escaped before it reaches the page.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use takya_mapping::{DexStats, TakyaReport};

/// Rows shown per warning category before the rest is summarised as a count.
const MAX_WARNINGS_PER_CATEGORY: usize = 100;

/// Facts about the run that the JSON report does not carry.
pub struct ReportContext {
    pub input_name: String,
    pub output_name: String,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub generated_unix: u64,
    pub takya_version: String,
    pub strings_enabled: bool,
    pub static_strings_enabled: bool,
    pub flatten_requested: bool,
    pub resources_enabled: bool,
    /// Full paths of the build machine and the short name each is shown as. Notes and
    /// DEX names can quote the input path; the page should not say where the build ran.
    pub local_paths: Vec<(String, String)>,
}

/// Whether an exclusion is the result of a choice or a limit of the tool.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Follows from the configuration or from something that must stay readable.
    Expected,
    /// A limit of Takya: content the developer may believe is protected and is not.
    Review,
}

fn string_reason(reason: &str) -> (Kind, &'static str) {
    match reason {
        "enum" => (
            Kind::Review,
            "In the static initialiser of an enum: constant names and constructor arguments. They stay readable unless stringEncryption.enumInitializers is on.",
        ),
        "high_register" => (
            Kind::Review,
            "The literal is loaded into a register the decoder call cannot address.",
        ),
        "no_scratch_register" => (
            Kind::Review,
            "The method has no free registers left for the decoder call.",
        ),
        "method_ids_full" => (
            Kind::Review,
            "The DEX has no method reference left to call the decoder.",
        ),
        "unpaired_surrogate" => (
            Kind::Review,
            "The literal is not valid UTF-16 and cannot be stored in the vault.",
        ),
        "min_length" => (Kind::Expected, "Shorter than stringEncryption.minLength."),
        "framework_package" => (
            Kind::Expected,
            "Belongs to a framework or library package that is never rewritten.",
        ),
        "exclude_package" => (Kind::Expected, "Matches stringEncryption.excludePackages."),
        "not_in_include_packages" => (Kind::Expected, "Outside stringEncryption.includePackages."),
        "takya_keep" => (Kind::Expected, "The class or method carries @TakyaKeep."),
        "reflection_or_jni" => (
            Kind::Expected,
            "Passed to reflection or to a native library load, which need the literal.",
        ),
        _ => (Kind::Expected, ""),
    }
}

/// Render the whole page.
pub fn render_report_html(report: &TakyaReport, ctx: &ReportContext) -> String {
    let report = &without_local_paths(report, ctx);
    let mut out = String::with_capacity(16 * 1024);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(
        out,
        "<title>Takya protection report: {}</title>",
        esc(&ctx.output_name)
    );
    out.push_str("<style>\n");
    out.push_str(STYLE);
    out.push_str("</style>\n</head>\n<body>\n<main>\n");

    header(&mut out, report, ctx);
    attention(&mut out, report);
    summary(&mut out, report, ctx);
    unprotected(&mut out, report, ctx);
    integrity(&mut out, report);
    warnings(&mut out, report);
    dex_tables(&mut out, report);
    notes(&mut out, report);

    out.push_str(
        "<footer><p>The seed-derived class, method and field names of this build are not on \
         this page. They are in the JSON report, which is private: anyone holding it can map \
         the protected app back to the runtime.</p></footer>\n",
    );
    out.push_str("</main>\n</body>\n</html>\n");
    out
}

fn without_local_paths(report: &TakyaReport, ctx: &ReportContext) -> TakyaReport {
    let mut report = report.clone();
    let shorten = |text: &mut String| {
        for (full, short) in &ctx.local_paths {
            if !full.is_empty() && text.contains(full.as_str()) {
                *text = text.replace(full.as_str(), short);
            }
        }
    };
    report.notes.iter_mut().for_each(shorten);
    for warning in &mut report.warnings {
        shorten(&mut warning.message);
    }
    for dex in report.dex_before.iter_mut().chain(&mut report.dex_after) {
        shorten(&mut dex.name);
    }
    for dex in &mut report.integrity.dex {
        shorten(&mut dex.name);
    }
    report
}

fn header(out: &mut String, report: &TakyaReport, ctx: &ReportContext) {
    out.push_str("<header>\n<p class=\"eyebrow\">Takya protection report</p>\n");
    let _ = writeln!(out, "<h1>{}</h1>", esc(&ctx.output_name));
    let _ = writeln!(
        out,
        "<p class=\"meta\">From <code>{}</code> · {} → {} ({}) · takya {} · {} · {}</p>",
        esc(&ctx.input_name),
        bytes(ctx.input_bytes),
        bytes(ctx.output_bytes),
        signed_bytes(ctx.output_bytes as i64 - ctx.input_bytes as i64),
        esc(&ctx.takya_version),
        utc_timestamp(ctx.generated_unix),
        esc(&report.schema),
    );
    out.push_str("</header>\n");
}

/// Categories whose warnings mean the protected app may not work or is not protected as
/// configured. They open the page instead of sitting in a collapsed list.
const BLOCKING_CATEGORIES: [&str; 2] = ["string_encryption", "integrity"];

fn attention(out: &mut String, report: &TakyaReport) {
    let blocking: Vec<&str> = report
        .warnings
        .iter()
        .filter(|w| BLOCKING_CATEGORIES.contains(&w.category.as_str()))
        .map(|w| w.message.as_str())
        .collect();
    if blocking.is_empty() {
        return;
    }
    out.push_str("<section>\n<h2>Needs attention before shipping</h2>\n");
    for message in blocking.iter().take(MAX_WARNINGS_PER_CATEGORY) {
        let _ = writeln!(out, "<p class=\"callout\">{}</p>", esc(message));
    }
    more(out, blocking.len());
    out.push_str("</section>\n");
}

fn summary(out: &mut String, report: &TakyaReport, ctx: &ReportContext) {
    out.push_str("<section>\n<h2>What was protected</h2>\n<div class=\"tiles\">\n");

    if ctx.strings_enabled {
        let detail = format!(
            "of {} analysed ({})",
            count(report.strings_analyzed),
            percent(report.strings_encrypted, report.strings_analyzed)
        );
        tile(
            out,
            "Strings encrypted",
            &count(report.strings_encrypted),
            &detail,
            true,
        );
    } else {
        tile(
            out,
            "Strings encrypted",
            "Off",
            "stringEncryption.enabled is false",
            false,
        );
    }

    if ctx.static_strings_enabled {
        tile(
            out,
            "Static string fields",
            &count(report.static_strings_encrypted),
            "constant fields moved to the vault",
            true,
        );
    } else {
        tile(
            out,
            "Static string fields",
            "Off",
            "opt-in, not enabled",
            false,
        );
    }

    if ctx.flatten_requested {
        let skipped = flatten_skips(report).len();
        let detail = if skipped == 0 {
            "every selected method".to_string()
        } else {
            format!("{} skipped, see below", count(skipped as u64))
        };
        tile(
            out,
            "Methods flattened",
            &count(report.methods_flattened),
            &detail,
            true,
        );
    } else {
        tile(out, "Methods flattened", "Off", "no method selected", false);
    }

    if ctx.resources_enabled {
        let res = &report.resources;
        let detail = if res.dry_run {
            format!("dry run: nothing renamed, {} analysed", count(res.analyzed))
        } else {
            format!(
                "of {} analysed, {} paths renamed",
                count(res.analyzed),
                count(res.paths_renamed)
            )
        };
        tile(
            out,
            "Resources obfuscated",
            &count(res.entries_obfuscated),
            &detail,
            !res.dry_run,
        );
    } else {
        tile(
            out,
            "Resources obfuscated",
            "Off",
            "resourceObfuscation.enabled is false",
            false,
        );
    }

    if report.integrity.enabled {
        let detail = format!("{} DEX hashed", count(report.integrity.dex_count));
        tile(
            out,
            "Runtime integrity",
            &report.integrity.policy,
            &detail,
            true,
        );
    } else {
        tile(
            out,
            "Runtime integrity",
            "Off",
            "integrity.enabled is false",
            false,
        );
    }

    out.push_str("</div>\n</section>\n");
}

fn tile(out: &mut String, label: &str, value: &str, detail: &str, on: bool) {
    let class = if on { "tile" } else { "tile off" };
    let _ = writeln!(
        out,
        "<div class=\"{class}\"><p class=\"label\">{}</p><p class=\"value\">{}</p><p class=\"detail\">{}</p></div>",
        esc(label),
        esc(value),
        esc(detail)
    );
}

fn unprotected(out: &mut String, report: &TakyaReport, ctx: &ReportContext) {
    out.push_str("<section>\n<h2>What was left unprotected</h2>\n");

    out.push_str("<h3>Strings</h3>\n");
    if !ctx.strings_enabled {
        out.push_str(
            "<p class=\"empty\">String encryption is off: every literal is readable.</p>\n",
        );
    } else if report.excluded_by_reason.is_empty() {
        out.push_str("<p class=\"empty\">Every analysed string was encrypted.</p>\n");
    } else {
        let review: u64 = report
            .excluded_by_reason
            .iter()
            .filter(|(reason, _)| string_reason(reason).0 == Kind::Review)
            .map(|(_, n)| *n)
            .sum();
        let _ = writeln!(
            out,
            "<p>{} of {} analysed strings stay in clear text. {} of them are excluded by a limit of \
             Takya rather than by your configuration: if any holds a secret, move it out of that code.</p>",
            count(report.strings_excluded),
            count(report.strings_analyzed),
            count(review),
        );
        let mut rows: Vec<(&String, &u64)> = report.excluded_by_reason.iter().collect();
        rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        out.push_str(
            "<table>\n<thead><tr><th>Reason</th><th class=\"num\">Strings</th><th class=\"num\">Share</th><th>Why</th><th>Kind</th></tr></thead>\n<tbody>\n",
        );
        for (reason, n) in rows {
            let (kind, why) = string_reason(reason);
            let chip = match kind {
                Kind::Review => "<span class=\"chip review\">Review</span>",
                Kind::Expected => "<span class=\"chip\">Expected</span>",
            };
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td><td>{chip}</td></tr>",
                esc(reason),
                count(*n),
                percent(*n, report.strings_excluded),
                esc(why),
            );
        }
        out.push_str("</tbody>\n</table>\n");
    }

    let skips = flatten_skips(report);
    if ctx.flatten_requested || !skips.is_empty() {
        out.push_str("<h3>Control-flow flattening</h3>\n");
        if skips.is_empty() {
            out.push_str("<p class=\"empty\">Every selected method was flattened.</p>\n");
        } else {
            let _ = writeln!(
                out,
                "<p>{} selected methods were left as plain code because flattening them could not be \
                 proven safe for the Android verifier.</p>",
                count(skips.len() as u64)
            );
            out.push_str("<ul class=\"rows\">\n");
            for message in skips.iter().take(MAX_WARNINGS_PER_CATEGORY) {
                let _ = writeln!(out, "<li><code>{}</code></li>", esc(message));
            }
            out.push_str("</ul>\n");
            more(out, skips.len());
        }
    }

    if ctx.resources_enabled && !report.resources.excluded_by_reason.is_empty() {
        out.push_str("<h3>Resources</h3>\n");
        let _ = writeln!(
            out,
            "<p>{} resource entries keep their names.</p>",
            count(report.resources.excluded)
        );
        reason_table(
            out,
            &report.resources.excluded_by_reason,
            report.resources.excluded,
        );
    }

    out.push_str("</section>\n");
}

fn reason_table(out: &mut String, reasons: &BTreeMap<String, u64>, total: u64) {
    let mut rows: Vec<(&String, &u64)> = reasons.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    out.push_str(
        "<table>\n<thead><tr><th>Reason</th><th class=\"num\">Entries</th><th class=\"num\">Share</th></tr></thead>\n<tbody>\n",
    );
    for (reason, n) in rows {
        let _ = writeln!(
            out,
            "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
            esc(reason),
            count(*n),
            percent(*n, total),
        );
    }
    out.push_str("</tbody>\n</table>\n");
}

fn integrity(out: &mut String, report: &TakyaReport) {
    let integrity = &report.integrity;
    if !integrity.enabled {
        return;
    }
    out.push_str("<section>\n<h2>Runtime integrity</h2>\n<dl>\n");
    row(out, "Policy", &integrity.policy);
    row(out, "Signature check", on_off(integrity.check_signature));
    row(out, "DEX check", on_off(integrity.check_dex));
    row(out, "Debugger check", on_off(integrity.check_debug));
    row(out, "Root check", on_off(integrity.check_root));
    row(out, "Hooking check", on_off(integrity.check_hooking));
    row(out, "Emulator check", on_off(integrity.check_emulator));
    row(out, "Overlay check", on_off(integrity.check_overlay));
    row(
        out,
        "Accessibility check",
        on_off(integrity.check_accessibility),
    );
    row(
        out,
        "Screen capture check",
        on_off(integrity.check_screen_capture),
    );
    row(out, "App clone check", on_off(integrity.check_app_clone));
    row(
        out,
        "Developer options check",
        on_off(integrity.check_developer_options),
    );
    row(out, "VPN check", on_off(integrity.check_vpn));
    row(
        out,
        "Root hiding check",
        on_off(integrity.check_root_hiding),
    );
    row(out, "Malware check", on_off(integrity.check_malware));
    if integrity.check_malware {
        row(
            out,
            "Malware list entries",
            &integrity.malware_list_entries.to_string(),
        );
    }
    row(out, "Threat telemetry", on_off(integrity.telemetry_enabled));
    if integrity.telemetry_enabled {
        row(
            out,
            "Telemetry endpoint",
            integrity.telemetry_endpoint.as_deref().unwrap_or("not set"),
        );
    }
    row(out, "Native bridge", on_off(integrity.enable_jni));
    row(
        out,
        "Expected signing certificate (SHA-256)",
        integrity
            .expected_cert_sha256
            .as_deref()
            .unwrap_or("not set"),
    );
    out.push_str("</dl>\n");
    if !integrity.check_signature {
        out.push_str(
            "<p class=\"callout\">The signature check is off. DEX hashes can be regenerated by \
             whoever repackages the app, so this build has no protection against repackaging.</p>\n",
        );
    }
    if !integrity.dex.is_empty() {
        out.push_str(
            "<table>\n<thead><tr><th>DEX</th><th class=\"num\">Size</th><th>SHA-256</th></tr></thead>\n<tbody>\n",
        );
        for dex in &integrity.dex {
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td><code>{}</code></td></tr>",
                esc(&dex.name),
                bytes(dex.size),
                esc(&dex.sha256),
            );
        }
        out.push_str("</tbody>\n</table>\n");
    }
    out.push_str("</section>\n");
}

fn warnings(out: &mut String, report: &TakyaReport) {
    let mut by_category: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for warning in &report.warnings {
        // Skipped flattening and blocking warnings have their own blocks above.
        if warning.category == FLATTEN_CATEGORY
            || BLOCKING_CATEGORIES.contains(&warning.category.as_str())
        {
            continue;
        }
        let mut text = warning.message.clone();
        match (&warning.class, &warning.method) {
            (Some(class), Some(method)) => {
                let _ = write!(text, " ({class}.{method})");
            }
            (Some(class), None) => {
                let _ = write!(text, " ({class})");
            }
            _ => {}
        }
        by_category.entry(&warning.category).or_default().push(text);
    }
    if by_category.is_empty() {
        return;
    }
    out.push_str("<section>\n<h2>Warnings</h2>\n");
    for (category, messages) in by_category {
        let _ = writeln!(
            out,
            "<details><summary><code>{}</code> <span class=\"num\">{}</span></summary>\n<ul class=\"rows\">",
            esc(category),
            count(messages.len() as u64)
        );
        for message in messages.iter().take(MAX_WARNINGS_PER_CATEGORY) {
            let _ = writeln!(out, "<li>{}</li>", esc(message));
        }
        out.push_str("</ul>\n");
        more(out, messages.len());
        out.push_str("</details>\n");
    }
    out.push_str("</section>\n");
}

fn dex_tables(out: &mut String, report: &TakyaReport) {
    if report.dex_before.is_empty() && report.dex_after.is_empty() {
        return;
    }
    let after: BTreeMap<&str, &DexStats> = report
        .dex_after
        .iter()
        .map(|dex| (dex.name.as_str(), dex))
        .collect();
    out.push_str(
        "<section>\n<h2>DEX files</h2>\n<table>\n<thead><tr><th>DEX</th><th class=\"num\">Size</th><th class=\"num\">Strings</th><th class=\"num\">Methods</th><th class=\"num\">Fields</th><th class=\"num\">Classes</th></tr></thead>\n<tbody>\n",
    );
    for before in &report.dex_before {
        let _ = write!(out, "<tr><td><code>{}</code></td>", esc(&before.name));
        match after.get(before.name.as_str()) {
            Some(after) => {
                change_cell(out, &bytes(before.file_size), &bytes(after.file_size));
                change_cell(out, &count(before.strings), &count(after.strings));
                change_cell(out, &count(before.methods), &count(after.methods));
                change_cell(out, &count(before.fields), &count(after.fields));
                change_cell(out, &count(before.classes), &count(after.classes));
            }
            None => {
                for value in [
                    bytes(before.file_size),
                    count(before.strings),
                    count(before.methods),
                    count(before.fields),
                    count(before.classes),
                ] {
                    let _ = write!(out, "<td class=\"num\">{value}</td>");
                }
            }
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table>\n<p class=\"meta\">Each cell shows the value before → after protection.</p>\n</section>\n");
}

fn change_cell(out: &mut String, before: &str, after: &str) {
    if before == after {
        let _ = write!(out, "<td class=\"num\">{before}</td>");
    } else {
        let _ = write!(out, "<td class=\"num\">{before} → {after}</td>");
    }
}

fn notes(out: &mut String, report: &TakyaReport) {
    if report.notes.is_empty() {
        return;
    }
    out.push_str("<section>\n<h2>Notes</h2>\n<ul>\n");
    for note in &report.notes {
        let _ = writeln!(out, "<li>{}</li>", esc(note));
    }
    out.push_str("</ul>\n</section>\n");
}

const FLATTEN_CATEGORY: &str = "control_flow_flatten";

fn flatten_skips(report: &TakyaReport) -> Vec<&str> {
    report
        .warnings
        .iter()
        .filter(|w| w.category == FLATTEN_CATEGORY)
        .map(|w| w.message.as_str())
        .collect()
}

fn more(out: &mut String, total: usize) {
    if total > MAX_WARNINGS_PER_CATEGORY {
        let _ = writeln!(
            out,
            "<p class=\"meta\">Showing the first {MAX_WARNINGS_PER_CATEGORY} of {}. The JSON report has all of them.</p>",
            count(total as u64)
        );
    }
}

fn row(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(out, "<dt>{}</dt><dd>{}</dd>", esc(label), esc(value));
}

fn on_off(value: bool) -> &'static str {
    if value { "On" } else { "Off" }
}

/// Escape text for HTML element content and double-quoted attributes.
fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Group digits in threes: `32937` → `32,937`.
fn count(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn percent(part: u64, total: u64) -> String {
    if total == 0 {
        return "n/a".into();
    }
    format!("{:.1}%", part as f64 * 100.0 / total as f64)
}

fn bytes(value: u64) -> String {
    const KIB: f64 = 1024.0;
    let v = value as f64;
    if v >= KIB * KIB {
        format!("{:.2} MiB", v / (KIB * KIB))
    } else if v >= KIB {
        format!("{:.1} KiB", v / KIB)
    } else {
        format!("{value} B")
    }
}

fn signed_bytes(delta: i64) -> String {
    let sign = if delta < 0 { "−" } else { "+" };
    format!("{sign}{}", bytes(delta.unsigned_abs()))
}

/// `YYYY-MM-DD HH:MM UTC` for a Unix timestamp, without a date dependency.
fn utc_timestamp(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Civil-from-days (Howard Hinnant), valid for the whole u64 range we can see here.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        secs / 3_600,
        secs % 3_600 / 60
    )
}

const STYLE: &str = r#":root {
  --bg: #f6f5f1; --surface: #ffffff; --ink: #1c1b18; --muted: #6a675f; --line: #dedbd2;
  --accent: #0f5f4a; --accent-soft: #e3f0eb; --warn: #8a4b00; --warn-soft: #fbefd9;
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #151614; --surface: #1e201d; --ink: #ecebe6; --muted: #a09d94; --line: #34362f;
    --accent: #6fd0b0; --accent-soft: #173a30; --warn: #f0b862; --warn-soft: #3b2c10;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
  font: 15px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 1040px; margin: 0 auto; padding: 40px 24px 64px; }
header { border-bottom: 1px solid var(--line); padding-bottom: 20px; }
h1 { font-size: 28px; line-height: 1.2; margin: 4px 0 8px; overflow-wrap: anywhere; }
h2 { font-size: 18px; margin: 40px 0 12px; }
h3 { font-size: 15px; margin: 24px 0 8px; }
p { margin: 0 0 12px; max-width: 76ch; }
code { font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
.eyebrow { color: var(--accent); font-weight: 600; font-size: 13px; letter-spacing: .06em;
  text-transform: uppercase; margin: 0; }
.meta, .empty { color: var(--muted); font-size: 13px; }
.meta { max-width: none; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
.tile { background: var(--surface); border: 1px solid var(--line); border-top: 3px solid var(--accent);
  border-radius: 6px; padding: 14px 16px; }
.tile.off { border-top-color: var(--line); }
.tile p { margin: 0; }
.tile .label { color: var(--muted); font-size: 13px; }
.tile .value { font-size: 26px; font-weight: 650; line-height: 1.3; font-variant-numeric: tabular-nums; }
.tile.off .value { color: var(--muted); }
.tile .detail { color: var(--muted); font-size: 12px; }
table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--line);
  border-radius: 6px; font-size: 14px; margin-bottom: 12px; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; }
tr:last-child td { border-bottom: 0; }
td:first-child { white-space: nowrap; }
.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.chip { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px;
  background: var(--accent-soft); color: var(--accent); white-space: nowrap; }
.chip.review { background: var(--warn-soft); color: var(--warn); font-weight: 600; }
.callout { background: var(--warn-soft); color: var(--warn); border-radius: 6px; padding: 10px 14px;
  max-width: none; overflow-wrap: anywhere; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 20px; margin: 0 0 12px; }
dt { color: var(--muted); } dd { margin: 0; overflow-wrap: anywhere; }
ul { margin: 0 0 12px; padding-left: 20px; }
ul.rows { list-style: none; padding: 0; background: var(--surface); border: 1px solid var(--line);
  border-radius: 6px; }
ul.rows li { padding: 6px 12px; border-bottom: 1px solid var(--line); font-size: 13px; overflow-wrap: anywhere; }
ul.rows li:last-child { border-bottom: 0; }
details { margin-bottom: 8px; }
summary { cursor: pointer; padding: 6px 0; }
summary .num { color: var(--muted); margin-left: 6px; }
footer { margin-top: 48px; border-top: 1px solid var(--line); padding-top: 16px; color: var(--muted); font-size: 13px; }
@media print { body { background: #fff; } .tile, table, ul.rows { break-inside: avoid; } }
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> ReportContext {
        ReportContext {
            input_name: "app-release.apk".into(),
            output_name: "app-hardened.apk".into(),
            input_bytes: 9 * 1024 * 1024,
            output_bytes: 9 * 1024 * 1024 + 4096,
            generated_unix: 1_798_588_800,
            takya_version: "0.1.0".into(),
            strings_enabled: true,
            static_strings_enabled: false,
            flatten_requested: true,
            resources_enabled: true,
            local_paths: vec![(
                "/Users/ci/build/app-release.apk".into(),
                "app-release.apk".into(),
            )],
        }
    }

    fn report() -> TakyaReport {
        let mut report = TakyaReport::new();
        report.strings_analyzed = 36_433;
        report.strings_encrypted = 32_937;
        for _ in 0..3 {
            report.exclude("enum");
        }
        report.exclude("min_length");
        report.methods_flattened = 1;
        report.warn(
            "control_flow_flatten",
            "Lcom/app/Cases;.catchDivide: skipped (register v1 is live across blocks)",
            None,
            None,
        );
        report.warn(
            "reflection",
            "Class.forName",
            Some("Lcom/app/A;".into()),
            Some("b".into()),
        );
        report.polymorphism.decoder_class = "Lio/nubit/takya/runtime/ttkzz7v1fy;".into();
        report.polymorphism.vault_field_key = "k9secretname".into();
        report
    }

    #[test]
    fn page_reports_coverage_and_what_stayed_readable() {
        let html = render_report_html(&report(), &context());
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("32,937"));
        assert!(html.contains("of 36,433 analysed (90.4%)"));
        // The enum limit is flagged for review; a configured minimum length is not.
        assert!(html.contains("<code>enum</code>"));
        assert!(html.contains("3 of them are excluded by a limit of Takya"));
        assert_eq!(html.matches("chip review").count(), 1);
        assert!(html.contains("catchDivide: skipped"));
        assert!(html.contains("Class.forName (Lcom/app/A;.b)"));
    }

    #[test]
    fn page_never_carries_the_private_runtime_names() {
        let html = render_report_html(&report(), &context());
        assert!(!html.contains("ttkzz7v1fy"));
        assert!(!html.contains("k9secretname"));
    }

    #[test]
    fn page_is_self_contained() {
        let html = render_report_html(&report(), &context());
        for needle in ["<script", "http://", "https://", "src=", "@import", "url("] {
            assert!(!html.contains(needle), "found {needle}");
        }
    }

    #[test]
    fn values_from_the_app_are_escaped() {
        let mut report = report();
        report.warn(
            "reflection",
            "<script>alert(1)</script>",
            Some("L\"><img onerror=x>;".into()),
            None,
        );
        report.exclude("<b>reason</b>");
        report.notes.push("a & b <i>".into());
        let mut ctx = context();
        ctx.output_name = "</title><script>x</script>.apk".into();
        let html = render_report_html(&report, &ctx);
        assert!(!html.contains("<script"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<b>reason"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("a &amp; b &lt;i&gt;"));
    }

    #[test]
    fn build_machine_paths_are_shortened_to_file_names() {
        let mut report = report();
        report
            .notes
            .push("/Users/ci/build/app-release.apk: removed 3 unreferenced string_ids".into());
        report.dex_before.push(DexStats {
            name: "/Users/ci/build/app-release.apk".into(),
            strings: 1,
            types: 1,
            protos: 1,
            fields: 1,
            methods: 1,
            classes: 1,
            file_size: 1,
        });
        let html = render_report_html(&report, &context());
        assert!(!html.contains("/Users/ci"));
        assert!(html.contains("app-release.apk: removed 3 unreferenced string_ids"));
    }

    #[test]
    fn blocking_warnings_open_the_page_instead_of_hiding_in_a_list() {
        let mut report = report();
        report.warn(
            "string_encryption",
            "the app does not contain TakyaStringVault: it will crash",
            None,
            None,
        );
        let html = render_report_html(&report, &context());
        let attention = html.find("Needs attention before shipping").unwrap();
        assert!(attention < html.find("What was protected").unwrap());
        assert_eq!(html.matches("it will crash").count(), 1);
        assert!(!html.contains("<summary><code>string_encryption</code>"));

        let clean = render_report_html(&super::tests::report(), &context());
        assert!(!clean.contains("Needs attention"));
    }

    #[test]
    fn disabled_passes_are_shown_as_off() {
        let mut ctx = context();
        ctx.strings_enabled = false;
        ctx.flatten_requested = false;
        ctx.resources_enabled = false;
        let html = render_report_html(&TakyaReport::new(), &ctx);
        assert!(html.contains("String encryption is off: every literal is readable."));
        assert_eq!(html.matches("class=\"tile off\"").count(), 5);
    }

    #[test]
    fn long_warning_lists_are_capped_with_a_pointer_to_the_json() {
        let mut report = TakyaReport::new();
        for i in 0..250 {
            report.warn("compose", format!("class {i}"), None, None);
        }
        let html = render_report_html(&report, &context());
        assert!(html.contains("class 99<"));
        assert!(!html.contains("class 100<"));
        assert!(html.contains("Showing the first 100 of 250"));
    }

    #[test]
    fn formats_numbers_sizes_and_dates() {
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(1_000), "1,000");
        assert_eq!(count(1_234_567), "1,234,567");
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(signed_bytes(-2048), "−2.0 KiB");
        assert_eq!(percent(1, 0), "n/a");
        assert_eq!(utc_timestamp(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_timestamp(951_827_696), "2000-02-29 12:34 UTC");
        assert_eq!(utc_timestamp(1_798_588_800), "2026-12-30 00:00 UTC");
    }
}
