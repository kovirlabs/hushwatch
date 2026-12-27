//! The card as text, for people.

use crate::journal::Journal;
use crate::judge::{Card, Clock, Line, Shown, Verdict};
use crate::kinds;
use std::fmt::Write;

/// Listed of each step's other reports, and of those without a step. The JSON has all.
const MOST: usize = 10;

fn cut(s: &str, n: usize) -> String {
    let mut out: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        out.pop();
        out.push('…');
    }
    out
}

fn report(o: &mut String, r: &Shown) {
    let sure = if r.confidence.is_empty() {
        String::new()
    } else {
        format!(" ({})", r.confidence)
    };
    let _ = writeln!(o, "     {}{sure}: {}", r.rule, r.summary);
    let _ = write!(o, "       event at {}", r.event);
    if let Some(s) = r.event_after_start {
        let _ = write!(o, ", {s} after the start of the step");
    }
    let _ = match (r.stored_after_start, r.stored_after_event) {
        (Some(a), Some(b)) => writeln!(
            o,
            "\n       stored {a} after the start, {b} after the event"
        ),
        (None, Some(b)) => writeln!(o, "\n       stored {b} after the event"),
        _ => writeln!(o, "\n       when it was stored was not watched"),
    };
    let below = [
        r.event_after_start,
        r.stored_after_start,
        r.stored_after_event,
    ];
    let below: Vec<_> = below.into_iter().flatten().filter(|s| s.from < 0).collect();
    if below.iter().any(|s| s.to < 0) {
        o.push_str("       (below zero is before the step began, or before the event: then it is something else, or the clocks differ by more than is said here)\n");
    } else if !below.is_empty() {
        o.push_str("       (a time below zero only shows how exactly the clocks are known)\n");
    }
    if !r.fits_also.is_empty() {
        let n: Vec<String> = r.fits_also.iter().map(|n| n.to_string()).collect();
        let _ = writeln!(
            o,
            "       could belong to step {} just as well",
            n.join(", ")
        );
    }
    if !r.note.is_empty() {
        let _ = writeln!(o, "       {}", r.note);
    }
}

fn some(o: &mut String, all: &[Shown]) {
    all.iter().take(MOST).for_each(|r| report(o, r));
    if all.len() > MOST {
        let _ = writeln!(o, "     and {} more, see the JSON file", all.len() - MOST);
    }
}

fn step(o: &mut String, l: &Line) {
    let _ = writeln!(o, "\n{}. {}: {}", l.number, l.label, l.verdict.text());
    if let (Some(a), Some(b)) = (&l.start_between, &l.end_between) {
        let _ = writeln!(
            o,
            "   {} from {} to {}",
            l.kind,
            cut(&l.source.join(", "), 100),
            match l.target.len() {
                0 => "(no target given)".into(),
                _ => cut(&l.target.join(", "), 200),
            }
        );
        let _ = writeln!(
            o,
            "   started between {} and {}, ended between {} and {}",
            a[0],
            &a[1][11..],
            b[0],
            &b[1][11..]
        );
    } else {
        let _ = writeln!(o, "   line {} of the journal", l.journal_line);
    }
    for w in &l.why {
        let _ = writeln!(o, "   why: {w}");
    }
    if !l.reports.is_empty() {
        o.push_str("   reported:\n");
        some(o, &l.reports);
    }
    if let Some(r) = &l.earlier {
        o.push_str("   the other report:\n");
        report(o, r);
    }
    if !l.unclear.is_empty() {
        o.push_str("   came at that time, and may belong to the step or not:\n");
        some(o, &l.unclear);
    }
    if !l.something_else.is_empty() {
        o.push_str("   something else was reported (not counted as caught):\n");
        some(o, &l.something_else);
    }
    for n in &l.notes {
        let _ = writeln!(o, "   note: {n}");
    }
    for e in l
        .alerts
        .iter()
        .flat_map(|a| &a.examples)
        .filter(|_| l.verdict != Verdict::Caught)
    {
        let _ = writeln!(o, "     alert: {e}");
    }
}

pub fn text(c: &Card, j: &Journal, clock: &Clock, made: &str, notes: &[String]) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "Red test, made {made}. All times are UTC, by the clock of hushwatch."
    );
    let _ = writeln!(o, "Clocks: {}", clock.text());
    for n in notes {
        let _ = writeln!(o, "Note: {n}");
    }
    let _ = writeln!(
        o,
        "\n{:>4}  {:<15} {:<30} {:<26} FIRST REPORT",
        "STEP", "KIND", "LABEL", "RESULT"
    );
    for l in &c.steps {
        let first = l.reports.first().map_or(String::new(), |r| {
            let after = r.stored_after_start.map(|s| format!("stored after {s}"));
            let after = after.or(r.event_after_start.map(|s| format!("event after {s}")));
            format!("{}, {}", r.rule, after.unwrap_or_default())
        });
        let _ = writeln!(
            o,
            "{:>4}  {:<15} {:<30} {:<26} {first}",
            l.number,
            l.kind,
            cut(&l.label, 30),
            l.verdict.text()
        );
    }
    o.push_str("\nIn numbers\n");
    for (kind, n) in &c.counts {
        let title = kinds::find(kind).map_or("Entries that cannot be read", |k| k.title);
        let n: Vec<String> = Verdict::ALL
            .iter()
            .filter_map(|v| n.get(v).map(|n| format!("{n} {}", v.text())))
            .collect();
        let _ = writeln!(o, "  {title}: {}", n.join(", "));
    }
    o.push_str("\nEach step\n");
    c.steps.iter().for_each(|l| step(&mut o, l));
    if !c.without_step.is_empty() {
        o.push_str("\nReports about the red node that belong to no step of the journal\n");
        some(&mut o, &c.without_step);
    }
    if j.bad_lines > 0 || j.too_many > 0 {
        let _ = writeln!(
            o,
            "\nThe journal: {} line(s) make no sense, {} entries are beyond the {} that are looked at",
            j.bad_lines,
            j.too_many,
            crate::journal::MAX_STEPS
        );
        for (n, why) in &j.shown {
            let _ = writeln!(o, "  line {n}: {why}");
        }
        if j.bad_lines > j.shown.len() {
            let _ = writeln!(o, "  and {} more", j.bad_lines - j.shown.len());
        }
    }
    o
}
