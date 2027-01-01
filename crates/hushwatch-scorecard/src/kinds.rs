//! The kinds of steps, and which reports would show each.
//!
//! What is said here about the detections follows from their code; the place is
//! named with each. If one of them changes, this has to follow.

/// What the engine has to read for a kind of step to be seen at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    /// Connections, from Zeek, Suricata or flowlanes.
    Connections,
    Zeek,
    Suricata,
    Wazuh,
    /// A decoy, which is silent until somebody touches it.
    Decoy,
    /// Whatever the engine reads.
    Any,
}

impl Needs {
    /// Names of the sources in the engine's counters.
    pub fn sources(self) -> &'static [&'static str] {
        match self {
            Needs::Connections => &["zeek", "suricata", "flowlanes"],
            Needs::Zeek => &["zeek"],
            Needs::Suricata => &["suricata"],
            Needs::Wazuh => &["wazuh"],
            Needs::Decoy => &["opencanary"],
            Needs::Any => &["zeek", "suricata", "flowlanes", "wazuh", "opencanary"],
        }
    }
}

/// The part of the engine that reports it, if that can be off or learning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Rules,
    Devices,
    Messages,
    Rhythms,
    Uploads,
    Absence,
    Habits,
    Reflex,
    Profiles,
    /// Lists of known bad addresses, which not every version has.
    Lists,
    /// The engine about what it reads.
    Sources,
}

/// All reports the engine can make, and by which part. A rule that is not here is one
/// this program knows nothing about, and then it says so.
const RULES: [(Part, &[&str]); 11] = [
    (
        Part::Rules,
        &[
            "canary",
            "spraying",
            "stuffing",
            "host_sweep",
            "port_sweep",
            "late_events",
            "table_full",
            "signature",
            "signature_and_canary",
            "signature_and_spraying",
            "signature_and_stuffing",
            "signature_and_host_sweep",
            "signature_and_port_sweep",
            "signature_and_late_events",
        ],
    ),
    (
        Part::Devices,
        &[
            "new_device",
            "new_contact",
            "new_service",
            "new_destination",
            "device_conflict",
            "device_returned",
            "devices_full",
            "devices_learned",
        ],
    ),
    (
        Part::Messages,
        &[
            "new_message",
            "rare_message",
            "catalogue_full",
            "unreadable_message",
            "signature_and_new_message",
            "signature_and_rare_message",
        ],
    ),
    (Part::Rhythms, &["regular_contact"]),
    (Part::Uploads, &["slow_upload", "slow_upload_udp"]),
    (
        Part::Absence,
        &[
            "agent_silent",
            "lookups_silent",
            "sensor_deaf",
            "events_missing",
            "job_missed",
            "fading",
            "input_unusable",
            // tw-signal/src/quiet.rs, by itself off or on.
            "connects_without_lookup",
            "announcements_silent",
            "time_sync_silent",
            "time_server_new",
        ],
    ),
    (
        Part::Habits,
        &["habit_changed", "habit_changed_unproved", "habits_full"],
    ),
    (
        Part::Reflex,
        &[
            "reflex_watch",
            "reflex_act",
            "reflex_watches",
            "reflex_lost",
        ],
    ),
    (
        Part::Profiles,
        &[
            "profile_notice",
            "profile_notices",
            "profile_unchecked",
            "profile_unchecked_more",
            "profile_file",
        ],
    ),
    (Part::Lists, &["list_hit", "list_hits", "list_trouble"]),
    (Part::Sources, &["source_silent", "source_heard_again"]),
];

/// Every report that is known here. For each of them `tests/rules.rs` says what it
/// proves, and one without a decision fails there.
pub fn rules() -> impl Iterator<Item = &'static str> {
    RULES.iter().flat_map(|(_, all)| all.iter().copied())
}

/// The part that makes this report, if it is known here.
pub fn part_of(rule: &str) -> Option<Part> {
    let of = RULES.iter().find(|(_, all)| all.contains(&rule));
    of.map(|(p, _)| *p)
}

/// Whether this report is always due when there is reason for it. All others depend
/// on what was learned before or is on a list, and nothing in the index shows that.
pub fn always_due(rule: &str) -> bool {
    part_of(rule) == Some(Part::Rules) && rule != "table_full"
}

/// Reports that say that hushwatch could not see, or had to forget.
pub fn blinds(rule: &str) -> bool {
    [
        "table_full",
        "source_silent",
        "sensor_deaf",
        "events_missing",
        "input_unusable",
        // More hits than there is room for, and lists that cannot be used.
        "list_hits",
        "list_trouble",
    ]
    .contains(&rule)
}

#[derive(Debug)]
pub struct Kind {
    pub name: &'static str,
    pub title: &'static str,
    pub rules: &'static [&'static str],
    /// `late_events` stands for several rules; what it counted tells which.
    pub late: &'static [&'static str],
    pub needs: Needs,
    pub part: Part,
    /// How long after the step a report can still come, in seconds: the tool writes
    /// a connection down when it is over, and some reports wait on purpose.
    pub wait_secs: i64,
    /// Only what was never seen before is reported, so silence proves nothing.
    pub only_new: bool,
    /// It takes days, so silence proves nothing soon.
    pub slow: bool,
    /// Said with every step of this kind that has no report.
    pub note: &'static str,
}

const ALL: [Kind; 11] = [
    Kind {
        name: "port-scan",
        title: "Port scan: many ports of one computer",
        rules: &["port_sweep", "signature_and_port_sweep"],
        late: &["ports"],
        needs: Needs::Connections,
        part: Part::Rules,
        wait_secs: 600,
        only_new: false,
        slow: false,
        note: "",
    },
    Kind {
        name: "host-scan",
        title: "Host scan: one or a few ports of many computers",
        rules: &["host_sweep", "signature_and_host_sweep"],
        late: &["hosts"],
        needs: Needs::Connections,
        part: Part::Rules,
        wait_secs: 600,
        only_new: false,
        slow: false,
        note: "",
    },
    Kind {
        name: "login-attempts",
        title: "Login attempts",
        rules: &[
            "spraying",
            "stuffing",
            "signature_and_spraying",
            "signature_and_stuffing",
        ],
        late: &["accounts", "sources"],
        needs: Needs::Wazuh,
        part: Part::Rules,
        wait_secs: 600,
        only_new: false,
        slow: false,
        note: "many failed logins to one account from one computer are not reported: only many accounts, or many computers",
    },
    Kind {
        name: "decoy",
        title: "Connection to a decoy",
        rules: &["canary", "signature_and_canary"],
        late: &[],
        needs: Needs::Decoy,
        part: Part::Rules,
        wait_secs: 600,
        only_new: false,
        slow: false,
        note: "the decoys in deploy/decoys send their alerts themselves; those are not in the index, so look there too",
    },
    Kind {
        name: "listed-address",
        title: "Contact with a listed address",
        // What a signature needs. Lists are held against all connections, but no
        // step is missed because of them.
        rules: &["list_hit", "signature"],
        late: &[],
        needs: Needs::Suricata,
        part: Part::Lists,
        wait_secs: 600,
        only_new: false,
        slow: false,
        note: "a report (list_hit) needs a hushwatch that has lists of known bad addresses, with [lists] switched on; without them only a signature of the sensor could report it",
    },
    Kind {
        name: "new-device",
        title: "New device on the network",
        // tw-device/src/tell.rs waits 10 minutes, and an hour for lone packets.
        rules: &["new_device", "device_returned"],
        late: &[],
        needs: Needs::Zeek,
        part: Part::Devices,
        wait_secs: 4200,
        only_new: true,
        slow: false,
        note: "",
    },
    Kind {
        name: "new-connection",
        title: "First connection to another computer inside",
        // Not `new_service`: it tells who answered, and not who asked.
        rules: &["new_contact"],
        late: &[],
        needs: Needs::Zeek,
        part: Part::Devices,
        wait_secs: 900,
        only_new: true,
        slow: false,
        note: "",
    },
    Kind {
        name: "regular-contact",
        title: "Contact outside at regular times",
        rules: &["regular_contact"],
        late: &[],
        needs: Needs::Zeek,
        part: Part::Rhythms,
        wait_secs: 86_400,
        only_new: true,
        slow: true,
        note: "",
    },
    Kind {
        name: "slow-upload",
        title: "Slow upload over days",
        rules: &["slow_upload", "slow_upload_udp"],
        late: &[],
        needs: Needs::Connections,
        part: Part::Uploads,
        wait_secs: 86_400,
        only_new: true,
        slow: true,
        note: "",
    },
    Kind {
        name: "log-message",
        title: "Unusual message in a log",
        rules: &[
            "new_message",
            "rare_message",
            "signature_and_new_message",
            "signature_and_rare_message",
        ],
        late: &[],
        needs: Needs::Wazuh,
        part: Part::Messages,
        wait_secs: 600,
        only_new: true,
        slow: false,
        note: "a report about a message is found here only if the message names an address of the step",
    },
    Kind {
        name: "other",
        title: "Other",
        rules: &[],
        late: &[],
        needs: Needs::Any,
        part: Part::Rules,
        wait_secs: 600,
        only_new: false,
        slow: false,
        note: "",
    },
];

pub fn all() -> &'static [Kind] {
    &ALL
}

pub fn find(name: &str) -> Option<&'static Kind> {
    ALL.iter().find(|k| k.name == name)
}

/// Rules that stay quiet about the same source for a while after a report
/// (`report` in tw-rules/src/lib.rs). The target does not matter to them.
pub fn stays_quiet(rule: &str) -> bool {
    [
        "canary",
        "spraying",
        "stuffing",
        "host_sweep",
        "port_sweep",
        "late_events",
    ]
    .contains(&rule)
}

/// Reports that take in what comes later, for a window or a day, and are stored
/// again under the same id. Their time is that of the beginning.
pub fn grows(rule: &str) -> bool {
    rule.starts_with("signature")
        || [
            "new_message",
            "rare_message",
            "new_contact",
            "new_service",
            "new_device",
            "device_returned",
            "device_conflict",
            "new_destination",
            "list_hit",
        ]
        .contains(&rule)
}

/// Reports that tell something once and never again.
pub fn once(rule: &str) -> bool {
    [
        "new_contact",
        "new_service",
        "new_device",
        "new_destination",
        "regular_contact",
        "slow_upload",
        "slow_upload_udp",
    ]
    .contains(&rule)
}

/// Whether a report of this rule can name what was reached. Then it has to: one about
/// another target is another matter, and one that does not say it proves nothing. For
/// decoys and logins see [`names_loosely`]; the others are about a device and not about
/// whom it reached.
pub fn names_target(rule: &str) -> bool {
    [
        "port_sweep",
        "host_sweep",
        "signature",
        "signature_and_port_sweep",
        "signature_and_host_sweep",
        "late_events",
        "signature_and_late_events",
        "new_contact",
        "new_service",
        "regular_contact",
        "slow_upload",
        "slow_upload_udp",
        "profile_notice",
        "list_hit",
        "connects_without_lookup",
        "time_server_new",
    ]
    .contains(&rule)
}

/// Reports that write whom a device reached as `pair FROM > TO`, as `tw-signal` does.
pub fn in_pairs(rule: &str) -> bool {
    [
        "slow_upload",
        "slow_upload_udp",
        "connects_without_lookup",
        "time_server_new",
    ]
    .contains(&rule)
}

/// Reports whose target may have another address or only a name in them: a decoy often
/// knows only an inner address of its own, and a log of logins only the name of the
/// machine. What they show can prove the target, and never that it was another one.
pub fn names_loosely(rule: &str) -> bool {
    let rule = rule.strip_prefix("signature_and_").unwrap_or(rule);
    ["canary", "spraying", "stuffing"].contains(&rule)
}

/// Reports about something in a connection, which can be in the question or in the
/// answer: the red node is at either end. All others are about the one who did it.
pub fn either_way(rule: &str) -> bool {
    ["signature", "list_hit"].contains(&rule)
}

/// Reports of another rule, stored a second time as there was a signature, too. They are
/// about the one who did what the other rule tells, whatever the signature is about.
pub fn with_signature(rule: &str) -> bool {
    rule.starts_with("signature_and_")
}
