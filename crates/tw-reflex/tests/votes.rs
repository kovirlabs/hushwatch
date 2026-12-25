//! Two independent channels lead to Act, or a planted login does, and nothing else.

mod common;
use common::*;
use tw_reflex::*;

const DAY: f64 = 86_400.0;

fn act(h: &HostReflex<1>, secs: f64) -> bool {
    h.level(Now(at(secs))) == Level::Act
}

#[test]
fn one_channel_is_one_vote_however_often() {
    for channel in CHANNELS {
        let mut h = host::<1>();
        for i in 0..100_000 {
            let e = Evidence::vote(channel, 1e300);
            assert_eq!(hit(&mut h, f64::from(i) * 7.0, e), Level::Watch);
        }
    }
}

#[test]
fn each_pair_leads_to_act_and_says_so() {
    for a in CHANNELS {
        for b in CHANNELS {
            let mut h = host::<1>();
            hit(&mut h, 0.0, Evidence::vote(a, 6.0));
            // Ten hours apart is soon enough.
            let now = Now(at(36_000.0));
            let t = h.event(now, now.0, Evidence::vote(b, 6.0));
            let has = |c| a == c || b == c;
            let votes = Votes {
                decoy: has(Channel::Decoy),
                signature: has(Channel::Signature),
                log: has(Channel::Log),
                planted_login: false,
            };
            assert_eq!(h.votes(now), votes);
            let to = t.map(|t| (t.to, t.votes));
            assert_eq!(to, (a != b).then_some((Level::Act, votes)));
        }
    }
}

#[test]
fn a_planted_login_is_enough() {
    // Whatever charge it has.
    for charge in [0.0, 16.0, f64::NAN] {
        let mut h = host::<1>();
        let t = h
            .event(Now(T0), T0, Evidence::planted_login(charge))
            .unwrap();
        assert_eq!((t.from, t.to), (Level::Quiet, Level::Act));
        let only = Votes {
            planted_login: true,
            ..Votes::default()
        };
        assert_eq!(t.votes, only);
        assert!(act(&h, DAY - 1.0) && !act(&h, DAY));
    }
}

/// Act ends once, when only one channel is left, and a vote that is repeated moves
/// that on. The next tick tells it.
#[test]
fn votes_lapse() {
    let mut h = host::<1>();
    hit(&mut h, 0.0, Evidence::vote(Channel::Decoy, 6.0));
    hit(&mut h, 0.5 * DAY, Evidence::vote(Channel::Log, 6.0));
    assert!(act(&h, DAY - 1.0) && !act(&h, DAY));
    // Too late for the first: no Act.
    let mut late = host::<1>();
    hit(&mut late, 0.0, Evidence::vote(Channel::Decoy, 6.0));
    assert_eq!(
        hit(&mut late, DAY, Evidence::vote(Channel::Log, 6.0)),
        Level::Watch
    );

    hit(&mut h, 0.9 * DAY, Evidence::vote(Channel::Decoy, 6.0));
    let mut told = Vec::new();
    for i in 0..30_000 {
        let secs = 0.9 * DAY + f64::from(i) * 10.0;
        if let Some(t) = h.tick(Now(at(secs)), [0.0])
            && (t.from == Level::Act || t.to == Level::Act)
        {
            told.push((secs, t.votes));
        }
    }
    let left = Votes {
        decoy: true,
        ..Votes::default()
    };
    assert_eq!(told, [(1.5 * DAY, left)]);
}

#[test]
fn what_is_below_the_limit_has_no_vote() {
    let mut set = Settings::new([0.1]);
    (set.decoy_from, set.signature_from, set.log_from) = (2.0, 4.0, 5.0);
    let cfg = std::sync::Arc::new(Config::new(set).unwrap());
    for (channel, from) in CHANNELS.into_iter().zip([2.0, 4.0, 5.0]) {
        for (charge, enough) in [
            (from, true),
            (from - 0.1, false),
            (f64::NAN, false),
            (-9.0, false),
        ] {
            let mut h = HostReflex::new(cfg.clone(), Now(T0));
            for i in 0..100 {
                hit(&mut h, f64::from(i), Evidence::vote(channel, charge));
            }
            let v = h.votes(Now(at(100.0)));
            assert_eq!(
                v.decoy || v.signature || v.log,
                enough,
                "{channel:?} {charge}"
            );
        }
    }
}

/// Against the rule itself, written down the slow way: any events, any samples and
/// other evidence in between, some of them told in another order and twice.
#[test]
fn act_is_what_the_rule_says_whatever_else_happens() {
    let (mut acts, mut not) = (0, 0);
    for seed in 0..500 {
        let mut r = Rng(seed);
        let mut events: Vec<(i64, usize)> = Vec::new();
        let mut now = T0;
        for _ in 0..12 {
            now += r.below(20 * 3600 * SECOND as u64) as i64;
            events.push((now, r.below(if seed % 3 == 0 { 4 } else { 3 }) as usize));
        }
        let make = |kind: usize| match kind {
            3 => Evidence::planted_login(16.0),
            k => Evidence::vote(CHANNELS[k], 6.0),
        };
        let (mut plain, mut noisy) = (host::<1>(), host::<1>());
        for (i, (time, kind)) in events.iter().enumerate() {
            plain.event(Now(*time), *time, make(*kind));
            // Up to four minutes later, with older ones again before and after it.
            for back in [0, r.below(3), 0] {
                if let Some(e) = i.checked_sub(back as usize).and_then(|k| events.get(k))
                    && time - e.0 < 200 * SECOND
                {
                    noisy.event(Now(time + 60 * SECOND), e.0, make(e.1));
                }
            }
            let until = events.get(i + 1).map_or(time + 90_000 * SECOND, |e| e.0);
            for k in 1..20 {
                let t = time + 60 * SECOND + (until - time - 60 * SECOND).max(0) / 20 * k;
                noisy.tick(Now(t), [f64::from_bits(r.next())]);
                noisy.event(Now(t), r.stamp(t), Evidence::watch(r.unit() * 1e9));
                let stands = |kind| {
                    let of = |e: &&(i64, usize)| e.1 == kind && t - e.0 < 86_400 * SECOND;
                    events[..=i].iter().any(|e| of(&e))
                };
                let votes = (0..3).filter(|k| stands(*k)).count();
                let want = votes >= 2 || stands(3);
                assert_eq!(plain.level(Now(t)) == Level::Act, want, "seed {seed}");
                assert_eq!(noisy.level(Now(t)) == Level::Act, want, "seed {seed}");
                *if want { &mut acts } else { &mut not } += 1;
            }
        }
    }
    assert!(acts > 10_000 && not > 10_000, "{acts} {not}");
}

/// The same events in any order, and any of them twice.
#[test]
fn order_and_repetition_do_not_matter() {
    for seed in 0..500 {
        let mut r = Rng(seed);
        let mut events: Vec<(i64, Channel)> = (0..6)
            .map(|_| {
                (
                    T0 - r.below(300 * SECOND as u64) as i64,
                    CHANNELS[r.below(3) as usize],
                )
            })
            .collect();
        let run = |events: &[(i64, Channel)]| {
            let mut h = host::<1>();
            for (time, channel) in events {
                h.event(Now(T0), *time, Evidence::vote(*channel, 6.0));
            }
            (0..400)
                .map(|i| h.votes(Now(at(DAY - 350.0 + f64::from(i)))))
                .collect::<Vec<_>>()
        };
        let first = run(&events);
        for i in (1..events.len()).rev() {
            events.swap(i, r.below(i as u64 + 1) as usize);
        }
        events.extend_from_within(..3);
        assert_eq!(run(&events), first, "seed {seed}");
    }
}
