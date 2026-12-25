//! Two independent channels lead to Act, or a planted login does, and nothing else.

mod common;
use common::*;
use tw_reflex::*;

const V: fn(Channel) -> Evidence = Evidence::Vote;

fn act(h: &HostReflex, secs: f64) -> bool {
    h.level(Now(at(secs))) == Level::Act
}

#[test]
fn one_channel_is_one_vote_however_often() {
    for channel in Channel::ALL {
        let mut h = host();
        for i in 0..100_000 {
            assert_eq!(hit(&mut h, f64::from(i) * 7.0, V(channel)), Level::Watch);
        }
    }
}

#[test]
fn each_pair_leads_to_act_and_says_so() {
    for a in Channel::ALL {
        for b in Channel::ALL {
            let mut h = host();
            hit(&mut h, 0.0, V(a));
            // Ten hours apart is soon enough.
            let now = Now(at(36_000.0));
            let t = h.event(now, now.0, V(b));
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
    let mut h = host();
    let t = h.event(Now(T0), T0, Evidence::PlantedLogin).unwrap();
    assert_eq!((t.from, t.to), (Level::Quiet, Level::Act));
    let only = Votes {
        planted_login: true,
        ..Votes::default()
    };
    assert_eq!(t.votes, only);
    assert!(act(&h, DAY - 1.0) && !act(&h, DAY));
}

/// Act ends once, when only one channel is left, and a vote that is repeated moves
/// that on. The next look tells it.
#[test]
fn votes_lapse() {
    let mut h = host();
    hit(&mut h, 0.0, V(Channel::Decoy));
    hit(&mut h, 0.5 * DAY, V(Channel::Log));
    assert!(act(&h, DAY - 1.0) && !act(&h, DAY));
    // Too late for the first: no Act.
    let mut late = host();
    hit(&mut late, 0.0, V(Channel::Decoy));
    assert_eq!(hit(&mut late, DAY, V(Channel::Log)), Level::Watch);

    hit(&mut h, 0.9 * DAY, V(Channel::Decoy));
    let mut told = Vec::new();
    for i in 0..30_000 {
        let secs = 0.9 * DAY + f64::from(i) * 10.0;
        if let Some(t) = h.look(Now(at(secs)))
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

/// Against the rule itself, written down the slow way: any events, any signs in
/// between, some events told in another order and twice.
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
            3 => Evidence::PlantedLogin,
            k => V(Channel::ALL[k]),
        };
        let (mut plain, mut noisy) = (host(), host());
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
                noisy.look(Now(t));
                noisy.event(Now(t), r.stamp(t), r.sign());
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
