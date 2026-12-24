# Learned models: companion spec

Date: 2026-12-24. Evan asked for Burn and linfa to be in scope, and then for an
80/20 rule: light features and minimal models, and nothing that research has
shown to add no value. The design below is a **draft**. Nothing here is built or
measured.

Main spec: [SPEC.md](SPEC.md). Signal spec: [SPEC-signal.md](SPEC-signal.md).

## The idea

hushwatch ships one untrained design, the **template**. Each installation
trains its own model from it, on its own network. The model answers one
question: how unusual was this device's last hour, compared with its own past?

It adds to the fixed rules, canaries and signal detectors. It replaces none.

A second, separate model may look at the letters of looked-up domain names. It
is the one task here where published work favours a network.

## The 80/20 rule

Most of the gain is expected from good inputs and simple methods. So:

1. **Simple first.** Each model has a named simple rival, built before it. It is
   kept only if it finds more at the same number of false alarms, on data neither
   has seen.
2. **One network at a time,** in the order below. The next is not started because
   it is interesting, but because a measured gap is left.
3. **Smallest that works.** Of the sizes within a set margin of the best, the
   smallest is kept.
4. **A stop is a result.** What does not win is removed and the numbers are
   written down.

| Order | Model | Question | Simple rival | Started when |
| --- | --- | --- | --- | --- |
| 1 | linfa: principal components, clustering | Was this device's hour unusual? | S1 to S4 | L1 |
| 2 | Tiny CNN over letters | Does this name look machine-made, as malware uses them? | Score of letter pairs, length and rare endings | The rival misses names in the test set that matter |
| 3 | Small autoencoder | As 1 | The best of 1 | 1 leaves labelled attacks unfound |
| 4 | Minimal recurrent network (GRU) | Is this order of messages unusual? | Table of what usually follows what (Markov chain) | The table beats counting without order, so order matters here |
| 5 | LSTM | As 4 | The GRU | The GRU wins, and still fails on long gaps |

Not planned: transformers, networks for graphs, one network per device, groups of
networks.

### What the evidence says

Read on 2026-12-24 as abstracts and excerpts, not as full papers. Read them in
full before L1 is designed.

- Logs: a study at ICSE 2024 found [no clear advantage of deep over simple
  methods](https://conf.researchr.org/details/icse-2024/icse-2024-research-track/21/Deep-Learning-or-Classical-Machine-Learning-An-Empirical-Study-on-Log-Based-Anomaly-).
- Order: in six common log data sets [most anomalies do not show in the
  sequence](https://doi.org/10.48550/ARXIV.2309.02854). That is what an LSTM is
  for. It does not prove that order is useless on other data.
- Measurements over time: [simple baselines were on par or
  better](https://arxiv.org/abs/2405.02678v3) (ICML 2024).
- Network traffic: at one false alarm in 1,000, [a boxplot of the packet rate
  found 99.6 % and a group of small autoencoders 88.2 %](https://arxiv.org/pdf/2010.09470)
  of one attack. One attack in a lab, so no general proof.
- Domain names: a CNN and an LSTM found [73 % and 74 %, at 0.31 % and 0.54 % false
  alarms](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10498751).
  The source is a vendor's patent. Names built from dictionary words are harder for
  all of them.
- Beacons: no fair comparison of small networks with statistics was found. S3 stays
  statistical.

### About hallucination

These models give a number; they cannot make up text. Their failures are false
alarms, misses and scores that are too sure. The handling is above: counted false
alarms, an explanation with each score, and no power to act. Made-up text is a
risk of the LLM in D8, which writes summaries and never raises an alarm.

## Two libraries, two jobs

| Library | Job | Why this one |
| --- | --- | --- |
| [linfa](https://crates.io/crates/linfa) 0.9.0, MIT or Apache-2.0 | Classic methods: principal components (`linfa-reduction`), clustering (`linfa-clustering`) | Small and quick to train; the score that a network has to beat |
| [Burn](https://crates.io/crates/burn) 0.22.1, MIT or Apache-2.0 | The neural network: training and scoring | Pure Rust; CPU (`burn-flex`) and wgpu backends, so no NVIDIA hardware is needed |

Versions as of 2026-12-24. Check them, and their dependencies' licences, again
when the milestone starts.

Burn has the layers for all models above, including
[plain recurrent, GRU and LSTM](https://docs.rs/crate/burn-nn/0.21.0/source/src/modules/rnn/mod.rs)
(seen in 0.21; check again in the version used).

Not chosen: `tch` (the same models, but it needs PyTorch's large C++ library on
every machine, also on `pi`), `candle` (aimed more at running
existing models; look again at D8), `autograd` (last release 2021), `autodiff`
(last release 2023; Burn has its own).

**Why linfa first.** Published comparisons on logs found that simple methods can
match or beat deep networks ([Yu et al.](https://boxiyu.github.io/assets/pdf/LightAD.pdf)).
The network has to earn its place here as well.

## What it learns from

One row of numbers for each device and hour, made from what earlier milestones
already keep:

| Input | From |
| --- | --- |
| Connections, bytes in and out, failures, against the device's usual level for that hour | S1 |
| Number of destinations, and how many are new | R2 |
| Counts of common, rare and new message templates | T3 |
| Ports and protocols, in a few fixed groups | D2 |
| Kind of device, only where Evan has confirmed it | R3 |

No names, addresses, message text or page contents go in. (The name model is
apart from this: it sees one looked-up name at a time, stores none, and learns from
public lists, not from the household.) The row describes a device; describing a person stays with S7 and its conditions.

## The template

Third in the order above. A small autoencoder: it squeezes the row into a few numbers and rebuilds it.
What it rebuilds badly is unusual.

- **Shape.** A short list of sizes is tried on the installation's own data. The
  smallest one that is within a set margin of the best is kept.
- **One model for the network,** with each device's row scaled by its own
  baseline. One model per device would have too little data.
- **Repeatable.** The seed, data range, settings and library versions are stored
  with the model. Scoring with a stored model gives the same result every time.
- **Explained.** Each score names the inputs that were rebuilt worst, with the
  expected and the seen value. A score that cannot be explained is not shown.

## Rules

- **Never acts, and never lowers another detector's score.** `tw-respond` does
  not read it.
- **Log-only** until Evan decides otherwise, after L3.
- **Stays home.** Models and training rows describe the household. They stay on
  Evan's machines, are never committed or sent out, and are deleted with the data
  they came from. Tests use generated networks.
- **Learning is not trusted blindly.** Hours with a canary hit or an open alert are
  left out. A new model does not replace the old one if it scores a fixed set of
  generated attacks worse. The previous model is kept, and one command goes
  back to it.
- **Slow poisoning stays possible:** an attacker who changes a little each week
  can teach the model. A frozen early model is therefore scored beside the current
  one, and a growing gap is reported.
- **Out of the hot path.** Training runs in its own process with limits on time,
  cores and memory. If it fails, everything else goes on.

## Milestones

After S4, whose detectors are part of the comparison, and before D7. S5 and S6 do
not depend on them.

| # | Milestone | Gate |
| --- | --- | --- |
| L1 | `tw-learn`: the rows, generated networks with labelled attacks, and the linfa models, offline | Same rows from the same events; each model compared with the S1 to S4 detectors at the same number of false alarms; result published either way |
| L2 | At most one network, offline: the first in the order above whose starting condition is met. Burn | Beats its simple rival at the same number of false alarms, on data not used for training or for choosing the size. **If not, stop: L3 uses the simple one.** Each further network is a milestone step of its own, with the same gate |
| L3 | The winner runs silently inside hushwatch | Two weeks of false alarms counted on real traffic; training and scoring fit the `pi` budget, or it is off on `pi`; going back to the previous model tested |

If neither beats the existing detectors, L3 is dropped and the result is written
down.

D7 may then use the network's squeezed form as one candidate for its vectors.

## Risks

| Risk | Handling |
| --- | --- |
| Too little data on a home network | At least 28 days before the first training; small sizes only; L1 may well win |
| Lists of malware domains may not be free to use or ship | Check the licence of each list first. Without a usable one, the name model is dropped |
| Generated attacks are easier than real ones | Lab captures are added as a second test; gates name which data was used |
| Burn 0.22.1 needs Rust 1.95; this workspace states 1.88 | Decide at L2: raise the version, or keep Burn in a crate of its own outside the main workspace |
| Burn changes quickly (0.23 is in preview) | Pin the version; store weights in a documented format, with a test that reads an old file |
| Many more dependencies | Only `tw-learn` may use either library; the engine reads its scores |

## Open questions for Evan

1. May training run on the Ryzen desktop or the Mac? It would copy the training
   rows to that machine. The draft assumes the hushwatch server only.
