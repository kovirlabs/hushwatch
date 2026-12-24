# Learned models: companion spec

Date: 2026-12-24. Evan asked for Burn and linfa to be in scope; the design
below is a **draft for his review**. Nothing here is built or measured.

Main spec: [SPEC.md](SPEC.md). Signal spec: [SPEC-signal.md](SPEC-signal.md).

## The idea

hushwatch ships one untrained design, the **template**. Each installation
trains its own model from it, on its own network. The model answers one
question: how unusual was this device's last hour, compared with its own past?

It adds to the fixed rules, canaries and signal detectors. It replaces none.

## Two libraries, two jobs

| Library | Job | Why this one |
| --- | --- | --- |
| [linfa](https://crates.io/crates/linfa) 0.9.0, MIT or Apache-2.0 | Classic methods: principal components (`linfa-reduction`), clustering (`linfa-clustering`) | Small and quick to train; the score that a network has to beat |
| [Burn](https://crates.io/crates/burn) 0.22.1, MIT or Apache-2.0 | The neural network: training and scoring | Pure Rust; CPU (`burn-flex`) and wgpu backends, so no NVIDIA hardware is needed |

Versions as of 2026-12-24. Check them, and their dependencies' licences, again
when the milestone starts.

Not chosen: `tch` (needs PyTorch's C++ library), `candle` (aimed more at running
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

No names, addresses, message text or page contents go in. The row describes a
device; describing a person stays with S7 and its conditions.

## The template

A small autoencoder: it squeezes the row into a few numbers and rebuilds it.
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
| L2 | The Burn template, offline, on the same rows | Finds more labelled attacks than the best of L1 at the same number of false alarms, on generated networks not used for training or for choosing the size. **If not, stop: L3 uses linfa** |
| L3 | The winner runs silently inside hushwatch | Two weeks of false alarms counted on real traffic; training and scoring fit the `pi` budget, or it is off on `pi`; going back to the previous model tested |

If neither beats the existing detectors, L3 is dropped and the result is written
down.

D7 may then use the network's squeezed form as one candidate for its vectors.

## Risks

| Risk | Handling |
| --- | --- |
| Too little data on a home network | At least 28 days before the first training; small sizes only; L1 may well win |
| Generated attacks are easier than real ones | Lab captures are added as a second test; gates name which data was used |
| Burn 0.22.1 needs Rust 1.95; this workspace states 1.88 | Decide at L2: raise the version, or keep Burn in a crate of its own outside the main workspace |
| Burn changes quickly (0.23 is in preview) | Pin the version; store weights in a documented format, with a test that reads an old file |
| Many more dependencies | Only `tw-learn` may use either library; the engine reads its scores |

## Open questions for Evan

1. Which behaviour matters most: devices (this draft), the order of events, or
   the wording of logs?
2. May training run on the Ryzen desktop or the Mac? It would copy the training
   rows to that machine. The draft assumes the hushwatch server only.
