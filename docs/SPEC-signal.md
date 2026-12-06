# Signal-processing detection: companion spec

Dec 5, 2026 · @Evan Gress

This spec adds the detectors that catch slow, deliberate attacks to the [behavioural detection stack](SPEC.md). It borrows from radar, sonar and machine-vibration analysis: a weak signal buried in noise becomes visible when evidence is summed over a long time or across many sensors, and a hiding attacker often shows up as a silence or a changed echo rather than as noise.

Four ideas carry it:

1. **Listen in three ways per entity**: the integral of its deviation from normal, its spectrum over time, and its amplitude distribution, each compared with its own baseline.
2. **Integrate across time and hosts** so many sub-threshold signs add up.
3. **Listen for absence and echoes**: expected signals that stop, and devices that absorb or reflect ambient traffic differently.
4. **Make normal devices hard to impersonate** with heartbeats on a secret hopping schedule, so a cloned or replayed device sticks out by its timing.

All of it runs inside `hushwatch-engine` as extra stages and uses the same signal operations planned for `diagsteno`.

## Events as signals

Network and log events are sparse, bursty points in time, not a smooth waveform, so each entity gets two kinds of series.

| Series | Built as | Used for |
| --- | --- | --- |
| Counts per time bin | Per entity and feature: connections, bytes out, distinct destinations, failed logins, DNS queries, processes started. Bins of 1 minute, kept for 90 days at 1-hour resolution after the first week | Integral and amplitude-distribution views |
| Inter-arrival times | Gaps between consecutive events of one kind, for example outbound connections from one host to one destination | Spectrum view, beacon and heartbeat timing |

An entity is anything the detection should follow over time: a host, an account, a destination, a TLS fingerprint (JA4), or a pair such as host-to-destination. Pairs matter most for slow attacks, because a single host's total traffic hides a small new conversation.

## Three views per entity

Each view is compared with the same view of that entity's own baseline, never with the other views. Each produces a probability that the current window is normal; the three are then combined.

| View | What it catches | Method | Vibration equivalent |
| --- | --- | --- | --- |
| Integral of the deviation | A small, persistent excess: slightly more of something, for a long time | CUSUM | Slow drift in RMS level |
| Spectrum over time | A new rhythm: beaconing, scheduled exfiltration, a new periodic job | Short-time Fourier transform (spectrogram); wavelets across timescales; Lomb-Scargle periodogram for irregular timing | Waterfall plot; a new peak at a fault frequency |
| Amplitude distribution | A change in shape: new burstiness, unusual transfer sizes, a different spread of destinations | Distance between current and baseline histograms (Wasserstein or Kolmogorov-Smirnov); kurtosis and crest factor | Kurtosis and crest factor rising as impacts appear |

**Integrate the residual, not the raw signal.** A raw integral only grows. CUSUM adds up the excess over baseline and decays toward zero while behaviour is normal:

```latex
S_t = \max\left(0,\; S_{t-1} + x_t - \mu - k\right), \qquad \text{alarm when } S_t > h
```

Here x is the binned count, μ the entity's baseline for that time of day, k the slack tolerated, and h the threshold that sets the false-alarm rate. A two-sided version catches persistent drops as well as rises, which feeds the absence detectors below.

**Use a spectrogram, not one transform over all history.** One transform shows that a rhythm exists somewhere; a spectrogram shows when it started, which is the detection. Windows run at several lengths, from minutes to days, so the same code finds a 30-second beacon and a once-a-day check-in.

**Fusion.** The three probabilities per entity are combined with Fisher's method into one score per window. An attacker who keeps volume flat but adds a rhythm, or keeps the rhythm but changes transfer sizes, still moves at least one view.

## Integration across time and hosts

A slow attacker keeps every single event below the alarm threshold, so the detector adds evidence up instead of judging events one at a time.

| Technique | Origin | Use here |
| --- | --- | --- |
| Long-window integration | Radar and sonar summing many returns | Each entity's fused score is summed over a sliding 30-day window with slow decay, so many small oddities cross a threshold none of them crosses alone |
| Adaptive threshold (CFAR) | Radar's constant false-alarm rate detector | Each entity is judged against its own noise floor for that hour and weekday, so a busy server does not drown out a quiet laptop |
| Whitening | Pre-processing before detection | Each entity's series is normalised by its own baseline before anything is combined, so noisy sources do not dominate |
| Despreading | Spread-spectrum radio | Activity scattered across IPs, hosts and weeks is regrouped by what stays constant: a JA4 fingerprint, a user agent quirk, a target pattern, an account |
| Array processing | Towed sonar arrays, beamforming | Weak signals are combined across hosts: one host touched once a week is noise; one fingerprint touching twelve hosts once a week each is a pattern |

Three detectors in the main spec already ignore pace and stay in force: a first-ever edge in the entity graph, a canary touched, and an identity event from a new place or client.

## Absence detection

A quiet submarine can show up as a hole in the ambient noise, and attackers make holes too, because hiding often means silencing sensors. MITRE ATT&CK lists this as Impair Defenses (T1562).

| Expected signal | What its absence can mean |
| --- | --- |
| A host's steady Wazuh or Sysmon event stream | Agent killed, logging disabled, or logs cleared |
| A host's DNS queries to your resolver | It switched to encrypted DNS or hard-coded addresses to avoid your logging |
| A sensor's heartbeat or packet count | Zeek or Suricata stopped, or the mirror port was cut |
| A scheduled job: backup, update, scan | It was disabled, or its output is suppressed |
| An account's normal working-hours pattern | Credentials used by someone else on a different schedule |
| Traffic volume on a link | Traffic rerouted around the sensor |

How silence is scored: each source has a learned expected rate for that hour and weekday. The detector computes how improbable the observed gap is under that rate (a Poisson model for counts, the baseline inter-arrival distribution for timing) and alerts when it falls below a threshold. The lower side of the two-sided CUSUM catches gradual fading that no single gap reveals.

Zabbix's `nodata()` trigger function already alerts on a missing metric, so the sensor-health rows work on day one with stock tools.

## Echo and absorption

Sonar also judges an object by how it reflects or absorbs the ambient sound around it. A network has its own ambient noise: ARP, DHCP renewals, mDNS and SSDP announcements, NTP, DNS lookups, update checks. Every real device both emits some of it and answers some of it, so a true black hole, a device that takes part in none of it, is rare and worth a look.

Each device class gets an emission-and-answer signature, learned from its own history:

| Observation | Normal | Stands out |
| --- | --- | --- |
| Answers ARP | Every IP device | An IP in use whose MAC never answers, or a MAC answering for an IP it never held |
| DNS lookups | Most devices resolve names before connecting | A device that connects out without ever resolving: hard-coded addresses or a private resolver |
| Discovery announcements (mDNS, SSDP) | Printers, cameras, TVs, phones announce themselves | A device of that class that stops announcing, or a new device announcing a class it does not fit |
| Time sync (NTP) | Regular sync to a known server | No sync, or sync to an unknown server |
| Echo shape: TTL, round-trip time, MAC vendor | Stable per device | A change in hop count or latency for the same address, which can mean something now sits in the path or a different device answers |

All of these come from passive listening on the mirror port. Active probing, the sonar ping, is limited to a gentle, scheduled ARP and ICMP sweep of your own subnets, used to confirm what passive listening suspects. A classic extra probe, an ARP request sent to a wrong broadcast address that only a network card in promiscuous mode will answer, can flag a hidden packet sniffer; it is included as an optional lab check because results vary by network card and driver.

## Keyed hopping heartbeat

Devices you control send heartbeats on an irregular schedule that only they and the verifier can compute, like a frequency-hopping radio that only its partner can follow. A cloned device, a replay or a script faking a heartbeat cannot predict the timing, so its beats land outside the expected windows, and a constant, regular beat stands out immediately.

&#91;embedded content: heartbeat timing · genuine, imposter, silenced\]

The genuine device and the imposter both send a beat roughly every minute; only the genuine one lands where the verifier expects it. A silenced device shows up through the absence detector.

Design:

1. **Per-device key.** Each device holds its own secret key, in a TPM or secure element where the hardware has one.
2. **Schedule.** Beat n is due a base interval after the last accepted beat, shifted by a jitter derived from the key and the counter: an HMAC of n mapped into a range such as ±25 seconds around a 60-second base. This is the same idea as counter-based one-time passwords (HOTP), applied to timing.
3. **Optional hopping.** The same HMAC can also choose the destination port or collector from a small set, so the path hops as well as the timing.
4. **Payload.** Device ID, counter, a short status, and an HMAC over all of them. The HMAC authenticates; the timing is a second, independent check.
5. **Verifier.** `hushwatch-engine` holds the keys, computes each window with a tolerance for network delay, and anchors to the previous accepted beat rather than the wall clock, so clock drift does not cause false alarms.

| Observed | Likely meaning |
| --- | --- |
| Valid HMAC, inside the window | Genuine |
| Constant interval, outside the windows | Script or imposter ignoring the schedule |
| Valid HMAC, wrong time | Replay or relay, or a clock problem |
| Same counter twice | Clone or replay |
| Beats with one device ID from two places | Clone |
| Valid beat from a new switch port, MAC or IP | Device moved, or something answers in its place |
| No beat | Silence, scored by the absence detector |

Limits: timing is not authentication on its own, which is why every beat also carries an HMAC. If the device itself is compromised, the attacker holds its key and can beat correctly; that case is left to host detection. Devices that cannot run an agent, such as cameras and printers, are covered by the echo-and-absorption signatures instead.

The sender is a small Rust agent, `tw-beat`, built for x86-64 and ARM64 on Linux and Windows, with a `no_std` core so it can later move to microcontrollers.

## Shared signal operations

Beacon detection and bearing-fault detection are the same problem: a faint periodic event under broadband noise. So these detectors and `diagsteno` share one set of operations in `bytelanes`, each with a CPU reference and a GPU path for large batches.

| Operation | Used by hushwatch-engine for | Used by diagsteno for |
| --- | --- | --- |
| FFT and short-time FFT | Spectrogram of binned counts | Vibration spectra, waterfall plots |
| Lomb-Scargle periodogram | Rhythm in irregular event times | Irregularly sampled sensor data |
| Wavelet transform | Rhythms across minutes to days | Transients across timescales |
| Envelope detection | Faint periodic bursts in traffic | Bearing and gear impacts |
| Histogram distance (Wasserstein, Kolmogorov-Smirnov) | Change in transfer sizes, gaps, destinations | Change in amplitude distribution |
| Kurtosis, crest factor, RMS | Burstiness of an entity | Impulsiveness of a signal |
| CUSUM, two-sided | Persistent excess or fading | Slow drift in a machine feature |
| HMAC schedule | Heartbeat windows | Not used |

The hushwatch-engine stage that calls these runs on `stagelanes` like the others; batches go to the GPU only above the crossover size measured in the paralanes atlas.

## Milestones

These slot into the main spec after D6 (beaconing by JA4) and before D7 (vector similarity). Each runs in log-only mode for two weeks before it may drive a response.

| # | Milestone | Gate |
| --- | --- | --- |
| S1 | Signal series: per-entity binned counts and inter-arrival times, with hour-and-weekday baselines | Series rebuild identically from stored events; baselines stable after a two-week burn-in |
| S2 | Absence detection: expected-rate models and the lower CUSUM; Zabbix `nodata()` for sensors | Stopping a Wazuh agent, blocking a host's DNS and unplugging the mirror port each alert within the configured gap |
| S3 | Three views and fusion: upper CUSUM, multi-scale spectrogram and Lomb-Scargle, histogram distance; Fisher combination | A lab beacon at a 6-hour period with 30% jitter is flagged; a lab exfiltration at 2% above baseline for 10 days is flagged; false alarms on real traffic recorded |
| S4 | Long-window integration, CFAR thresholds, despreading by JA4 and account, cross-host array scoring | A lab attacker touching one host a week across twelve hosts is flagged; no single event in that run crosses a per-event threshold |
| S5 | Echo and absorption signatures from passive listening, plus the scheduled ARP and ICMP sweep | A device that stops DNS lookups, a changed hop count for one address, and a new silent MAC are each flagged |
| S6 | `tw-beat` agent and verifier | A cloned device, a replayed beat and a fixed-interval script each fail verification; real devices pass for two weeks with clock drift and Wi-Fi delay |
| S7 (late) | User behaviour fingerprints and step-up challenges; starts only after S1 to S6 and the main spec's D8 are done | A lab session using a real account's password from a new machine and new tools triggers a step-up challenge; false challenges on real accounts recorded over four weeks; purpose and notice written before it runs on others' accounts |

All attack runs happen in the isolated lab segment against your own machines.

## User behaviour (late tier)

A late addition, built only after everything above is stable: give each user account a behavioural fingerprint, so a session that does not look like its owner stands out even when it uses valid credentials and normal admin tools. The question it answers is "is this the same person?", not "is this person working normally?"; it is a security control, not productivity monitoring.

| View | User signal | Stands out |
| --- | --- | --- |
| Spectrum over time | Daily and weekly work rhythm | Activity at 3 a.m. from an account with years of daytime hours |
| Distribution | Mix of applications, shares, servers, commands | An accountant's session running PowerShell |
| CUSUM | Data read, copied or sent | A slow rise in files read per day ahead of exfiltration |
| Sequence | Order of actions per session, as embeddings in `tw-vector` | `whoami`, `net group`, `nltest` from an account that never opens a shell |
| Graph | User to host to resource edges | First-ever login to a machine or access to a share |

Each account is compared with its own history and with peers in the same role, taken from directory groups, which covers new staff and role changes. Shared machines split their profile per login.

Response: a step-up challenge, such as a fresh MFA prompt or forced re-login, rather than a block. A real user taps their phone and carries on; a stolen session usually cannot.

Before use on any network with other people: a written security-only purpose, limited access to the data, a retention limit and notice to users. At a German site, the works council's say over monitoring systems and GDPR apply; confirm with HR or counsel first.

## Limits

- **Integration buys detection with delay.** A signal far below the noise floor needs a long window, so the slowest attacks are found days or weeks in, not minutes. Prevention and segmentation still carry the first line.
- **An attacker can shape activity to match normal noise,** the way an anechoic coating hides a submarine. Absence detection, echo signatures, canaries and keyed heartbeats are there because they do not depend on out-listening the attacker.
- **Baselines learn whatever is there.** An attacker already present during the burn-in becomes part of normal; the graph's first-seen view and canaries are the check on that.
- **More detectors, more false alarms.** Every detector here starts log-only, and its false-alarm count on real traffic is a gate before it can trigger a response.
- **A compromised device can still send a correct heartbeat.** The heartbeat proves the key is present, not that the host is clean.
- **Parameters are proposals.** Bin sizes, windows, the 30-day integration span and the jitter range are starting points to tune against your own traffic.
