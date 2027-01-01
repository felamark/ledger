# Felamark: public forecast ledger

This repository is the public record of the probability forecasts published by
Felamark. Every forecast is committed here by hash on the day it is made, so that
it cannot be changed, dropped or back-dated quietly later. A forecast committed after its
question had resolved stays here like any other and is never scored.

It is a record for checking past forecasts. It contains no advice and no venue price.

## What the ledger proves, and what it does not

Any copy of `HEAD.json` pins every earlier manifest and every record. The ledger does
not by itself prove the time of a day: that rests on the external anchor of the manifest
and on HEAD having been public at the time (the Git host's history, web archives). It does not prove that the estimate was made
without seeing the price; that rests on the published pipeline.

In practice:

* If you keep a copy of `HEAD.json`,
  you can later check that nothing committed before that copy was altered, or removed
  without an entry in the public list of withdrawn records.
* A day whose manifest has no external time proof beside it carries a date that is the
  operator's statement only. `verify.py` lists those days. It counts only a complete
  OpenTimestamps proof (`manifest.json.ots`) over the SHA-256 of the manifest beside it,
  with at least one attestation; a proof of any other kind is listed as not checked.
  `verify.py` reads the structure of the proof but cannot check its attestations
  without the Bitcoin chain: it reports each proof as present, not verified, lists the
  days whose proof holds only a calendar server's promise so far, and prints the
  `ots verify` command that confirms the date (see below).
* A day without a manifest is a day on which nothing was committed. Such a gap is never
  filled later. `verify.py` lists the gaps.

## How it works

There are two ledgers:

* `M` holds forecasts on questions listed by a prediction venue. The published number is
  a fixed blend of our own estimate and the venue's price at that moment. The record holds
  our own estimate; the price and the blend stand in a file of their own beside it.
* `Q` holds forecasts on our own questions, each registered in `questions/` with its
  exact criteria and a naive base rate before its first forecast. A registration states
  who asked the question: the editor (`fd-question/1`, selection rule `q-v1`), or a
  subscriber whose question the editor accepted (`fd-question/2` with `origin: request`
  and selection rule `q-user-v1`). The questions subscribers asked are scored in a slice
  of their own (`rule:q-user-v1`), never in slice `all`. Before it closes, such a question
  ends only by the editor's exit: a `VOID` whose source states the reason in plain words.

Once per UTC day each ledger commits one manifest (`manifest.json`). It contains:

* `entries`: one line per forecast record of the day, with the question id, the leaf
  hash of the record, its reveal rule and the scheduled end of the question (fixed when
  the question first enters the ledger; it never changes afterwards);
* `root`: the Merkle root over the leaf hashes (RFC 6962 hashing), which fixes all
  records of the day at once;
* `missing`: the questions of the ledger without a record that day. In ledger `M` that
  includes a question whose scheduled end has come and whose resolution is not in the
  chain yet: it gets no new record in that time. A question listed in one manifest stays
  listed in the next (with a record, or in `missing`) until its resolution is in the
  chain; in ledger `Q` it may also leave once it has closed, if a committed record of it
  names its registration;
* `resolutions`: the outcomes that enter the chain with this manifest. A resolution in
  the chain is never edited; a later entry with `correction: true` replaces it in the open;
* `protocol_sha256`: the rules in force (`protocol/<sha256>.json`): selection rule, blend
  weight, the weekly set of freely revealed questions (`free_per_week`, at most so many a
  week, and `free_set_rotation`, the number of volume-rank groups the set rotates through),
  time limits, scoring method, the models that read the web and make the estimate
  (`research_model`, `elicit_model`), and the versions of the check on the reader's notes
  (`notes_check`) and of what the forecaster learns of earlier questions of the same series
  (`earlier_questions`: their titles, stated ends and days of decision). A name that a
  protocol of the first days lacks was added later: there was no such part before;
* `prev_manifest_sha256`: the hash of the previous manifest of the same ledger. This
  chain is what makes `HEAD.json` pin the whole history;
* `committed_at`: the time of the commit.

A record is published according to its reveal rule. `immediate` records are public from
their day: every record of ledger `Q`, and in ledger `M` the records of a set of
questions fixed at the start of each ISO week. That set is exactly the questions that
the week's first manifest of ledger `M` reveals immediately; it neither gains nor loses
a member until the next week. All other records of ledger `M` are `on_resolution`: only
their leaf hash is public until the question is resolved, then every record of the
question is published and can be compared with its hash. A resolved question gets no
new record and is not listed again.

Question ids in ledger `M` are random labels (`fd:` and 16 hex characters). They are not
derived from any venue identifier.

## Files

```
HEAD.json                                         latest manifest of each ledger: day, manifest_sha256, root
protocol/<sha256>.json                            the rules; the file name is the hash of the file
questions/<sha256>.json                           registration of an own question; the name is its hash
<ledger>/<YYYY>/<YYYY-MM-DD>/manifest.json        the commitment of one ledger and day
<ledger>/<YYYY>/<YYYY-MM-DD>/manifest.json.<kind> external time proof of that manifest (ots = OpenTimestamps)
Q/<YYYY>/<YYYY-MM-DD>/records/<leaf_hash>.json    the records of ledger Q
withdrawn/M.json                                  record files of ledger M that were taken down: leaf hash, reason, time
resolutions/<ledger>.json                         index of the resolutions, rebuilt from the manifests
scores/<YYYY-MM-DD>.json                          score reports computed from the public data
verify.py                                         the verifier
```

Besides these files the repository holds only its Git directory `.git` and a plain file
`.gitignore`.

Records of ledger `M` follow the questions of a venue, so they are not part of this
repository, and neither is a venue price.
No file of it holds a field `quote`, `bid_bp`, `ask_bp`, `mid_bp`, `last_bp`,
`p_blend_bp`, `gap_bp`, `edge_bp`, `edge_lo_bp`, `edge_hi_bp` or `cost_bp` with a value:
`verify.py` searches the bytes of every file, and in a JSON file also every key and
string after decoding, so a name written with escape sequences or a record quoted inside
a string is found too. A price written under some other name, or in prose, is beyond
what a script can recognise.
The site serves each published record as `ledger/records/M/<YYYY-MM-DD>/<leaf_hash>.json`.
A record file of ledger `M` can be taken down on request; its leaf hash stays in the
manifest and the withdrawal is listed in `withdrawn/M.json` with the reason.

A record of ledger `M` holds no venue price. It names, in `price_sha256`, the SHA-256 of its
price part: the file `<leaf_hash>.price.json` beside it, with the price the venue showed
(`quote`), the published blend (`p_blend_bp`) and a secret number of its own (`nonce`), without
which the price could be found from the hash by trying the few possible ones. So the price can
be left out or taken down, and the record can still be checked. The record says one thing about
the price: `price_extreme` is true when the price lay outside the range that the protocol
scores (`extreme_lo_bp` to `extreme_hi_bp`), and such a record is published but not scored. Without
the price file that statement cannot be checked from outside.

All JSON files except the score reports are canonical: UTF-8, keys sorted, no white
space, integers only (probabilities and prices are basis points, 10000 = 100%), no
trailing newline. The hash of a manifest, protocol, question or price file is the SHA-256 of
its bytes. The leaf hash of a record is the SHA-256 of one zero byte followed by the
bytes of the record file, and it is also the name of that file.

`resolutions/<ledger>.json` maps a question id to the list of its resolutions in chain
order, each with the day of the manifest that carries it; the last one is in force.

## How the scores are computed

`scores/<YYYY-MM-DD>.json` is the score report of that day (`as_of_day`, computed at
`generated_at`), method `score-v4` (`method_version`). It follows from the manifests and the
published records up to that day by the rules below, so that anyone can compute it again.
`params` repeats the scoring numbers of the protocol in force, `head` names the last manifest
used of each ledger, `slices` holds the figures of each group of questions and `coverage` those
of the days. Probabilities in the records are basis points; in the scores a probability is that
number divided by 10000. The outcome is 1 for Yes, 0 for No and 0.5 for a 50-50 resolution
(`outcome_bp` divided by 10000).

**Questions.** The last resolution of a question in the chain is the one in force; `n_corrected`
questions have another outcome in force than the one the chain gave first. Every question with an
entry in a manifest up to the day of the report is in exactly one of these groups, tested in
this order, and `n_entered` is their sum:

* `n_withdrawn`: one of its record files was withdrawn. It is not scored, whatever its outcome.
  `n_withdrawn_resolved` of these were withdrawn after their outcome;
* `n_void`: the resolution in force is `VOID`;
* `n_resolved_not_due`: resolved, and its scheduled end is after the day of the report. It is
  scored once that day has come, because questions that resolve early tend to resolve one way;
* resolved, and its scheduled end has come: `n_questions` of these have a record that counts
  and holds an estimate, `n_scored_no_estimate` have only records that count without an
  estimate, `n_scored_no_record` have no record that counts;
* `n_due_unresolved`: no resolution, and its scheduled end is before the day of the report;
* `n_open`: all others.

`n_clusters` and `n_weeks` are the distinct events (`event_id`) and the distinct ISO weeks of
the scheduled ends among the `n_questions`.

**Records.** A record of a question that is resolved and due counts when its manifest was
committed before `resolved_at` and, in ledger `M`, before 00:00 UTC of its scheduled end, and
when, in ledger `M`, the price lies from `extreme_lo_bp` to `extreme_hi_bp`, both limits
included (`price_extreme` in the record is false). The price is `mid_bp` of the price file, the
middle between the best bid and the best ask, whatever the distance between them. `n_records`
is the number of records that count, `n_late_records` that of the records committed too late,
`n_excluded_extreme` that of the others outside the range. Of the records that count,
`n_abstain` have no estimate, `n_records_fresh` come from a new research round (`fresh`; some
of them without an estimate) and `n_leak_records` are flagged as exposed (`leak_flag`): the text that
the model worked from held, or may have held, a market price, betting odds or somebody's probability of the
outcome. Records whose `prompt_version` is `fd-prompts-4` or `fd-event-prompts-4` state their estimate beside this
flag; a later record gives no estimate then, and `leak` as the reason.
`n_records_independent` have an estimate, are fresh and not flagged; they belong to
`n_questions_independent` questions in `n_clusters_independent` events. Every record weighs the
same; there are no means per question.

**Measures.** By the published number these rules mean the blend in ledger `M` and the estimate
in ledger `Q`; in a record without an estimate it is the reference. The reference is the price
in ledger `M` and the base rate in ledger `Q`.

* `brier_published`, `brier_reference`: the mean of (number - outcome) squared, over the records
  that count, for the published number and for the reference;
* `brier_own`, `brier_reference_own`: the same over the records that count and have an estimate,
  new or carried forward, flagged as exposed or not, for our own estimate as the record states it
  (`p_ind_bp`, not held within the limits that the blend uses) and for the reference;
* `brier_independent`, `brier_reference_independent`: the same two over the independent records;
* `bss_published`, `bss_own`, `bss_independent`: 1 minus the sum of the squared errors of the
  published number (of our own estimate, of the independent one) divided by that of the reference
  over the same records;
* `alpha_independent`, ledger `M`: with d = estimate - price, the sum of d times (outcome - price)
  divided by the sum of d squared, over the independent records. This is a regression without
  a constant term;
* `interval_coverage`: of the fresh estimates of a question that is resolved and due, those that
  are followed by another fresh estimate of the same question; the share of them whose next one
  lies inside `interval80_bp`, limits included. All fresh estimates enter, also those whose
  record does not count; records without an estimate are passed over;
* `calibration_published`, `calibration_own`, `calibration_independent`: ten bins, of the published
  number over the records that count, of our own estimate over those of them that have one, and of
  our own estimate over the independent ones. Bin i, from `lo_bp` to
  `hi_bp`, holds the records with min(9, bp // 1000) = i, so that it includes its lower edge and
  100% falls into the last one. `n` records of `n_questions` questions are in it;
  `mean_forecast` is the mean probability and `observed` the mean outcome of these records.

The three skills, `alpha_independent` and `interval_coverage` are objects with the figure in `value`
and its interval in `lo` and `hi`; a figure without a record behind it is empty (`null`).

**Groups.** Each figure belongs to a `ledger` and a `slice`. Each ledger has the slice `all`
and one slice `category:<name>` per category; the category and the event of a question are
those of its first published record. In ledger `Q` these hold the questions of rule `q-v1`, and
the questions subscribers asked have the slice `rule:q-user-v1`. A question without any
published record counts in `all` only.

**Intervals.** `lo` and `hi` of a measure come from a bootstrap over groups of questions, done
twice: with the events as groups (`event_id`) and with the ISO weeks of the scheduled ends,
written `2027-W03` (`iso_week`). The lower `lo` and the higher `hi` of the two are reported;
with fewer than two events or two weeks there is no interval, and with few of them it is too
narrow. In Python 3, for one measure and one way of grouping:

* sum the numerator and the denominator terms of the measure per group (`math.fsum`), and put the
  n groups in the code-point order of their names. The terms of a skill are the two squared
  errors, those of `interval_coverage` are 1 or 0 and 1;
* `label = f"{seed}|{ledger}|{slice}|{measure}|{grouping}"`, for example
  `20261207|Q|all|bss_published|event_id`, and
  `rng = random.Random(int.from_bytes(hashlib.sha256(label.encode()).digest()[:8], "big"))`;
* `bootstrap_iterations` times: draw `[rng.randrange(n) for _ in range(n)]`, add up the terms of
  the groups drawn (`math.fsum`) and compute the measure. A draw with a zero denominator is
  left out; with more than 1% of such draws there is no interval;
* sort the B values as `v`; with a = 1 - level, `lo` is `v[floor(B * a / 2)]` and `hi` is
  `v[ceil(B * (1 - a / 2)) - 1]`, both computed in whole numbers.

**Empty and early values.** In ledger `M` the figures computed from a price are empty in these
files: `brier_published`, `brier_reference`, `brier_reference_own`, `brier_reference_independent`,
`bss_published`, `bss_own`, `bss_independent`, `alpha_independent` and `calibration_published`.
From sums over several groups or days the price of a single record could be worked out. All other
values are filled from the first scored question on, so that they can be checked. `display_allowed`
says whether a slice has reached `min_n_display` questions in `min_clusters_display` events, and
`display_independent_allowed` whether the questions of its independent records have; below that a
value says nothing yet about the forecasts, and the site does not show it.

**Claims.** Ledger `M`, slice `all`: `claim_look` is the largest number of `claim_looks` that
`n_questions` has reached. Its first questions are taken in the order of the later of the
scheduled end and the day of the first manifest that resolved them, then of the id. With at
least `min_clusters_claim` events among them, `adds_information_allowed` is true when the lower
limit of their `alpha_independent` is above zero, and `beats_market_allowed` when that of their
`bss_independent` is. These two intervals use the level `claim_ci_level_bp` and the labels of
the slice `all`; all others use the level `ci_level_bp`.

**Coverage.** `committed_days` of the `calendar_days` since `first_day`, the day of the first
manifest, have a manifest; `gap_days` are the others. `rostered_question_days` counts the
entries and the missing questions of all manifests, `committed_question_days` the entries.

The site rounds half to even: 12.25% is shown as 12.2%.

## How to verify

You need Python 3.11 or later and nothing else. From a copy of this repository:

```
python verify.py .
```

To check the records of ledger `M` as well, download them into a directory arranged as
`<dir>/M/<YYYY-MM-DD>/<leaf_hash>.json`, with the price files beside them as
`<leaf_hash>.price.json` where the site offers them, and run:

```
python verify.py . --records <dir>
```

The exit status is 0 only when no error was found. The script reads `verify.py`'s own
copy of every rule; it imports nothing outside the standard library, writes nothing and
connects to nothing. Read it before you rely on it: it is one file.

It checks, for each ledger:

* that the tree contains only the files listed above, no record of ledger `M`, and no
  venue price in any file (this README and `verify.py` included);
* that each score report has the fields of a score report, the day of its file name, and
  no ledger record inside (the script does not compute its numbers; "How the scores are
  computed" gives the rules for that);
* every manifest: canonical form, exact fields, sorted and unique entries, the Merkle
  root, the commit time, the hash chain from the first day to `HEAD.json`, and the
  protocol file it names; and that the scheduled end of a question is the same in every
  manifest that lists it;
* that no question disappears between two manifests without a resolution in the chain
  (in ledger `Q`, a question may also leave once it has closed, by the closing time of
  the registration that a committed record of it names; it is then reported as closed,
  awaiting resolution), and that no question is listed in or after the manifest that
  chains its resolution;
* every resolution, that none is dated after the commit that chains it, that a question
  a subscriber asked is resolved before its close only by the editor's exit (`VOID`, with
  an editor's note), and that `resolutions/<ledger>.json` equals the index rebuilt from
  the manifests;
* every question registration: `fd-question/1`, or `fd-question/2` with an origin and the
  selection rule of that origin, and no venue identifier in any field (an internal venue
  id, a condition id, a token id, or in its wording a lower-case token of four or more
  hyphen-joined parts, the shape of a venue's page name);
* every record file: that it hashes to its leaf, that its content agrees with the manifest
  entry and the protocol, and for ledger `Q` with the registered question (text, base
  rate, cluster, category, resolution date and selection rule, which the protocol in force
  must register);
* every price file of ledger `M` that is there: that it is the one its record names, that the
  price is a possible one and was taken in time, that the blend follows the rule of the
  protocol, and that `price_extreme` in the record is right. For a record without its price file
  none of this can be checked: such records are counted and reported as not checked in this
  point, and named when other price files are there;
* the reveal rules: every record that must be public is there, no record is public
  early, and the weekly set of freely revealed questions is the one fixed by the week's
  first manifest, no larger than the protocol allows, under the same free-set numbers in
  every manifest of the week (which markets the rotation picks follows the trading volumes,
  which the tree does not hold);
* the structure of every OpenTimestamps proof: one over other bytes than the manifest
  beside it, an incomplete one, or one with trailing or unknown content is an error.
  The attestations inside a proof are not checked by this script.

It also reports, without failing: days without a manifest, days without an external
time proof, days whose proof has no Bitcoin attestation yet, the command to confirm each
kind of time proof, protocol changes with their first day, the number of withdrawn records,
corrections of resolutions, and for each own question the time between its first
forecast and its close.

## Checking a time proof

A file `manifest.json.ots` is an OpenTimestamps proof over the bytes of the manifest
beside it. Check it with the OpenTimestamps client:

```
ots verify <ledger>/<YYYY>/<YYYY-MM-DD>/manifest.json.ots
```

A fresh proof is pending until the calendar servers have written their commitment into
the Bitcoin chain, usually within a few hours. Until `ots verify` confirms a proof, treat
the date of its day as unverified.

## Checking one record by hand

```
python -c "import hashlib,sys; print(hashlib.sha256(b'\x00' + open(sys.argv[1],'rb').read()).hexdigest())" <record file>
```

The output must equal the file name and the `leaf_hash` of the question's entry in the
manifest of that day.
