# Normalization conformance data

`NormalizationTest.txt` is the Unicode Character Database's own conformance file for **Unicode
18.0.0**, the version the pinned `unicode-normalization` (**0.1.26**, `src/tables.rs`,
`UNICODE_VERSION`) normalizes by, copied unchanged from unicodetools
`unicodetools/data/ucd/18.0.0/NormalizationTest.txt` (revision `725fb605`). Its license, the Unicode
License V3 of that repository, is `LICENSE-UNICODE`. `tests/normalization.rs` compiles it in and
parses it itself (part headers, comments, rows of five columns, anything else refused naming its
line), so the suite runs under Miri's isolation and holds the data once; no row count is written
anywhere. The file's header names its version, which must equal `dcbor::UNICODE_VERSION`: data of
another version is refused before any row is read, and planted controls rewrite the header to each
neighbouring version, derived from the pin, and remove it.

The package's other Unicode data, `data/unicode/18.0.0/DerivedAge.txt` (license
`data/unicode/LICENSE-UNICODE`), is what `build.rs` generates the stabilized-text table from
(`src/stabilized_text.rs`); its version is checked against the same constant at compile time.

dCBOR requires NFC alone, so the file's NFC invariants are the ones checked, in both directions, for
every column of every row:

- NFC(c1) = NFC(c2) = NFC(c3) = c2
- NFC(c4) = NFC(c5) = c4

Normalizing: the bounded encoder reaches the expected string the file supplies, never one computed
by the normalization implementation, and the symbolic encoding equals the bounded bytes. Validating:
each column's own, unnormalized wire is accepted by the decoder exactly when the file states it is
its own NFC, and refused as `NonCanonicalString` otherwise; both outcomes must occur. The file's
second invariant is checked too: every code point assigned in the pinned version
(`dcbor::is_assigned`, the table `build.rs` generates from `DerivedAge.txt`) that Part 1 does not
list is its own NFC, encoded and decoded unchanged, which ties the two data files together. Long-run
and Hangul fixtures supplement the conformance data. When upgrading Unicode data, move the
dependency pin, both data files (`data/unicode/<version>/DerivedAge.txt` and
`NormalizationTest.txt`) and their provenance together, and review the bounded normalization
algorithm against the new dependency: the build and this suite refuse data whose version differs
from the pin's.

## dCBOR conformance vectors

`dcbor-appendix-a.md` is Appendix A, "dCBOR Numeric Test Vectors", of
**draft-mcnally-deterministic-cbor-18**, the revision this crate implements
(`dcbor::DCBOR_DRAFT_REVISION`): lines 324-390 of `draft-mcnally-deterministic-cbor.md` in the
draft's own repository, `BlockchainCommons/WIPs-IETF-draft-deterministic-cbor`, revision `ec77ab6`
(2026-08-10, the draft's date), copied unchanged, with one first line added naming the revision, the
repository, the commit and the lines. The repository's `LICENSE.md` refers to its contribution
guidelines, which place the material in the public domain and make it a Contribution to the IETF
Standards Process under BCP 78, BCP 79 and the IETF Trust Legal Provisions; both are copied
unchanged beside the data, as `LICENSE-DCBOR-DRAFT.md` and `CONTRIBUTING-DCBOR-DRAFT.md`.

`tests/appendix_a.rs` compiles the file in and parses its two tables itself (each table's rows from
its separator line to the next blank line, the value's first token and the encoding's hex, anything
else refused naming its line), so it runs in every gate domain and under Miri's isolation; no row
count is written anywhere. The first line must name `DCBOR_DRAFT_REVISION`: data of another revision
is refused before any row is read, naming both, and planted controls rewrite it to the neighbouring
revisions and remove it. Every valid row is encoded by the symbolic and the bounded encoder and
decoded by both decoders, in both directions; every invalid row is refused by both decoders with the
error its reason names. The revision is part of every evidence gate's identity (`gate dcbor-draft`,
`tests/gate-common.sh` `source_identity`): moving to another revision means replacing this file, its
first line and the constant together, a deliberate change.

`gate evidence` checks each normative test target (`tests/gate/src/rows.rs`, `NORMATIVE`,
`normative_faults`) by parsing its source: a top-level `const` or `static`, under no `cfg` or
`cfg_attr`, in a file under none, compiles in exactly its data file through `include_str!`, and is
read by a path outside any code a `cfg` or `cfg_attr` carries. The guarantee is syntactic: not name
resolution, and not proof that the test executes the vectors, which remains the test's own
obligation, reviewed by reading its source.

## Recorded bounded-work evidence

Admission traces and tightness ratios begin with a tab-separated `#\tconfiguration\t<identity>`
header. The development shells export `DCBOR_CONFIGURATION` with the toolchain, target,
standard-library source, hashbrown fork revision, rust-overlay revision, and nixpkgs revision.
Recording without that identity fails.

Admission-trace rows contain seven tab-separated columns: case name, feature gate, declared outcome,
evidence class, and the run's three columns (`tests/refinement`, `text.rs`, the rows' one format).
The first is the recording session's whole stream (`Session::finish`), every observation in the
session's one order as its publishing family, its performer and its event, each identity as
`FAMILY.SEQUENCE`; the second the driver's marks at session boundaries (`Session::boundary`):
`@B checkpoint`, every declared owner's held obligations (kind, remaining work, identity,
acquisition) and permits by identity, `@B cleaning` and its cause, `@B published` and the output's
permits; the third the run's end. Identities are numbered canonically over the whole run, so a row
renders one way. Every run is checked by the refinement machine before it is recorded and when it is
read, by the recorder and by `gate refine` and `gate evidence`: admission correspondence per
performer; each held obligation, acquisition, owner and permit by identity, its family the
publishing one; each settlement of the named obligation in its own kind, acquisition and origin
family; each permit granted, given its observed physical outcome, split, merged and released exactly
once; each checkpoint's custody equal to the state the observations before its boundary reach; the
cleanup cause and publication derived from the stream; and quiescence at the end. A boundary is a
position in the whole session's stream, never a policy's call count. The machine is a refusal check
only: a run it refuses is never recorded and a record holding one is a fault, but acceptance
upgrades nothing. The class is `observed` for every row (`dcbor_refinement::evidence`), and a row
claiming another is refused, until every correspondence obligation of the refinement register and
each rule's planted divergence are verified. Every recorded test's whole stream, trace or not, is
checked by the same transitions (`dcbor_refinement::settled`, through `tests/support/lifecycle.rs`
`recorded_run`). Tightness rows contain bound, measured use, ceiling, evidence class, checked
outcome, requirement, and case/dimension name. The class is the ceiling's (`exact` derived, every
other ceiling observed; `dcbor_record::Evidence`), and a row claiming another is refused. The
requirement is the case's eligibility, separate from the representation projection the file suffix
names: `-` for a case every build executes, or the one capability the case needs
(`dcbor_record::capabilities`, the one definition of `derive` and `hashbrown`, shared with the
admission-trace feature column). A build checks every row whose requirement it satisfies and ignores
the rest; a missing eligible row, a changed requirement, an unknown one, and a measurement taken
without its capability are refused; recording requires every capability. Outcomes distinguish
publication, invalid input, and cancellation; analytical tightness calculations use `exact`. A
defect cannot be recorded or accepted by the ratchet, even when its numeric result matches an
existing record. Diagnostics name cases rather than their indices.

Both recorders write a uniquely named temporary file beside the destination, then rename the
completed file over it. An outcome failure occurs before any publication. Planted-defect tests
exercise that boundary and require the previous evidence to remain intact.

Stock and custom-standard-library records are separate, as are builds with and without `num-bigint`:
the suffixes are empty, `.num-bigint`, `.custom-std`, and `.custom-std.num-bigint`. Records in the
older format are not upgraded by inference. They require an explicitly authorized recording after
the oracle and the corresponding mechanism have passed verification.

Verification and recording proceed at each mechanism boundary. Each new record's delta is attributed
to that mechanism. Unsafe changes additionally require strict-provenance Miri under both aliasing
models at that boundary; a later combined run does not replace that evidence.

### Complete variant inventory

In the active fork-enabled development shell, run `bash tests/record-evidence.sh check` to check all
four variants of every trace and tightness family. The check reports every missing, empty, legacy,
or stale-configuration file. Its explicit family inventory prevents a missing family from
disappearing from coverage through file discovery.

`bash tests/record-evidence.sh record` runs the library's correctness and attribution tests and the
admission-trace recorder for all four feature projections, then checks completeness. It stops on a
failed test. Each Rust recorder retains its outcome checks and atomic publication. Recording does
not fabricate missing variants by copying another configuration's results. Use the development shell
whose identity should appear in the records; the script uses that shell directly and does not
install or switch tools.

Review deltas against their mechanisms: FF-17 moves release charges to acquisition; staged arenas
add metadata acquisition and release; merge scratch grows geometrically across retained runs.
Observation-only changes and one-pass refusal must leave successful admission traces unchanged.

### Recording budgets

A recording budget is the observation storage a fixture whose recording outgrows the default
capacity (`support::CAPACITY`) was measured to need: the session preallocated before the fixture
runs, never an expected accounting total. No test states one; each is a row of its family's record.

`bash tests/record-evidence.sh record-budgets` records every budget record of the run's layer
(`DCBOR_RIGOR`, `fast` unless set), then checks each with recording disabled, and reports how many
of the inventory it recorded; the exhaustive layer's records are recorded by a run with
`DCBOR_RIGOR=exhaustive` where that layer's execution is authorized, and the inventory is held only
by both runs together. `gate budgets` names every record to hold, one line each: its file name, its
projection's features, its test target and exact test, and its rigor layer and witness size. That
list is `dcbor_record::budgets::inventory`: every family of `budgets/families.rs` in every variant
it is compiled in (`dcbor_record::VARIANTS`; a family of the forked collections in the custom-std
variants alone), at both layers and both witness sizes. The support crate's build compiles the same
list in (`tests/support/build.rs`) and `gate evidence` requires each record current.

Each `budgets/{family}{variant}.{rigor}.{witness}.txt` holds the configuration line, then one
tab-separated row per fixture: its identity, the events and the permit records its finished
recording held. Every selection has its own record, the fixtures that selection runs, so a fast or
minimal run is never sized by another selection's fixtures. A reader refuses a record with no
configuration line, a malformed or impossible count (no event, more permit records than events), a
fixture twice, and a family missing a fixture or holding one it does not declare.

`support::budgets::Budgets` is a family's one source of capacity. Each fixture runs through it
(`Budgets::run`, `Budgets::construction`, or `Budgets::encode_checked`), measured from the evidence
its recording finished with; a fixture undeclared, measured twice, or begun before the last finished
is refused; `Budgets::finish` requires every declared fixture measured, and a family dropped
unfinished is refused. `DCBOR_RECORD_BUDGETS` names the one record a run records: under it every
fixture runs at the fixed bootstrap capacity, never grown or retried, and the finished family is
published whole, a family incomplete or failed leaving the previous record intact; any other family
it reaches refuses to run. Every finished family reports `budget finalized: <record>`, and the
recorder requires exactly one per run. Publication across families is not a transaction.

The capacity of a recorded fixture is its counts each padded by a quarter and rounded up to a power
of two, never below the default (`support::measured`, private to the support crate, so no
integration test can size a recording by hand); an overflowing count is refused. Apart from a
budget, a recording is never enlarged: a pipeline schedule states no capacity, and the one public
sizing, `support::recorded_run_short`, only shrinks the default, to witness a recording's
exhaustion. A session's permit records and event slots are one zeroed allocation each
(`policy/record.rs`, `zeroed`): every field is a `core` `AtomicU64` of 0 and a void record's state
is 0, so no element is built one by one, natively and under Miri. A model checker's build (`loom`,
`shuttle`), whose atomics carry state of their own, constructs each element. The default is defined
once, by the library (`Capacity::DEFAULT`), and `support::CAPACITY` names it: the library's own unit
tests, which cannot reach the support crate, record into the same default. A capacity is stated only
by the budget authority (`measured`, `MEASURING`) or where the size is what its test checks (a
boundary bounded by its slot count, an exhaustion at a stated size, a short recording's refusal, the
concurrency models' derived capacity);
`every_recording_records_into_the_default_unless_its_size_is_tested`
(`tests/lifecycle_authority.rs`, `SIZED`) inventories explicit capacity expressions in the library,
its tests and fuzz targets, including `Self` in capacity implementations and nested macro bodies.
The census is syntactic, not Rust name resolution or macro expansion; its regression witness checks
qualified literals, `Self`, macro repetitions and generated implementations, while excluding strings
and unrelated `Self` expressions. Duplicate entries in the sizing authority are refused. A record
absent from the build is compiled in as absent, which only its own recording run accepts: the first
recording needs no placeholder file. Cost qualification clears the recording flag, and the launcher
sets it for one record at a time.

Driver selection and observation extraction are private to the budget authority. Fixtures supply
inputs and semantic inspections; they cannot supply a replacement observation stream to the
recorder.

Custody checkpoints use a lossless edit history (`tests/refinement/src/history.rs`): the latest
snapshot and positional replacements of each changed owner's bindings, obligations and permits.
Unchanged reports retain only their boundary and ordinal. Replay reconstructs one snapshot at a time
and runs the same refinement machine as ordinary trace records; every checkpoint remains checked,
including repeated boundaries. Positional edits preserve traversal order, duplicates and malformed
reports, so compression cannot normalize away a divergence. Evidence inspections iterate the same
history; trace serialization explicitly materializes it. The support crate's
`checkpoint_history_retains_edits_instead_of_repeated_custody` measures live allocations and
requires the former full-snapshot storage to exceed the bound that compressed history satisfies;
dropping either representation must release all measured bytes.

Every recorded run's finalization (`tests/support/lifecycle.rs`, `finalize`) also holds its
checkpoints' storage to their changes (`History::storage`): the bytes the history retains, read from
its allocations' capacities (`History::retained_bytes`), must be within the latest custody, the
deltas' own vector at its growth bound, and an allowance `History::push` accumulates group by group
from each checkpoint and the one before it, independently of the deltas stored: a changed group its
edit record and its whole new report, an appended group its group and its report, an unchanged group
nothing. A run whose checkpoints retain more fails at its finalization
(`the run's checkpoint storage exceeds its edits`), so the bound holds in every workload that takes
checkpoints, the B-tree occupancy round trips and constructions (`tests/owned_btree.rs`) among them,
never in a chosen few. `checkpoint_storage_is_its_edits_on_changing_custody` attributes those bytes
by the allocator: four owners' groups changed by the refinement crate's fixed edit sequence
(obligation work changed, settled away and newly admitted, permits rotated and reversed, groups
swapped), at a size whose allocations the heap observer holds whole, observed only across the
pushes; their live bytes must equal `History::retained_bytes`, every checkpoint must reconstruct
exactly, the storage must be within the changes, and dropping the history must release every byte.

Every turn of a recorded driver collects the whole custody it holds and every checkpoint is replayed
through the machine, so a run's cost grows with its turns times its live custody. The replay reads
each checkpoint's boundary from its delta and lends each reconstructed checkpoint to the machine
(`machine::Checkpoints`, `history.rs` `Replay`), never a copy per checkpoint. The machine indexes
what it holds live (unended acquisitions, obligations still holding work, by identity and by
acquisition, and live permits), so a checkpoint, an acquisition's end and quiescence read the
custody held there, not every identity the session ever minted; the first divergence each rule names
is unchanged (`tests/refinement/src/tests.rs`). The refinement and support crates build optimized in
the dev profile (`Cargo.toml`, `[profile.dev.package.*]`, only `opt-level`), debug assertions and
overflow checks kept; the library under test keeps its own profile. Each recorded run reports where
its time went (`support::Phases`: the body and within it each custody collection and checkpoint
stored, the finalization and within it the correspondence, the session's finish, the refinement
replay and the storage bound, and the evidence inspections), timed to a stage's unwind and printed
on standard error by a run that fails; the B-tree families print them per fixture. They are
wall-clock diagnostics: no record, receipt or decision reads them. Measured at exhaustive rigor and
minimal witnesses on the uncommitted tree, the 143-entry occupancy round trip (31,007 turns) took
129.6 s in the debug build, 93.6 s of it in replay and 32.1 s in collection, and 11.8 s with both
crates optimized (replay 4.6 s, collection 6.0 s).

### Matrix cost evidence

The same recording command also records matrix costs for both rigor layers and all four feature
projections. Set `DCBOR_COST_REASON` to the mechanism explaining the change. `TMPDIR` is required:
the recorder's staging directory.

```sh
DCBOR_COST_REASON='Describe the verified mechanism here' bash tests/record-evidence.sh record
bash tests/record-evidence.sh check-costs
```

`record-costs` records costs alone after trace and tightness records are qualified. `check-costs`
runs the same matrix targets with the same features in both layers. Every matrix's stage selection
and available schedule count are compared exactly. Pipeline records additionally measure attempts,
physical requests, boundaries, certified classes and unclassified boundaries. Changes in either
direction fail: a decrease may mean missing coverage. Wall-clock time is reported but is never a
ratcheted quantity.

Cost records and inventories live in `costs/` in the working tree and are not tracked: `.gitignore`
excludes the directory. Each record is bound to one exact development-shell configuration and a
configuration change replaces the whole set, so the ratchet is local evidence for the shell that
recorded it. `check-costs` therefore requires a prior `record-costs` in the same configuration; in a
fresh clone, or under another configuration, there is no inventory to compare against and the check
fails.

Records carry the full configuration, feature projection, rigor, test executable, semantic matrix
name and mechanism reason. Filenames use a bounded digest; equality and collision checks use the
full identity, never the digest. Matrices write atomic staged records only when they finish without
an oracle panic. The recorder keeps those records in its staging directory under `TMPDIR` until the
eight feature/rigor test commands and cross-leg identity checks pass, then publishes records and
finally the complete per-variant inventories. A failed validation leg leaves existing cost records
and inventories intact. Individual files are replaced atomically; publication of the entire set is
not one atomic transaction.

An interrupted recording resumes from its staging directory:

```sh
DCBOR_COST_REASON='Describe the verified mechanism here' bash tests/record-evidence.sh record-costs "$TMPDIR/dcbor-costs.XXXXXX"
```

A leg is reused only when it completed: its retained log, raw inventory and completed inventory must
agree, and its staged records must exist with the active configuration header and no identity
collision. Any other leg runs again from its beginning. Resumption is per feature/rigor leg, not per
test, and does not compare source contents: reuse is valid only when the change since the reused
legs cannot alter their schedules or measurements.

Checking compares the inventories too, so removing a matrix cannot silently remove its cost check.
It also rejects digest-named records belonging to the active configuration that no current inventory
references. A complete recording removes those orphan records after publication. Records with
another configuration header or an unrecognized header are preserved; this run cannot qualify or
prune them. Captured logs remain in the staging directory.

The recorder is the gate tool's (`tests/gate`, `costs`; the script launches `gate costs`). Its tests
(`cargo test -p dcbor-gate costs::`) exercise publication, failed-leg preservation, identity
collisions, orphan detection/removal, preservation of foreign and unrecognized records, read-only
checking of missing records, isolation from inherited trace and tightness recording flags and
minimal witnesses, and resumption (reuse of a completed leg, and rejection of a changed
configuration, a missing staged record, or a log/inventory mismatch) with a fake leg runner in a
temporary tree. These controls validate recorder behavior, not the measured matrix costs; real
eight-leg recording and checking remain separate qualification.

## Model bounds

`model-bounds.txt` is a record of every model a checker build runs (`src/sync/models.rs`, and the
baselines' entry point in `tests/resumable/native_traces.rs`): its least bound (loom's branch
capacity, shuttle's step bound), its least stack in bytes where it runs on a sized one, and the
schedules shuttle's exhaustive search explores. After its configuration line it tags the build
profile and the page size its stacks are multiples of. Its rows are defined once
(`tests/model-bounds`), read by the model runner (`tests/support/model.rs`) and derived, written and
verified by the gate (`tests/gate`). `bash tests/concurrency-models.sh derive` searches each value
upward across processes and rewrites the record: a change states its cause, the protocol or the
toolchain that moved a count. `bash tests/concurrency-models.sh gate` runs each model at its
recorded values, one under each, and the planted controls, on copies of a clean commit.

## Proof loop bounds

`proofs/loop-bounds.json` is the one declaration of loop bounds for the Kani proof harnesses, each
loop by the function holding it, its source file, the number of loops that function holds, the
loop's number, the bound, and the reason the bound holds. Each bound is declared once, at the scope
its reason belongs to: `loops`, bounds that are properties of the code (a pass over a fixed table),
applied in every harness whose binary holds the function; `harnesses`, bounds that rest on one
harness's domain. It is read from the tree being verified (`tests/gate/src/proofs.rs`, `POLICY`), a
control's copy included, so a planted change to a bound reaches that control's run. The gate checks
that each harness it names is a `#[kani::proof]` of the source, named once with at least one bound,
and gives each Kani run the whole function scope and the entries of the harnesses that run checks.
Kani's record of which harnesses applied each function-scoped bound (`function-scope.json`) must
equal, exactly, the harnesses whose evidence reconciled with it (`proofs::check_function_scope`,
`proofs::Reconciled`): a name the evidence does not support, a duplicate or a non-name is refused,
and a run of the whole suite must apply every function-scoped bound in at least one harness, so a
renamed or unreached function cannot drop its bound silently. Which function-scoped bounds a harness
owes follows from its loop discovery, which must have exited successfully, have run as
`goto-instrument --show-loops --json-ui` on the harness's preserved binary, and hold exactly one
inventory, an empty one included, and no reported error or record of unknown kind
(`proofs::discovered`): an empty, substituted or failed discovery cannot remove a bound. Kani
resolves the selectors against each harness's instrumented goto binary immediately before CBMC runs
on it (`nix/kani-driver-loop-bounds.patch`, `kani-driver/src/loop_bounds.rs`); unwinding assertions
stay on, so a bound too small for an execution of the domain fails the harness. A resolution checks
the function, file, loop count and symbol; it cannot see two loops of one function exchange numbers,
and the bound's soundness rests on the unwinding assertion.

The decode, string and header harnesses check their domains one constant size at a time, so each
production bound is computed for constants rather than selected over a symbolic size. Each family is
one generic property body; its instances, every input length (each with its own unwind), nesting
limit and text policy of its domain, with its stubs, are declared once in `proofs/instances.rs`.
`build.rs` generates them into `$OUT_DIR/proof_instances/` for the family's file to include, and the
gate's census expects exactly them, both from one expansion (`instances::instances`), which refuses
an axis that does not cover its domain exactly or names that do not distinguish every instance; the
generated code asserts the file's domain constants equal the axes' largest values, and the census
refuses a file that does not include its instances once or a written harness that shares an
instance's name.

Every Kani run of a gate keeps its evidence beside its log, `LOG.evidence/`, each file created once:
the launcher it ran (the run's one selection, `gate proofs-identity`), the policy it was given, and
per harness the instrumented binary it was checked on, copied before anything read it
(`artifact.out`, with its build path and digest in `artifact.json`), the loop discovery's
invocation, status and streams for every harness, the resolution of the bounds that apply to it, the
solver's command and executables and its launch attempt, then `execution.json`, the launcher, the
verifier and each launched harness's artifact digest, written once the evidence reconciled. The
preserved binary is what a replay or an inspection of a harness's loops reads: the shared
`target/kani` build directory is rewritten by every later run. A run's verdicts count only when that
evidence reconciles with its policy and report (`proofs::check_execution_evidence`): the preserved
bytes have their recorded digest, the solver ran on them, and a bounded harness's resolution names
them, for the proof suite and every Kani control alike.

## Proof runtime evidence

Every Kani run the gate judges runs on a copy of a clean commit (`tests/gate-common.sh`, `copy_of`),
never the checkout: the proof gate's at one location, `target/proof-source`, held under an exclusive
lock (`target/proof-source.lock`) for its whole run, so a calibration's and a qualification's builds
share their source paths and so their instrumented binaries; a control's at its own copy. The gate
never asks git what a tree holds. A run's source identity is the digest of the copy's source state
(`proofs::SourceState`, `proofs::tree_digest`, the one implementation the scripts' `tree_digest` and
`gate tree-digest` also are): a versioned record stream (`dcbor-gate source tree v1`) of every entry
in byte order of its raw path, each field length-delimited, a regular file with its executable bit
and bytes, a symbolic link with its target, never followed, a path another state lists recorded as
deleted; any other kind refuses the digest. It is read before the run launches and again when it
ends; a source that moved refuses the run, though a change made and undone while it ran is not
detected.

A run's evidence directory, `LOG.evidence/`, is created exclusively, and from then on every outcome
is judged (`process::kani`): the documents the run was given, kept before anything launches
(`plan.json` and the calibration's `readiness.json` for a calibration, `expectations.json`
otherwise), the plan or predictions the very bytes its identity's revision (`run.json`) is the
digest of; the identity; for a control side its authorization (`authorization.json`); the launch's
environment and load before and after (`launch.json`); the launcher's ending
(`launcher.execution.json`); the reconciled execution; then `judgement.json`, accepted or rejected
with why, written whatever failed; then `manifest.json`, attempted whatever the judgement's own
write did. The manifest names the run's identifier only when one was made, records the log as
present with its digest, missing (the run never created it) or unreadable, digests every record or
names each it could not, and says whether it is complete. A manifest that cannot be written fails
the run, accepted or not; a storage failure neither record survives is returned, never claimed
durable. Each document is read once, its digest and its interpretation of the same bytes
(`process::sha256_bytes`, the one digest authority beside `process::sha256`), and a finished run's
records are read through its complete manifest (`proofs::ValidatedManifest`), each record's bytes
held to its listed digest before they are interpreted, its instrumented binaries held to their
digests where the run left them or, in an adopted run, required absent (`proofs::Artifacts`,
`proofs::Binaries`). A live record counts as absent only when the system reports it not found; any
other failure to inspect it is a fault.

Every persisted record is read into a validated type only its validator makes: a run's identity
(`RunIdentityRecord::validate`), a plan (`plan_of`), predictions (`expectations_of`), a manifest
(`read_manifest`), an environment (`EnvironmentRecord::establish`), a readiness
(`Readiness::validate`) and a sample (`eligible_sample`); nothing is trusted because a record says
so.

A workload's environment (`proofs::EnvironmentRecord`) is its processor model, its affinity, the
effective cpuset of its nearest cpuset-enabled group, and its group and every ancestor through `/`,
each with its path and its `cpu.max` and `memory.max` observed as a validated value, an absence
cgroup v2 establishes with its reason (the root keeps neither; a group whose parent's
`cgroup.subtree_control` does not enable the controller has none of its files), or unavailable with
why (a permission failure, a group that disappeared, a malformed value, a file missing though its
controller is enabled). Absence is never unlimited. A record, whether just observed or read back
from evidence, is established by one validator (`EnvironmentRecord::establish`): every value valid
for its file, every absence with its reason, the levels exactly one group's ancestry through `/`.
Only established environments are compared (`EstablishedEnvironment::equivalent`): their constraints
equal, the ancestors' limits in order; the paths, transient scope names among them, are provenance.

Every control run's final record (`LOGS/verdict.json`, `proofs::ControlVerdict`) is written by one
maker (`gate control evidence ROOT LOGS CHANNEL RUNNER...`, `proofs::control_verdict`): its channel
and runners, the digest of the registry's bytes (`controls::registry`), one result per control the
registry selects for that channel and those runners (`controls::selected`), each with its faults,
and every fault. `tests/controls.sh CHANNEL [RUNNER...]` runs that selection, every runner when none
is named, holding the checkout's workload lock (`target/gate-workload.lock`) for its whole run.

Test adequacy and implementation validation are separate tracks, each run without the other.
`./run_tests.sh` validates the implementation: every feature leg of the library and its workspace,
clippy and formatting. `tests/red-green.sh` checks test adequacy: the evidence tooling's own tests,
then the planted controls of the channel it is given (`tests/controls.sh`). No implementation
validation, calibration or qualification reads a control run's verdict.

A calibration's readiness (`readiness.json`) is established and validated by one validator, live and
whenever a kept receipt is read (`Readiness::validate`). It requires:

- the calibration's commit, recorded;
- the workload lock held by the calibration itself (`proofs::WorkloadLock`), so no control or proof
  run of the checkout competes with it;
- a valid settling policy (`proofs::settling_policy`): seven readings of `/proc/loadavg` at least 5
  s apart on the monotonic clock, spanning at least 30 s, each with at most two runnable tasks and a
  one-minute load of at most 1.00, refused after 180 readings. It is an operational criterion with
  checked arithmetic, and meeting it does not establish that nothing contends;
- the readings settling at the last one, every reading recomputed from its `/proc/loadavg` text.

A receipt that only says it is ready establishes nothing.

A calibration (`tests/proofs.sh calibrate PLAN`, `proofs::calibration`) validates its plan once and
establishes its readiness. It then checks each planned harness alone, one Kani run each with its own
identity, environment and load (`LOGS/calibration/HARNESS.N.log` and its evidence), in two passes:
every harness once, then, to `proofs::SAMPLES` executions, only a harness whose every execution was
a sample.

A discovery (`tests/proofs.sh discover HARNESS...`, `gate proofs-discover`, `proofs::discover`) is
the one source of a loop-bound selector's `function`, `file`, `loops_in_function` and `loop`: one
Kani run through the one invocation, holding the workload lock like a qualification, of exactly the
harnesses its record names (`discovery.json`, `proofs::discovery_of`, its digest the run's revision,
purpose `discovery`). Each harness is given `proofs::DISCOVERY_MILLISECONDS`: the driver preserves
the instrumented binary and writes its loop discovery before it spawns CBMC, so the solver is
stopped at once and nothing is verified. The run is judged by its discovery records alone
(`proofs::check_discovery`): every selected harness's directory, its preserved binary held to its
digest, and a discovery of that binary that exited successfully and holds one inventory
(`discovered`, the validator every run's reconciliation applies). It writes no results row, is never
a calibration sample (`eligible_sample`) and is never adopted. Its selectors are copied into the
policy before any calibration, whose samples bind the policy's digest;
`gate-discovery-purpose-status-unchecked`, `gate-discovery-selection-unchecked` and
`gate-discovery-sampled` are its registered controls.

An execution is a sample by the one authority (`proofs::eligible_sample`), which adoption and the
predictions' reader apply as well. It must be of a run and a manifest no earlier execution of the
calibration was, and in its harness's envelope (`CalibrationSample::compatible`: build, loop-bound
policy, instrumented binary, verifier and environment) against every earlier sample of it.

Every planned execution is recorded as it ends, in a journal reserved exclusively
(`calibration.jsonl`): a sample, no sample with why, rejected, withheld, or never run. Nothing is
retried. An execution that could not be scheduled, or a journal that cannot be reserved or written,
halts the schedule as a fault. Whatever failed, the schedule is attempted as the calibration's last
record (`calibration.json`); it is complete only when every planned harness has its samples and
nothing failed.

A sample alone is adopted (`gate proofs-adopt LOGS/calibration/HARNESS.N.evidence ROOT`,
`proofs::adopt`):

1. Its records are copied whole into a staging directory of the adoption's own, beside the
   destination, every instrumented binary recorded by digest alone.
2. Every file, every directory created and every parent entry is synchronized.
3. The staged copy is held to the one authority.
4. It is published by `renameat2(2)` with `RENAME_NOREPLACE`, which replaces nothing, an empty
   directory included, and refuses where it is unsupported. Then the published directory and its
   parent are synchronized.

A publication whose durability could not be established keeps the published run and says so
(`Adoption::Unsynchronized`); any other refusal leaves nothing behind. A prediction cites adopted
runs only (`proofs::expectations`).

A Kani control side runs under an authorization its runner validates (`controls::authorize`,
`controls::Authorization`, made nowhere else): its control, the digest of its diff's bytes, its
harness, its side, the digest of the predictions it is held to, its copy and build directory, the
copy's source state and each path's digest, and the transition it was validated for.

- **Baseline.** Its copy must be the unplanted copy its runner recorded (`before.sha256`). It
  records the calibration's artifact beside its own and the transfer that explains a copy's build
  (`controls::TRANSFER`). It also records the complete state its copy must become with the
  registered diff applied (`controls::planted_state`): the baseline written out
  (`SourceState::materialize`), the diff applied there by the one patch invocation
  (`controls::patch`, `gate patch`), and the result read back.
- **Red side.** It must cite its verified baseline, the same diff bytes and the same predictions,
  and its copy's complete source state must equal that planted state path for path. Every creation,
  deletion, mode change and link is checked as GNU patch makes it.
- **Restored green side.** It must cite the same baseline and equal it in every path, and its
  harness's artifact must equal the baseline's (`proofs::check_expectations`).

A deadline, a signal, a timing excess, an unsupported construct or another failure than the
control's is no detection.

Each enforcement is a registered control, its check weakened by one plant and refused by the case it
lets through (`controls/controls.tsv`):

- **Run records:** `gate-unavailable-limit-absent`, `gate-rejection-manifest-omitted`,
  `gate-document-unretained`, `gate-manifest-record-unverified`, `gate-record-absence-assumed`,
  `gate-source-move-unchecked`, `gate-source-kind-unframed`.
- **Calibration and adoption:** `gate-rejected-run-adopted`, `gate-calibration-repeats-unverified`,
  `gate-journal-shared`, `gate-publication-replaces`, `gate-publication-unsynchronized-accepted`.
- **Readiness:** `gate-control-run-unverified`, `gate-registry-selection-unchecked`,
  `gate-readiness-settling-unvalidated`, `gate-readiness-scope-unrequired`,
  `gate-workload-unlocked`.
- **Kani control sides:** `gate-control-mutation-unbounded`, `gate-control-baseline-unbound`,
  `gate-restored-artifact-unchecked`.

## Planted controls

`controls/` holds diffs a gate applies to show that one of its checks fails on the defect the diff
plants (`tests/gate-common.sh`, `apply_diff DIFF DIR`), and their one table, `controls/controls.tsv`
(`tests/gate`, `controls`). Every diff in the directory has a row and every row names a diff that
exists, or the table is refused and no control runs. A row names the runner that shows the refusal
(a model checker, `native`, or a Miri aliasing model the gate lists, `gate miri models`), the
outcome the refusal must be, and the text it must name in its own report: the whole report of a run
of exactly the one selected test, or the named trybuild fixture's own block. Under Miri, whose
undefined behavior ends the interpreter before libtest's summary, the report is the one test's when
libtest selected exactly that test and started it. A failure of another test, an ignored test,
another outcome than planned, or the text printed anywhere else is not the defect refused by its own
rule.

Each is an exact `-p0` diff against the source it plants into, applied to a copy of a clean commit,
never to the checkout: a change to those lines makes it fail to apply, and the gate fails. The model
checkers' controls run in the concurrency gate (`tests/concurrency-models.sh`,
`gate models control`). The native, Miri and Kani controls run in `tests/controls.sh CHANNEL`, the
channel named, never inferred, and refused in a shell that cannot serve it: a native or Miri control
in the shell of the toolchain channel its row names (a Miri control's is nightly, whose toolchain
carries Miri), a Kani control under `kani` in any shell carrying `cargo kani`: red with the diff
applied, then green with it reversed in the same copy, the copy's digest required to change with the
diff and to read back equal once it is reversed (`gate control evidence`). A Miri control's test
runs under the Miri gate's own command and its model's flags (`tests/gate-common.sh`,
`miri_command`, `miri_flags`), the flags part of the run's identity, and is judged by the gate tool
as a native run is (`gate control judge`): a defect only undefined behavior shows, such as a drop
reading a field its prefix never initialized, is refused there. A native or Miri row names the
verification layer its test runs at (`rigor`, `fast` or `exhaustive`), which its run sets as
`DCBOR_RIGOR` whatever the launcher's environment holds, so the row's verdict is the row's alone: a
defect only the exhaustive layer refuses, such as a cleanup class that merges states its cleanup
tells apart, is registered at that layer.

`relaxed-publication.patch` makes the decode scope queue's link store, the publication of every
record queued behind another, `Relaxed` (`tests/concurrency-models.sh`). loom must refuse it with a
causality violation on the record's custody in one of its models: a record reached through that link
alone is read without its retiring thread's writes ordered before the read.

`substituted-write.patch` and `substituted-block.patch` each read one of a block's two contract
quantities from the build's own atomics family instead of its production representation
(`stable.rs`, `Contract::of`, the one definition every block's charge and cost read): the leak I3
forbids, the charge varying with the build. Both run under loom and under shuttle. A substituted
write makes the scope's and the record's headers exceed the quantum, so the checker build must fail
to compile with the quantum assertion (`write_extent`). A substituted block leaves the write within
the quantum, so the build compiles and the I3 witness (`admits_its_production_representation`) must
fail on the scope's allocation request.

`text-allocation-retried.patch` makes the text encoder's driver (`TextEncoder::step`,
`text_cursor.rs`) send a failed output reservation back to `ReleaseOutput` instead of into cleanup:
the retry the `Resumable` contract forbids after a terminal error. The cleanup driver's next step
(`tests/support/lifecycle.rs`, `Holding::finish`, reached through the test's `encoded`) re-admits
the output's release, requests the output again (the next physical request, which is not failed) and
publishes; the holding retains and retires the unexpected output before returning its stop, so
`tests/resumable/native_heap.rs`
`every_real_normalization_and_output_allocation_can_fail_without_leaking` must fail naming
`the operation published where its schedule admits none`, before the oracle's release count is read.
Seen red at failure 0: the cleanup's stop beside the oracle's `another path to the failed request`,
the recording finished and refined; green with the patch reversed.

`session-index-unchecked.patch` removes the root session's node check (`in_place.rs`, `enter`): a
bound session then steps its binding from whatever node its context names. The crate's adversarial
schedules (`in_place.rs`, `tests::adversarial`) must fail: a stabilized text checked on one node
continued from another, and a minimal big integer's magnitude taken from a node other than its
sign's.

`sequence-built-in-cleanup.patch` lets a sequence's build continue from its cleanup phase `Reclaim`
as from `Next` (`in_place/vector.rs`, `build_sequence`): a parent's build reaching a part whose
cleanup began. `a_sequence_in_cleanup_refuses_a_build_and_admits_nothing` must fail: the build
admits a unit and moves the sequence to `Complete`.

`context-recombination.patch` restores a public document handle apart from its slot
(`Context::origin`, `Origin::context`), the recombination route the context closes. The compile-fail
fixture `dcbor-derive/tests/ui/fail/context_recombination.rs` must then compile, so trybuild reports
an expected compile failure that did not happen.

The three cleanup-capability controls each re-open one route the cleanup step's capability
(`reclamation.rs`, `Cleanup`) closes: `cleanup-grants-allocation.patch` implements `Allocator` for
it, `cleanup-derefs-to-policy.patch` lets it dereference to the policy it wraps, and
`cleanup-policy-public.patch` makes that policy a public field. Each makes its own compile-fail
fixture (`dcbor-derive/tests/ui/fail/cleanup_allocate.rs`, `cleanup_deref.rs`, `cleanup_field.rs`)
compile, which trybuild reports in that fixture's block, the one block its row judges. The
allocation and field patches change only their own fixture. The dereference patch cannot be
isolated: a capability that dereferences to its policy reaches the policy's methods and fields by
autoderef, so `cleanup_allocate.rs` compiles too and `cleanup_field.rs` gains a field-privacy error
of the policy's; that is the route the dereference opens, observed on stable. What the fixtures show
is that no new allocation can be requested through the capability a cleanup step is given, and no
route reaches the policy behind it; an implementer's own allocations outside it are the
physical-allocation observer's and the trusted domain's to refuse.

A binding's `Done` carries a record of its value's initialization (`in_place.rs`, `Initialized`),
branded with its context's lifetime. A binding's step is generic over that brand, so a record cannot
outlive the step that minted it: kept in a static, in state, across steps, constructions or cleanup,
it does not type-check, with no counter and no shared state. Within the step, its parent verifies
and consumes it on arrival against the place it projected and a context a session stepped; a
mismatch is `PlanMismatch`. Coverage is the parent's state, never a stored record. Each run-time
check is planted out by its own patch and named by its own test (`in_place.rs`,
`tests::adversarial::records`, a step forging its record from its own context's assembly):

- `record-place-unchecked.patch` drops the place comparison; a record of the next byte's place
  advances its parent through the part entry and builds its session through the root entry.
- `record-part-unverified.patch` stops the part entry verifying; the part's forged record advances
  its parent.
- `record-root-unverified.patch` stops the root entry verifying; the root's forged record builds its
  session.
- `record-unbound-context-accepted.patch` drops the stepped mark's comparison; a record verifies
  against a context no session stepped.

Each test also accepts the same forgery at its own place, so a refusal is the check's and not the
forger's.

The two check removals are also refused by the record check's Kani harness (`in_place/proofs.rs`,
`a_record_is_accepted_exactly_at_its_projected_place_of_a_stepped_context`), exhaustive over every
place address and both session flags of the record and of the projected assembly: under either patch
a record the check must refuse is accepted, "a record is accepted only at its projected place".

Three compile-fail fixtures hold the record's closed routes, each re-opened by its own patch so only
its fixture compiles, which trybuild reports in that fixture's block: `record-fields-public.patch`
(`record_forged.rs`, a record built from its fields), `record-clone-derived.patch`
(`record_cloned.rs`, a record cloned) and `record-assembly-safe.patch` (`record_unproven.rs`, a
record minted without the unsafe obligation). Three more hold the brand's invariance, each variance
re-opened by its own patch: `record-brand-contravariant.patch` lets a step's record be stored as
`'static` (`record_kept_across_steps.rs`, kept in a thread-local across steps;
`record_after_cleanup.rs`, held in the binding's state into cleanup), and
`record-brand-covariant.patch` lets a `'static` record another construction left be presented as
this step's (`record_of_another_construction.rs`). Each fixture compiles under exactly the variance
that admits its misuse. The suite runs under both shells' compilers (`dcbor-derive/tests/ui.rs`),
and each UI control has a row for each, stable and the custom-std nightly. The two contravariant
fixtures refuse with the compiler's own `E0521` wording, which differs between the two compilers:
each has one source (`tests/ui/versioned`) and an expectation per compiler, beside its wrapper
(`tests/ui/versioned/stable`, `tests/ui/versioned/nightly`); every other fixture's one `.stderr`
holds under both.

A witness inside a recorded run detects its planted defect without ending the run there: it records
the finding (`RecordedRun::defect`), a malformed custody observation is recorded the same way
(`capture`), and a policy whose history disagrees with its counters is found after the body returns
(`correspondence`). Every capability is then dropped and the recording finished and refined
(`concluded`, `finalize`), and the run fails naming each finding beside what the recording finished
as. So a control's expected text is its own finding, and a leak its defect causes is reported with
it, never in its place.

The credit controls each plant one defect of the four-ledger accounting (`A = C + F + H`,
`Credits::conserved_with`, the custody's `held_credit`), each named for what it defeats; their
oracles are in `tests/resumable/native_heap.rs`.

`credit-spend-dropped.patch` forgets the text output release's held obligation at its grant instead
of spending it (`text_cursor.rs`, `Phase::Allocate`): neither the spend nor the obligation's drop
forfeit (`Retained`'s backstop) records anything, so the custody advances past the grant holding
nothing while the ledgers leave the release open, and
`text_encoding_credit_is_conserved_at_every_suspension_and_settled_at_its_end` must fail
conservation (lost credit) on the turn of the grant.

`credit-spend-twice.patch` spends that obligation twice. A held obligation is settled by value
(`Retained::spend` takes `self`), so the second spend is a use of a moved value: the planted copy
must fail to build, the defect refused by the type rather than by a run.

`credit-left-held.patch` makes `BucketCursor::end(by, rule)` neither forfeit nor take its window's
obligation: the ledgers conserve with what the custody reports, but it still reports credit once the
enumeration completes, so `bucket_credit_is_conserved_at_every_call_and_settled_at_its_end` must
fail its terminal zero-held check (an obligation left held).

`credit-lost-across-suspension.patch` takes a bucket cursor's window obligation as it yields an
entry and forgets it, neither spent nor forfeited: the same test must fail conservation after that
call (lost credit).

`credit-terminal-fresh-counters.patch` builds the terminal policy (`Limits::terminal`, `policy.rs`)
over counters of its own instead of its permit's. A held obligation settles into the origin it
stored at its admission (`Retained`), so the drain's forfeits still reach the admitting family and
conservation still holds; what the defect loses is the drain's own admitted cleanup units, which no
longer reach the originating family.
`an_abandoned_scope_conserves_credit_through_its_terminal_drain` must fail on that: no terminal
drain's admitted work reached the originating family. The witness's `stop_matrix` stops at every
boundary through the measured publication turn, including the completed decode, in both rigor
layers. The unit test `a_family_shares_one_ledger_and_a_fresh_policy_does_not` must fail too, on a
terminal forfeit recorded through the terminal policy's own origin.

`credit-attribution-misscoped.patch` begins the text encoding's delta in
`two_operations_on_one_policy_are_checked_by_their_deltas` once the encoding first holds credit: the
delta records that credit's settlement without its admission, so the encoding's delta must fail
conservation (credit attributed to the wrong scope). The plant captures that first nonzero held
credit in the holding driver's observer; a missing or zero custody observation cannot select the
snapshot.

`standalone-unwind-cleanup-skipped.patch` bypasses the held standalone cleanup after its consumer
unwinds (`tests/support/reclamation.rs`). `standalone_consumer_unwind_reclaims_before_finalization`
requires both the original consumer panic and a finished, refined recording: the initialized
destination must be reclaimed before its driver, document and slot retire.

`standalone-loss-cleanup-skipped.patch` makes the drained cleanup schedule
(`tests/support/reclamation.rs`, `reclaim_by`) return at the first turn whose recording is no
evidence, instead of retaining that failure and draining on.
`standalone_recording_loss_reclaims_without_accepting_evidence` invalidates the session after a
completed construction, then requires the payload's storage released and its credit conserved before
finalization, beside the loss the finalizer still refuses: it must fail naming
`standalone cleanup did not finish before finalization`.

`lost-turn-observer-invoked.patch` presents an already-invalid recording to a turn observer.
`lost_turn_skips_history_observation_and_retains_its_publication` requires the observer skipped, the
publication retained, and the original loss snapshot returned without changing its turn.
`observer-invalidation-unchecked.patch` removes the shared outcome guard's post-observer integrity
read. `observer_invalidation_and_unwind_retain_the_acquired_outcome` invalidates the recording
inside observation, both returning and unwinding, and requires the outcome and loss together.

`free-scheduler-restored.patch` restores a free scheduling entry point; the `lifecycle_authority`
source census rejects it. `cleanup-observer-unwind-propagated.patch` lets an observer unwind
interrupt a defined drain; the cleanup witness requires all remaining units executed and the
original observer failure returned. `worker-join-failures-discarded.patch` discards the shared
worker batch's join failures; its witness requires every worker panic collected after every join.

`cleanup-loss-snapshot-replaced.patch` makes the drained cleanup schedule (`reclaim_by`) overwrite
its first recording-loss snapshot with each later turn's;
`drained_cleanup_keeps_the_loss_turn_when_its_bound_is_exceeded` requires the snapshot of the turn
the loss occurred at. `cleanup-later-loss-discarded.patch` drops a recording loss found after an
earlier observer failure; `drained_cleanup_retains_loss_after_an_earlier_observer_unwind` requires
both returned together. `ratchet-eligibility-unfiltered.patch` holds every recorded tightness row to
every build, its requirement ignored; `the_ratchet_holds_each_row_to_its_cases_eligibility` requires
a build without `hashbrown` to pass its own record.

The recording-budget controls cover its authority and publication boundaries.
`budget-raw-evidence-public.patch` makes `Budgets::measure`, which pairs a capacity with the
evidence measured under it, public; `execution_cleanup_and_worker_startup_have_one_authority` names
the raw budget evidence it exposes. `budget-construction-capacity-public.patch` makes the
construction driver's capacity-taking entry public; the same census refuses every public capacity
parameter, return type, callback type and field, `support::recorded_run_short` its one exception,
and `short-recording-enlarged.patch` lets that entry size a recording at or past the default;
`a_short_recording_never_enlarges_the_default` requires each refused.
`budget-membership-unchecked.patch` lets an undeclared fixture reach capacity selection;
`an_undeclared_or_unmeasured_fixture_is_refused` requires it refused as undeclared.
`budget-duplicate-accepted.patch` lets a fixture begin again after it was measured;
`a_fixture_measured_twice_is_refused_and_keeps_its_measurement` requires the second run refused.
`budget-observer-measured-prematurely.patch` measures a fixture before its driver and its evidence
observers return; `a_failed_evidence_observer_measures_nothing` requires a failed observer to leave
no measurement. `budget-unfinished-drop-accepted.patch` accepts a family dropped unfinished;
`a_family_dropped_unfinished_is_refused` requires the drop refused.
`budget-incomplete-family-published.patch` publishes a family missing a fixture;
`incomplete_publication_preserves_previous_evidence` requires the publication refused and the
previous record intact. `budget-authorization-unchecked.patch` accepts any recording flag;
`recording_requires_the_exact_selection_name` requires other families, representations, rigor
layers, witness sizes and non-filename values refused.
`budget-control-authorization-inherited.patch` lets gate subprocesses inherit recording flags;
`controls_cannot_inherit_recording_authorization` requires them absent in the child.
`budget-family-unlisted.patch` removes a family from the launch inventory;
`every_budget_family_has_one_fixture_entry_and_one_launch_identity` requires every family a test
declares listed exactly once and every record and launch identity unique.
`budget-record-capacity-ignored.patch` runs a checked fixture at the bootstrap capacity and
`budget-record-capacity-defaulted.patch` at the default, its record unread;
`a_fixture_runs_at_the_capacity_its_record_states` requires a run that outgrows the default to
finish under the record of its own measurement and to be refused, its session exhausted, under a
record within the default. `budget-absent-record-measured.patch` reads a checked family's absent
record as its recording run; `a_checked_family_requires_its_complete_record` requires an absent or
incomplete record refused outside the recording run. `recording-capacity-hand-sized.patch` sizes the
stable-storage tests' session by hand inside a local macro; the sizing census requires that macro
named outside the exact-size table. `zeroed-record-not-void.patch` gives a void permit record a
nonzero state; the assertion beside `VOID` refuses the build, naming
`a zeroed permit record is VOID`. `checkpoint-full-snapshots-retained.patch` makes the checkpoint
history diff each checkpoint against nothing and rebuild each snapshot from empty, so every
checkpoint stores its whole custody again while replay reconstructs it exactly;
`checkpoint_history_retains_edits_instead_of_repeated_custody` requires the history's live bytes
within the bound full snapshots exceed, `checkpoint_storage_is_its_edits_on_changing_custody`
refuses it as storage of unchanged custody, and the B-tree occupancy round trips and integer
constructions (`node_occupancy_boundaries_preserve_rust_order_and_canonical_encoding`,
`tree_construction_is_complete_and_its_transitions_legal`) fail at their finalization naming their
checkpoint storage beyond its edits. `checkpoint-obligation-edit-dropped.patch` drops each
checkpoint's held-obligation edits from reconstruction;
`obligation_edits_and_large_reordered_custody_reconstruct_exactly` requires every checkpoint of a
fixed sequence of obligation changes, settlements, admissions and large permit and group reorders
reconstructed exactly. `session-storage-built-per-element.patch` builds a session's permit records
and slots element by element; `a_session_allocates_its_records_and_slots_zeroed` requires each to be
one zeroed allocation, counted by the heap observer's `zeroed` requests.

Every gate script owns the processes it starts (`tests/gate-common.sh`, `own_process_group`): it
runs as the leader of a process group of its own under a supervisor that forwards termination,
interruption and hangup to the group and ends whatever of the group outlives the gate, and a watcher
inside the group ends it when the supervisor is killed outright. The watcher installs its handler
before acknowledging readiness; no workload starts before that acknowledgement. Shutdown sends
SIGTERM and escalates to SIGKILL after one second, including for descendants that ignore SIGTERM.
The single-use launch marker is consumed before work starts, and an orphaned supervised launch exits
without starting work (`an_orphaned_supervised_launch_starts_no_work`). The supervisor installs its
signal handler before spawning and retains an early stop until the child's PID is available. Every
workload a gate runs (each cargo test, build, run, Miri, Kani, fuzz and mutation command, the
coverage tools, the gate tool's own builds, test, model and proof runs) is launched by the one
workload launcher, `tests/workload.sh`, in a transient scope of its own of the user's systemd
manager (`systemd-run --scope`, which execs the workload in place, keeping its PID, parent, group,
session and exit status or signal), capped at `DCBOR_GATE_MEMORY` (default `48G`, `gate_memory`)
with no swap and `OOMPolicy=continue`. Scripts start each workload with the `confined` prefix
(`gate_confinement`); the gate tool launches each run through `process::Workload`, the launcher the
gate exports. The gate's own processes (its supervisor, watcher and script, and the gate tool
waiting on a run to record its judgement) stay outside every workload's scope, so a memory-cgroup
kill chooses its victim among the workload's processes alone: the recorder survives a runaway
checker whatever the kernel chooses inside the scope. A run so killed is classified as it ended (a
Kani harness whose CBMC is killed reports no results, `NoVerdict`); without a running user manager
no gate starts. `a_gate_survives_its_workload_killed_for_memory` runs a gate whose workload, capped
at 64 MiB, doubles a string toward 256 MiB: it requires the workload's scope apart from the gate's
own cgroup, its `memory.max` and a `memory.swap.max` of 0, its `OOMPolicy` read back as `continue`
(read, not observed: systemd applies it after the kill and records nothing under `continue`; it only
keeps systemd from ending the rest of the workload's tree, every process of which, a kani-driver as
much as its CBMC, remains an eligible victim, so nothing relies on a survivor's report), the
kernel's `oom_kill` count of the workload's scope read from outside as 1 where the workload read 0
before it grew (a holder process the workload leaves in its scope keeps the scope's cgroup until it
is read; the holder is itself an eligible victim, and were it killed the scope's cgroup would be
gone and the outside read would fail the test, never pass it), the grown process ended by SIGKILL
(status 137), and the gate then released to a successful exit with nothing left running.
`a_workload_runs_capped_apart_from_its_caller` (tests/gate, `process`) requires the same of a run
the gate tool launches, and its terminating signal passed through;
`a_measured_run_records_how_its_confined_test_ended` requires of the measured runs (`run_once`,
every native control's and model's test) GNU time in the caller's cgroup as the parent of the
process the launcher execs into the test inside the workload's scope, the measurement kept, and the
test's exit status and killing signal recorded as the run's termination. The test's termination and
measurement are read from time's report (`process::report`, the forms GNU time 1.10 writes): the
termination only from a well-formed report whose ending line names a signal of 1 to 64 or an exit of
1 to 255 (none for an exit of 0) and agrees with time's own status (128 + N, computed checked, for a
signal; N for an exit); the measurement only from a line of a validated peak and seconds. A report
missing, unreadable (time exits 125 and runs nothing) or malformed leaves both unavailable; a
well-formed report that disagrees with time's status leaves the termination unavailable and keeps
its measurement. Every such error names time's own status, which is never taken for the test's; a
control's or model's run whose test termination is unavailable is not judged, and a model run
without its measurement is refused. `a_measurement_report_is_read_exactly` covers each form and each
defect, out-of-range and overflowing numbers among them; the measured-run test covers an unreadable
report through GNU time itself. The measurement is of that one process over its exec chain (the
launcher's bash, `systemd-run` registering the scope, then the test): its peak resident size is the
chain's maximum and its seconds include the scope's registration, neither the test's alone.
`every_gate_workload_is_confined` is a regression check of limited coverage: a line of a gate or of
the common definitions holding one of nine literal workload spellings (`cargo test`, `cargo build`,
`cargo run`, `cargo miri`, `cargo fuzz build`, `cargo fuzz run`, `cargo-mutants mutants` and the two
coverage tools) must hold the `confined` prefix. It parses no shell: another spelling, a program
named by a variable, a command split across lines, or a second command on a confined line escapes
it. The confinement of each execution site is what the launch-path tests above establish.
`gate-memory-unconfined.patch` empties the prefix, `gate-oom-stops-scope.patch` sets
`OOMPolicy=stop`, `gate-workload-unconfined.patch` launches the gate tool's runs without the
launcher, and `gate-workload-census-unconfined.patch` drops the prefix from one Miri gate baseline
run; each is refused by its test. `gate-process-group-unowned.patch` makes the gate own no group;
`a_stopped_gate_leaves_no_process_running` (tests/gate, `launchers`) stops a gate holding a child
and a grandchild by SIGTERM, SIGINT, SIGHUP and SIGKILL and requires none left running. It also
checks normal gate exit, with cooperative and SIGTERM-resistant descendants in each case. Test waits
are bounded, and fixture cleanup runs even when an assertion fails. Every assertion of what is left
running reads every live member of the fixture's dedicated session from `/proc/PID/stat`, recorded
or not, supervisors and watchers included. Nested groups retain that session after reparenting.
Session membership does not require access to unrelated processes' protected working directories.
`a_stopped_gate_ends_the_gates_it_started` stops, by SIGTERM and by SIGKILL, a gate that started a
gate of its own, whose supervisor lies in the outer group and whose group does not, with cooperative
and SIGTERM-resistant workloads; a workload that ignores SIGTERM leaves it ignored in the nested
supervisor and watcher too, so the nested group ends by its watcher's escalation once the outer
escalation kills its supervisor. `a_gate_stopped_while_it_starts_leaves_no_process_running` stops
the supervisor by SIGTERM and by SIGKILL at four observed startup boundaries: child marker
consumption, watcher handler installation, readiness publication, and workload entry. Fixture-only
Bash DEBUG tracing pauses the boundary process with SIGSTOP; the test observes its stopped state
before signaling the supervisor and resuming the boundary process. The copied supervisor source is
unchanged. Every boundary requires no workload PID recorded yet; a missing boundary fails
qualification rather than counting as a successful interruption. At the watcher and readiness
boundaries the gate is positively observed waiting for readiness (`awaiting_readiness`): its leader,
the held watcher's parent, sleeps in read(2) on standard input (`/proc/PID/syscall`, which reports
`running` for any runnable task, so an unscheduled gate is never taken for a blocked one), and that
standard input is the pipe the held watcher's standard output writes; a gate that records work first
fails at once. `a_gate_starts_its_work_once_its_watcher_is_ready` makes the same observation, then
releases the watcher and requires the gate to start its work and exit normally with nothing left
running. The unowned control is registered against each of the three interruption tests. Narrower
controls each remove one mechanism: `gate-watcher-parent-unwatched.patch` makes the watcher loop
without reading its gate's parent, so a supervisor killed by SIGKILL leaves the group running,
refused by `a_stopped_gate_leaves_no_process_running`; `gate-watcher-ready-before-handler.patch`
publishes readiness before the watcher installs its handler, and
`gate-readiness-wait-bypassed.patch` makes the gate skip the readiness read, so in both the gate
starts its work while the watcher is held at its handler installation, refused by
`a_gate_starts_its_work_once_its_watcher_is_ready`. The fixture's session is created by `setsid(2)`
in the spawned child before it execs bash (`libc`, a dev-dependency), with no host program. Process
inspection propagates unexpected errors instead of treating them as absence. Cleanup rescans and
kills remaining fixture processes until the supervisor is reaped and no live fixture process
remains, with a bounded deadline; cleanup failure fails the test or is reported alongside an
existing panic. `gate-process-group-uncalled.patch` drops the call from `tests/controls.sh`;
`every_gate_owns_its_process_group` requires every script sourcing `tests/gate-common.sh` to call it
on the next line.

`acquisition-drop-unsettled.patch` makes a record acquisition token dropped holding credit settle
nothing (`reclamation/owned.rs`, `Acquisition`'s `Drop`): its `Pending`, the owning custody of both
its retained slots (the grant's write and the release), is forgotten whole in place of
`Pending::settle_all`, so neither the explicit forfeit nor `Retained`'s own drop fallback records
anything, while the granted block's release (`release_granted`) and the scope reference's release
still run. The token's owner capability is leaked with it. Witnesses, in `reclamation/owned.rs`'s
tests: `a_dropped_acquisition_forfeits_into_the_admitting_family` must fail on the admitting
family's forfeit delta (zero, not the held write, or write and release), read from that family's
ledgers after the token is gone and independent of any recording; and
`a_dropped_acquisitions_forfeit_is_recorded_before_its_session_finishes` must fail with the missing
forfeit beside the session's refusal to finish (`Incomplete::Live`, the leaked owner and
obligations), both read before either is asserted. The refusal alone is not the accounting defect's
evidence.

`owner-drop-unsettled.patch` makes a decode scope authority dropped uninitialized holding credit
settle nothing (`DecodeOwner`'s `Drop`): its `Pending` is forgotten whole in place of
`Pending::settle_all`, so the scope block's admitted write and release reach no ledger, while a
partially initialized block is still freed and an initialized scope still abandoned to its terminal
drain. Witnesses: `an_uninitialized_owner_dropped_holding_credit_settles_it` and
`an_owners_obligations_each_settle_into_their_own_family` must fail on the admitting families'
forfeits, and `a_dropped_owners_forfeit_is_recorded_before_its_session_finishes` with the missing
forfeit beside the session's `Incomplete::Live`.

`held-credit-unreported.patch` makes the one custody traversal of a held acquisition (`stable.rs`,
`Pending::observe_custody`) report its grant's obligation alone, leaving out its release slot. A
byte buffer's payload release, admitted at `ReleasePayload` and held in the construction's pending
until its request is granted, is then in the ledgers and in no reported custody, so the held credit
the custody projects (`Standalone::held_credit`, `total_held` over `observe_custody`) falls short of
the ledgers' `A - C - F`, and `tests/held_credit.rs` `a_buffers_held_credit_is_its_ledgers_held`
must fail conservation (`against held`) at the step whose payload request is refused. Bindings
report no obligations of their own; the pending is the one reporter. The same patch is also detected
through the refinement machine by
`a_refused_requests_held_obligations_are_each_checkpointed_under_their_owner`: a text's metadata
block request refused with its write and release held in the root pending, the checkpoint after that
step missing the release, and finalization refusing it (`MissingHeld`,
`which its custody did not report`).

The arena controls plant defects of a parsed document's arena transfer and cleanup
(`cursor/publication.rs`), each detected by `tests/arena_transfer.rs`, whose runs checkpoint every
transfer and cleanup prefix:

- `arena-permit-omitted-before-owner.patch`: the arena's moved permit is not reported between its
  storage's last part and its owner's write, so
  `every_transfer_part_is_refused_checkpointed_and_resumed_under_another_policy` fails at
  finalization (`MissingPermit`, `which its custody did not report`).
- `arena-permit-under-record-owner.patch`: the permit is reported in the enclosing record's group
  instead of a group of its own owner, so the same test fails at finalization, the record's owner
  reporting a permit it does not hold (`ExtraPermit`, `which it does not hold`). Which of the two
  divergences the machine names is fixed by source: identities order by family then sequence, the
  record's owner is minted at the operation's first step and the arena storage's deferred owner at
  its first acquisition later in the same family, and the machine walks reported owners in that
  order, so the record's owner is examined first. The test asserts that order from the production
  traversal.
- `arena-permit-reported-twice.patch`: the permit is reported twice, so the same test's first
  checkpoint after the permit moves is refused by the collector (`DuplicatePermit`). The refusal is
  kept as the run's defect, no checkpoint stored (`tests/support/lifecycle.rs`, `capture`): the run
  goes on through retirement and cleanup to its finalization, which names it beside what the
  recording finished as.
- `arena-release-skipped-after-owner.patch`: cleanup drops the permit only when the owner's stage
  was never made, so `a_parse_cancelled_at_every_transfer_prefix_reports_its_arena_once` fails once
  a cancellation follows the whole transfer (`the arena's permit outlived its cleanup`): the live
  bytes left once every capability is dropped, recorded as the run's defect beside the recording's
  own refusal of the leaked permit.

`acquisition-drop-reference-first.patch` makes a record acquisition token dropped after its scope's
owner release its scope reference before settling its pending (`reclamation/owned.rs`,
`Acquisition`'s `Drop`): the last reference then frees the abandoned scope before the token's
forfeit is recorded. `an_acquisition_outliving_its_owner_forfeits_before_the_scope_is_freed` reads
the order from its finished session, the token's `Cancelled` forfeit before the scope block permit's
`Released`, and must fail naming it.

`plan-preparation-undropped.patch` leaves an owned preparation's drained preparation in its record
instead of dropping it in place (`encoding.rs`, `Planned`'s `reclaim_step`, `ReclaimPreparation`).
The record's block runs no destructor, so each of the preparation's arenas keeps a pending whose
owner holds its session's store.
`a_plan_records_cleanup_releases_every_capability_and_admits_nothing_after_done` (`encoding.rs`,
`plan_record`) finishes each run's session after its scope shuts down, and the published run's
finish is refused live: it must fail naming `the run's recording is no evidence: Live(`. Seen red:
`a plan record, cut None: the run's recording is no evidence: Live(6)`; green with the patch
reversed.

`storage-tenant-short-of-peak.patch` sizes the storage-resumption fixture's pool for a tenant of 4
KiB (`tests/resumable/native_schedules.rs`, the `tenant` bytes the capacity is computed from; the
tenant the fixture occupies stays its typed 128 KiB, `Tenant<{ 32 * 1024 }>`). Released, it leaves
the blocked decode short of its peak, so no release lets the same decode finish; the fixture's
capacity check against the unobstructed decode's measured peak must refuse it first, naming
`cannot hold the decode's peak`. Seen red:
`the pool of 69901 bytes cannot hold the decode's peak of 133893`; green with the patch reversed.

`invalidation-last-cause-kept.patch` makes a session's invalidation keep its last cause instead of
its first (`src/bounded/policy/record.rs`, `exhaust`). Four workers over one pool of eight permit
records then report the foreign pairings that follow the exhaustion, and
`concurrent_workers_each_name_the_first_invalidation` (`tests/support/lifecycle.rs`) must fail
naming `a worker returned another stop than the loss by Permits`. Seen red: workers and the
finalization named `ForeignOwner`; green with the patch reversed.

`recording-loss-skips-finalization.patch` makes the recorded run's finalizer
(`tests/support/lifecycle.rs`, `recorded_run_with`) panic with the body's finding before it reaches
`concluded`: the driver's stop reaches the caller alone, and the session is never finished nor its
refusal named. `a_driver_stops_at_the_turn_its_recording_runs_out_of_event_slots` must fail naming
`the run's finalization was skipped`. Seen red: the report was the loss alone,
`the run's recording became no evidence (Exhausted, first by Some(Events)) at turn 15`, with no
finalization suffix; green with the patch reversed.

`driver-evidence-unchecked.patch` makes every driver's one integrity read
(`tests/support/lifecycle.rs`, `lost`) report nothing. A grant refused `Unrecorded` once the permit
records ran out then reaches the caller as the operation's own refusal, its cause lost:
`a_driver_stops_at_the_turn_its_recording_runs_out_of_permit_records` must fail naming
`the stop returned is not the recording's loss by Permits`. Seen red: the body returned
`Driver("the operation failed: Refused(Unrecorded)")`. The event-slot witness is refused by the same
plant, every driver's turn reading through `lost`: the copy outgrowing its slots returns no loss by
`Events`, its checkpoints refused as no evidence
(`a checkpoint's recording is no evidence: Exhausted`) and its turn observation failing as a defect,
and `a_driver_stops_at_the_turn_its_recording_runs_out_of_event_slots` must fail naming
`the stop returned is not the recording's loss by Events`. Seen red: the stop returned was
`Defect("Some(\"Progress\"); driver diagnostic: turn observation panicked: ...")`; both green with
the patch reversed.

`btree-arena-owners-undropped.patch` makes a whole B-tree's cleanup
(`src/bounded/decode/construction/in_place/btree/cleanup.rs`, `ReleaseArenas`) free its metadata
block without first dropping its four released arenas in place. The block runs no destructor, so
each arena's pending owner, made by its first acquisition, outlives the run:
`tests/owned_physical_failure.rs` `terminal_tree_cleanup_allocates_nothing_in_either_drop_order`
must fail naming `the run's recording is no evidence: Live(4)`. Seen red as the production defect
itself, before the arenas were dropped (the trace case `owned decode BTreeMap<u64, u64>` refused
alike); green with the patch reversed.

`fixture-loss-drops-findings.patch` makes the fixture runner (`tests/resumable/native_harness.rs`,
`every_fixture`) return a lost recording alone, dropping the failures found before it. Two joined
workers each fail fixture 0 and lose a session of 64 event slots in fixture 1:
`an_earlier_fixture_failure_and_a_recording_loss_both_reach_finalization` must fail naming
`each worker returns its earlier failure beside the loss`. Seen red: `(0, 2, 2)` returned against
`(2, 2, 4)`, the finalization naming 2 defects; green with the patch reversed: both earlier failures
and both losses returned, no fixture run after a loss, the finalization naming all 4 and refusing
the recording by `Events`.

`text-continuation-reused-live.patch` marks a preparation's published text continuation for its next
text's initialization without destroying it (`encoding.rs`, `Preparation`'s advance): the next
text's raw initialization writes over the continuation's arenas' and its output's live owners, whose
session references then outlive the run. `every_text_continuation_is_destroyed_before_its_next_text`
(`encoding.rs`, `bound_tests`) finishes the session of a three-text preparation and must fail naming
`the preparation's recording is no evidence: Live(`. Seen red:
`refusing false, cut None: ... Live(9)`, three owners left live by each of the reused continuations;
green with the patch reversed.

`plan-prefix-release-unrecorded.patch` records an owned preparation's incomplete-prefix release as
`Prefix::EMPTY`, the unstarted prefix, instead of releasing it (`encoding.rs`, `Planned`'s
`reclaim_step`). A step after `Done` then takes the incomplete-prefix branch again and admits
`PLAN_TRANSITION` a second time. The shared released-prefix witness (`construction/operation.rs`,
`cuts::every_cut`), run by
`a_plan_records_cleanup_releases_every_capability_and_admits_nothing_after_done`, steps every cut's
record once more after `Done` and must fail naming `a step after Done admitted`, at the first cut
inside the prefix. Seen red: `a plan record, cut Some(0): a step after Done admitted`; green with
the patch reversed.

`window-cleanup-understated.patch` counts the preparation's window arena as one cleanup unit while
it is unreleased (`encoding.rs`, `Preparation::reclaim_remaining`), as a plain-data clear would be.
The window arena holds two typed parts per open cursor, each drained by its own admitted unit
(`Storage::reclaim_step`), so its count is `len + 3`, never one.
`preparation_cleanup_is_bounded_at_every_cut` (`encoding.rs`, `bound_tests`) cancels a nested-map
preparation after every step, cleans it up with each call refused once and then admitted, and must
fail naming `calls remained after call` at a cut that holds open cursors.

`window-malformation-gated-on-finished.patch` gates the preparation's terminal malformation check on
an unfinished preparation again (`encoding.rs`, `Preparation::reclaim_step`). Custody left malformed
when a terminal error finished the preparation is then closed at cleanup entry without invalidating
its session. `malformed_custody_after_a_terminal_error_still_invalidates` (`encoding.rs`,
`bound_tests`) holds a live acquisition with no credit part, marks the preparation finished and
steps its cleanup, and must fail naming
`malformed custody after a terminal error was not invalidated`.

The window custody's mechanism controls, one plant per mechanism, each refused by the witness that
exercises it:

- `window-second-part-skipped.patch` drops the second part a pair append takes (`storage.rs`,
  `Spare::push_pair`). A cursor is then published beside half its pair.
  `cursor_publication_is_whole_and_a_refused_reservation_fetches_nothing` (`encoding.rs`,
  `bound_tests`) counts parts against cursors after every step and must fail naming
  `a cursor without its whole window pair`.
- `window-append-allocates.patch` grows the allocation inside the pair append.
  `pair_append_is_atomic_at_the_reserved_capacity_boundary` (`storage.rs`, `tests`) must fail naming
  `pair append allocated`.
- `window-premature-publication.patch` fetches the root instruction and advances the instruction
  index before the step's admission (`encoding.rs`, `Preparation::advance`). The refused-reservation
  witness above counts the root's fetches across a refused step and must fail naming
  `a refused step fetched an instruction`.
- `window-traversal-skips-part.patch` skips the first old-allocation element of a relocating
  traversal (`storage.rs`, `for_each_mut`).
  `window_custody_is_whole_and_closed_in_order_at_every_relocation_boundary` (`encoding.rs`,
  `bound_tests`, under `hashbrown`) closes the window arena at every growth cut and must fail naming
  `a capability survived the terminal close`.
- `window-end-before-settlement.patch` swaps the terminal close's passes (`encoding.rs`,
  `forfeit_windows`). The same witness must fail naming
  `an acquisition ended before every credit was settled`.
- `window-end-omitted.patch` drops an acquisition instead of ending it (`encoding.rs`,
  `end_window_acquisition`). The same witness must fail naming `each acquisition ended once`.
- `window-remint-on-retry.patch` mints a fresh window acquisition on every retry (`buckets.rs`,
  `BucketCursor::step`). `preparation_repeated_refusal_admits_the_window_exactly_once`
  (`tests/held_credit.rs`) refuses the window's admission four times and must fail naming
  `refusal replaced the credit-free acquisition`.
- `window-wrong-origin.patch` gives a window's credit the performing budget's origin at every spend
  (`buckets.rs`, `BucketCursor::step`). `preparation_continues_a_window_across_families` settles
  under a third family. Its spends then carry an identity of that family, which the refinement
  machine refuses at finalization: the run must fail naming `does not refine the protocol`, the
  machine's refusal in both finalization reports (`settled`'s, and `describe`'s when the run also
  recorded defects, here its checkpoints' `DuplicateBound`). Seen red:
  `observation 247: obligation 4.1 was never admitted`.

`retirement-record-left-unqueued.patch` links a retired record into the scope queue without moving
its custody from `Handle` to `Queued` or publishing the `Queued` custody event (`reclamation.rs`,
`Reclaimer::enqueue`). `a_stopped_decoder_queues_every_record_it_held` (the support crate's
`lifecycle.rs` tests) steps a typed decode until it holds records of its own beside its input's and
retires it as `Retirement::Stopped` through the one orchestration. The queue's removal requires
every record it takes to be `Queued` (`Reclaimer::step`), so the stopped decoder's drain refuses the
first record it removes, before the orchestration's own comparison of the stopped decoder's `Handle`
records is reached; the terminal drain the drop runs refuses it again during the unwind, which
aborts the test's process. The run must end `abnormal_termination`, naming
`custody.get() == Holder::Queued`. A test process killed by SIGABRT is that outcome wherever it is
classified (`outcome::native`, and `outcome::model` for every signal but loom's named stack
overflow, which delegates to it), never an ordinary `failed`; every caller that requires a pass (the
Miri gate's native baseline, the reach map, the budget recorder) refuses it as before. An aborted
process prints no libtest summary, so its report is judged its one test's only when the abort is
classified so and libtest selected and started exactly that test (`controls::alone`); a run ended by
any other signal or exit without a summary is no refusal, and restored-green still requires a
completed summary (`controls::restored`). Seen red: signal 6, the assertion reported twice.

The five `pending-settle-wrong-origin-*` rows run the same patch as `pending-settle-wrong-origin`
through the decode scope's four-family provenance cases (`reclamation/owned.rs`): the grant's write
admitted under a, its release under b, its storage under c, its cleanup under d. Every settlement
lands in a detached family, so a's ledgers record no consumption or forfeit, which each case's
per-family check names first. The patch detaches the origin held admissions store (`Limits::origin`,
which `admit_held_at` keeps) and leaves each acquisition its minting family's origin
(`Limits::acquisition`): `Acquisition::minted` refuses an origin of another family than the identity
it mints, so a patch detaching both is refused at the first bind (`Refused(Unrecorded)`) and never
reaches the obligations the control is about. S1 then names
`A after the resume: held, observed in the slots`. A defect settling into the performing policy's
family cannot be planted: held credit owns its origin and no settlement path receives a budget's
origin.

The proof controls plant defects of the numeric reduction, the head writer and parser, the scalar
profile and the key comparison (register item 4). Each is refused by a Kani harness that states its
obligation from the specification, or, for binary16 and binary32, by an exhaustive native test: a
NaN payload kept (`float-nan-payload-kept`), the binary32 width skipped (`float-f32-width-skipped`),
the binary64 and binary16 validators accepting a reducible value
(`float-f64-validator-accepts-reducible`, `float-f16-validator-accepts-reducible`), a head one byte
longer than its shortest (`head-shortest-one-late`), a parser accepting a non-shortest head
(`head-parser-accepts-nonshortest`), the negative range widened past `i64::MAX` in the one
integer-wire rule every decoder calls, `decode::negative` (`decode-negative-range-widened`), the
canonical NaN's payload changed against the specified `7e00`, which the reference states
independently of the implementation (`float-canonical-nan-payload-changed`), the key order reversed
(`key-prefix-order-reversed`), a turn's window undercharged with ordering unchanged
(`key-window-undercharged`), a first turn short of the quantum (`key-turn-short-of-quantum`), a
resumed turn's first pair left uncompared, refused by the long-key harness
(`key-resumed-pair-skipped`), and `undefined` (simple 23) decoded as `null`, refused by the scalar
profile harness (`decode-simple-undefined-accepted`). A Kani control is judged by the one harness
its row names, checked alone (`tests/gate/src/controls.rs`, `checked_alone`). Before its diff is
applied, `tests/controls.sh` checks that harness on the unmutated copy
(`gate control run baseline`): it must verify alone (`controls::verified`), or the control is failed
by name, its red and green sides never run, since a planted defect in a harness with no verdict on
the commit (no results, the deadline, CBMC out of memory, a failure, a short bound) shows nothing of
the defect. `controls::evidence` requires each Kani control's `baseline.judged` to read `verified`
beside its red and green judgements. `kani-control-baseline-unrequired.patch` drops that
requirement, refused by `a_kani_control_is_evidence_only_over_a_verified_baseline`;
`kani-baseline-no-verdict-accepted.patch` accepts a baseline of any outcome, refused by
`a_kani_refusal_is_judged_by_its_one_harness`.

Every Kani run, a control's and the proof suite's, gives each harness it checks a deadline of
`proofs::DEADLINE_MARGIN` (2, the operator's operational margin) times that harness's expected CBMC
run time (`proofs/expectations.json`, one entry per harness of the census: the milliseconds and
their support, a prediction from evidence, never a measurement copied in as it stands;
`proofs::EXPECTATIONS`, `proofs::selected`). The driver applies each harness's deadline from the
run's policy and refuses a global `--harness-timeout` beside it. Every spawned CBMC run records one
timing record (`solver.execution.json`): its deadline, its duration as integer seconds and
nanoseconds from immediately after spawn to its end (its output read and its exit reaped, the
deadline's detection, or an execution error; compilation, instrumentation, preservation and loop
discovery before it, rendering after), and how it ended: its exit code or its signal, kept apart and
never read as running out of memory; the deadline, with CBMC's last status message and the time of
its termination and reaping measured apart; or the driver's execution error. The gate reconciles
every launched harness's evidence whole, its verdict or none (`proofs::execution`,
`proofs::termination_agrees`): the record must exist, carry the deadline the run's policy gave, and
agree with the report. Only a normal exit, whatever its code (CBMC exits nonzero for a harness Kani
verifies), permits a verification result read from properties, and only it is a completed run. A
signal gives no verdict whatever CBMC printed: the driver reports it as
`CBMC failed: terminated by signal N` without interpreting properties, and the gate requires that
header, a report classified as no verdict, and neither a verification nor a failed-property summary,
so a signalled run never qualifies a proof or a control's detection. A deadline likewise, under its
own header; a launched harness whose report reaches no verdict is refused once its evidence is
validated. The gate then compares a completed run's duration, not the report's rendered time,
against the expectation (`proofs::check_expectations`): equality passes, a nanosecond more fails the
run though it met its deadline. A run killed at its deadline has no verdict. Either outcome shows
that the harness is wrongly sized for its expectation, that the expectation is wrong, or that the
code it checks regressed. An expectation is never raised solely to turn a failed run green: a
correction needs its own justification, the failed run's evidence is kept, and the run is repeated.
Each of these checks is a registered control, its check weakened by one plant and refused by the
test case the plant lets through: `gate-signal-verdict-accepted`,
`gate-verdictless-evidence-bypassed`, `gate-function-scope-claim-unreconciled`,
`gate-discovery-status-unchecked`, `gate-discovery-inventories-uncounted`,
`gate-expectation-milliseconds-only`, `gate-execution-deadline-unreconciled`,
`gate-instance-axis-gap-accepted` and `gate-census-inclusion-unchecked` (`controls/controls.tsv`). A
CBMC run whose results Kani does not use (the deadline reached, an exit or signal without results,
results reported without CBMC's overall status) or that Kani reports unsound (a quantifier the
solver dropped) is no verdict (`outcome::kani_without_verdict`, `Outcome::NoVerdict`), though Kani
counts it among its failures: never a pass, never a control's refusal. A checker killed by a signal,
an empty selection, an incomplete report, or an exit status contradicting the report also provides
no verdict. The run classifier uses the proof suite's per-harness parser to check report
completeness. `kani-no-verdict-judged-failed.patch` reads every explicit no-results report as Kani
counts it; `a_kani_run_is_classed_by_its_summary` and
`every_harness_unchecked_or_misreported_is_named` require each report kani-driver renders for one,
in 0.68.0 and on main, classed as no verdict. The scalar profile harness checks symbolic bytes and
input length, restricting only the head's major type to unsigned, negative or simple (0, 1, 7).
CBMC's symbolic execution does not prune the decoder's dispatch on the major type by that
assumption: run whole, it expanded the byte-string, text, array, map and tagged arms, their
recursion, and the values they build and destroy (in the retained trace, B-tree traversal and
teardown, vector growth and release, key encoding, UTF-8 and NFC checks far outnumber the scalar
arms), until CBMC held 118 GB and the host ran out of memory. Those five arms are functions of their
own in `src/decode.rs`, behavior unchanged, and the harness replaces each with a stub that fails a
check and ends the path (`decode/proofs.rs`, `arm_reached`): a successful verdict is also the proof
that no scalar input reaches any of them. With them unreachable there is no recursion and no loop:
an unwind bound of 1, its unwinding assertions enabled. The harness forgets the returned decoded
value because this property checks acceptance, not destruction; the decoder's own cleanup of a value
it refuses (`UnusedData`) remains part of the checked code. `decode-scalar-reaches-item-arm.patch`
decodes an unsigned head through the tagged-item arm, refused by the stub's check. No proof is
established until the harness produces a successful verdict.

The key comparison harnesses (`bounded/decode/comparison/proofs.rs`) drive a whole comparison for a
constant number of turns, the reference schedule's most for keys of at most 67 bytes
(`TURNS = ceil(67 / 64)`), and fail if it has not completed by then: driven by an open loop to
completion, bounded only by `kani::unwind(68)`, a retained run of the long-key harness expanded the
driver 58 times and the turn's pair loop (`comparison.rs`, `compare_step`) 118 times, to its 67th
iteration each, and did not finish symbolic execution in 30 minutes. The short-key harness, keys of
at most four bytes, takes `kani::unwind(6)`, its loops' most iterations and their exits; its
unwinding assertions stay enabled, so a bound short of a reachable iteration fails it. Measured on
the uncommitted change: the long-key harness verified, 0 of 623 checks failed (5 unreachable), 14.4
s of symbolic execution and 67.7 s of verification; the short-key harness, 0 of 597 (2 unreachable),
15.2 s.

The binary32 test runs the run's layer's domain (`DCBOR_RIGOR`): every pattern under `exhaustive`,
which `run_tests.sh` runs once optimized, and the reduction rules' edges under `fast` (`float.rs`,
`f32_edges`), every developer run's. `float-f32-width-skipped` fails in both, at `0x00000001`, the
least subnormal, the first pattern binary32 holds and binary16 does not.
`f32-edges-high-mantissas-dropped.patch` drops the edge set's high mantissas cleared below each bit,
and the edge set's own reach check (`the_f32_edges_reach_every_reduction_class`) must name 65504,
the greatest binary16, `0x477fe000 is not a fast edge`.

The binary16 conversion controls close each link of the numeric reduction's composed evidence: the
binary64 reduction proved under a conversion contract, the reference classifier proved consistent
with its widening, and the contract checked exhaustively on each production branch of half's
dispatch, the accelerated one natively on an f16c host and the software one under each Miri model.
The gate requires both branch runs, each marker agreeing with the build and `Cargo.lock`, as rows of
its results (`tests/gate/src/conversion.rs`):

- `float-conversion-contract-broken.patch` breaks the conversion contract stub so a held binary16
  value converts one unit off; the binary64 reduction proof must fail, showing that the theorem
  depends on exact conversion of held values.
- `float-classifier-over-permissive.patch` makes the reference classifier name a value binary16 does
  not hold (a NaN); reference consistency must fail.
- `float-classifier-misses-held.patch` makes it miss values binary16 holds (the zeros); reference
  consistency must fail.
- `float-reference-widening-wrong.patch` breaks the reference's subnormal widening; the exhaustive
  contract test must fail, natively and under Miri, showing that it compares the reference widening
  against the real implementation.
- `float-contract-oracle-broken.patch` breaks the contract test's own round-trip oracle; the test
  must fail on the real conversion both natively and under Miri, showing that the oracle runs on
  each branch.
- `float-adapter-round-trip-broken.patch` breaks production's narrowing adapter for one held value
  (1.0); the exhaustive contract test must fail natively and under Miri. It validates the witness at
  the adapter boundary, not half's dispatch.
- `float-classifier-misses-infinities.patch` makes the reference classifier name neither infinity,
  both of which binary16 holds; reference consistency (`every_held_value_is_named`) must fail, and
  the exhaustive test at `0x7c00` ("the reference does not name a held value").
- `reference-infinity-sign-dropped.patch` reduces both infinities to `0x7c00` in the reference
  (`reference::reduce`); its fixtures must fail at `-inf` and the exhaustive test at `0xfc00`
  ("reduction differs from the reference").
- `half-version-stale.patch` names a `half` version `Cargo.lock` does not resolve as the branch
  marker's; `the_branch_marker_names_the_resolved_half` must fail, so the marker the gate reads
  always names the resolved dependency.

The claims are scoped: the reduction is proved under the contract, the conversion's correspondence
is exhaustively checked on each branch, and the production guarantee follows by their composition.
half itself is never proved.

The ledger controls plant defects of the credit ledgers' one update rule (`policy.rs`,
`Ledgers::record`), refused by the Kani harness that holds it to the documented component-wise
checked updates (`bounded::policy::proofs`):

- `ledger-held-part-consumed.patch` counts an admission's held part in C as well; ledger arithmetic
  must fail, and legal-transition conservation with it.
- `ledger-forfeit-consumed.patch` records a forfeit into C instead of F; ledger arithmetic must
  fail.
- `ledger-violation-cleared.patch` lets a later fitting event clear the violation flag; ledger
  arithmetic's stickiness check must fail.
- `retained-forfeit-unrecorded.patch` makes a held obligation's forfeit (`bounded.rs`,
  `Retained::forfeit`) take its remaining work and record nothing into its origin; conservation's
  induction step (`every_legal_transition_preserves_conservation`, "legal transitions conserve: A =
  C + F + H") must fail on any forfeited obligation.
- `ledger-delta-hides-violation.patch` clears a delta's violation when the earlier snapshot was
  already violated (`Credits::checked_sub`); the delta harness's "a delta taken at or after a
  violation shows it" must fail.
- `ledger-violated-reported-conserved.patch` ignores the violation flag in
  `Credits::conserved_with`; "a violated ledger is never reported conserved" must fail.

Conservation is proved over legal transitions only. The invalid ones are refused elsewhere:
`Retained` settles exactly what it holds, by value, and the refinement machine refuses an
over-settled or twice-settled obligation as overdrawn (`tests/refinement`,
`an_over_settled_or_twice_settled_obligation_is_refused`).

The recurrence controls plant defects of the counts the arena and B-tree bounds rest on, each
refused by a Kani harness against an independent reference (`bounded::growth_proofs`,
`bounded::encoding::proofs`):

- `grown-capacity-from-empty.patch` grows an empty arena to two, not four (`bounded.rs`,
  `grown_capacity`). The growth rule's exactness, the recurrence's step from the empty arena and the
  closed form of `owned_growth` must each fail: the step proof is seen red against the production
  rule, not only against its own model.
- `growth-one-too-many.patch` counts a full arena as needing one more growth (`owned_growth`); the
  closed forms of `owned_growth` and of `storage_growth`, which composes it, must fail.
- `storage-growth-releases-miscounted.patch` counts one release too few per retained arena
  (`storage_growth`); its closed form must fail.
- `growth-base-case-nonempty.patch` gives the harness's closed form a capacity of four before any
  growth (`growth_proofs.rs`, `closed`); the base case, "no growth, no counts", must fail, so the
  reference is not trusted unchecked.
- `tree-height-base-off-by-one.patch` starts the height recurrence at 10, not `m(2) = 11`
  (`encoding.rs`, `tree_height`); a ten-entry tree is given two levels, and the reference's least
  count must fail.
- `levels-off-by-one.patch` adds one level to `floor(log2 n) + 1` (`encoding.rs`, `levels`); the
  bracket must fail.
- `tree-height-reference-off-by-one.patch` makes the harness's reference least count one too many
  (`encoding/proofs.rs`, `fewest`); its base, "the recurrence starts at m(2) = 11", must fail, so
  the reference is not trusted unchecked.

The closed form of `storage_growth` is a formula over the retained arena's per-growth constants
(`storage.rs`: four writes of at most a quantum, a staging block of at most a quantum, two releases
per growth). Its correspondence with a real arena's admissions is held by
`bounded::decode::storage::tests::every_growth_admits_exactly_its_bound` over its stated count
domain: checked evidence there, not proved. Beyond that domain the correspondence rests on the
transition argument in that test's documentation, each growth's steps read from `storage.rs` and
related to one step of the recurrence plus a fixed overhead: an argument reviewed against the
source, not checked by any harness.

The whole-operation controls plant defects of six operations' bounds, each refused by a Kani harness
over its stated domain:

- `emit-bound-gaps-uncounted.patch` leaves the segments that header gaps end early unpriced
  (`writer.rs`, the emission terms' `of`); the emission no longer completes within its bound's steps
  (two gaps, two encoded bytes: five units against four, derived from the source, not observed).
- `header-bound-validation-unpriced.patch` prices the header validation's bytes at zero
  (`header.rs`); the cursor's admissions exceed its bound.
- `preparation-bound-plan-unretained.patch` charges the published plan nothing retained
  (`encoding.rs`, `encode_bound`); every successful encoding keeps its plan arena's permit, so the
  retained check must fail.
- `decode-bound-arena-halved.patch` prices each document arena entry at half its layout
  (`decode/cursor.rs`); the shared parser retains more arena storage than its bound allows.
- `text-bound-buffers-unpriced.patch` omits normalization allocation requests from the shared parser
  bound (`decode/cursor.rs`, `RetainedPlace::Normalization`). A text the quick check cannot prove
  normal (`e` and U+0301, three bytes) requests the shared text continuation's buffers, so the
  request check must fail.
- `string-retained-unpriced.patch` counts the string decode's published string as retaining nothing
  (`string_cursor.rs`, its bound); the string harness's "the string decode's string retains no more
  than its bound" must fail.

`owned-output-request-unpriced.patch` prices the owned write's output request at nothing
(`writer.rs`, `EmitTerms::owned`); every other emission term is work alone, so the owned-emission
harness's "the owned write requests no more than its bound" must fail on any non-empty plan.

Two controls plant a step that changes its cursor before its admission, so a refused step keeps the
change the `Resumable` contract forbids:

- `header-finished-before-admission.patch` marks the header cursor finished before its validation is
  admitted (`header.rs`); refused there, its position (`next_work` gone) differs, and the header
  harness's "a refused step changes nothing the cursor holds" must fail.
- `string-inspect-advanced-before-admission.patch` moves the string decode's phase past its
  inspection before admitting it (`string_cursor.rs`); refused there, the decode's position (its
  phase) has moved, and the string harness's "a refused step changes nothing the decode reports"
  must fail.
- `gap-passed-before-admission.patch` passes a header gap before its unit is admitted (`writer.rs`,
  `PlanView::segment`); refused there, the emission position has moved, and the emission harness's
  "a refused unit moves nothing" must fail.

The refusal controls plant a policy refusal swallowed where it must propagate, one site per harness
that schedules a refusal at any one attempt and any one request (`proof_budget.rs`,
`Counting::scheduled`):

- `reserve-refusal-swallowed.patch` returns `Ok` from `Owned::reserve` when its allocation request
  is refused (`bounded.rs`), forfeiting the growth's credit and growing nothing; the decode's arena
  push then completes, and the decode harness's "a refused decode returns its refusal" must fail.
- `validation-pass-refusal-swallowed.patch` ignores a refused comparison pass in the shared parser
  (`decode/cursor.rs`, `TEXT_CHECK`). Comparison proceeds after foreground refusal, and the
  validation harness's refusal check must fail.
- `segment-refusal-swallowed.patch` emits a segment whose admission was refused (`writer.rs`,
  `PlanView::segment`); publication returns its encoding, and the preparation harness's refusal
  check must fail.

Emission is bounded over plans of at most 130 bytes and two gaps, the header over inputs of at most
nine bytes, preparation over roots of at most two leaves (integers of any value, byte strings and
texts of at most two bytes), decoding over inputs of at most four bytes at nesting limits up to two
under both text policies, and strict validation over texts of at most six bytes. Each failing
assertion above is derived from the source, not observed.

The retained text encoder's premise of the preparation bound is a native exhaustive test, not a
harness:
`bounded::text_cursor::tests::every_alphabet_text_is_encoded_within_its_bound_at_every_refusal_and_cancellation`
runs every text of up to five bytes over the alphabet that holds each shape entry once, unrefused,
refused once at each attempt and at each request, and cancelled before each step. Checked there, not
proved. `text-cleanup-output-kept.patch` keeps the encoder's output permit past its cleanup
(`text_cursor.rs`, `reclaim_step`); a text cancelled after its output is allocated still holds it
when cleanup reports done, and the test's release check must name it.

The dispatch-depth controls plant defects of the two depth checks (`reclamation.rs`,
`admitted_depth` and `Depth`):

- `standalone-depth-unchecked.patch` removes the static check from `Standalone::new`; the
  compile-fail fixture `standalone_depth_beyond_limit.rs`, a root declaring one past
  `MAX_DISPATCH_DEPTH`, must then compile, which trybuild reports. The check at
  `Reclaimer::allocate` is the same definition and is not removed.
- `depth-unchecked.patch` makes the run-time comparison against the root's declared depth always
  pass (`Depth::descend`). A binding declaring one level and dispatching its scalar as a part then
  builds and is cleaned past its declaration, and each of the two tests must fail by name
  (`a_binding_understating_its_depth_is_refused_on_build`, `..._on_cleanup`): the build case at its
  refusal check, the cleanup case at its own.

`scope-end-in-place.patch` drops an input task's scope reference in place inside its cleanup
(`input.rs`, `release_scope`) where it must defer it. The release-site census
(`every_scope_reference_end_is_classified`, a syntax walk over `owned.rs`, `input.rs` and
`operation.rs` against one table of every site, its function and whether it runs inside a cleanup
step) must name the new site as unlisted. Implicit drops have no site; the nesting oracle in
`drain_terminally` aborts any test that starts a drain inside another.

The census identifies a site by its module, its function and the full tokens of its impl's self type
and trait, so a same-named function of another impl, or of a same-named type in another module, is a
distinct site. Three controls plant a scope reference release the table does not list, each named by
the census's own fault text:

- `scope-release-extra-site.patch` adds a second `release_reference` to `process`:
  `owned process release_reference: x3, the table lists x2`.
- `scope-release-other-impl.patch` adds one to `OwnedRecord`'s `drop`:
  `unlisted: owned <OwnedRecord < '_ , T , A > as Drop>::drop release_reference x1`.
- `scope-release-same-name-impl.patch` moves the owner's release out of `DecodeOwner`'s `drop` into
  the `Drop` of a same-named type in a nested module `twin`: the moved site is
  `unlisted: owned <twin :: DecodeOwner < A > as Drop>::drop release_reference x1`, a site a census
  keyed by the last identifier alone would read as the listed one.

`deferral-inline-drop.patch` releases a scope reference in place where cleanup must defer it
(`reclamation/owned.rs`, `reclaim_under` at `Done`).
`retirement_into_abandoned_scopes_never_nests_a_drain` abandons every scope with its records still
held, checks the pending chain through each scope's outstanding count, then retires the holders
forward and in reverse while measuring the most terminal drains active at once; under the patch a
drain releases the next scope's leaf in place and drains that scope inside itself, and the invariant
"at most one terminal drain active" must fail.

`depth-not-restored.patch` leaves the cleanup level raised after a dispatch returns
(`reclamation.rs`, `Cleanup::descend`).
`successive_siblings_each_enter_the_level_after_their_parents` dispatches two resource-free siblings
under one capability declaring two levels; the second is refused at its parent's level and the test
must name it. No scope, record or permit is held, so the control leaves nothing unreclaimed.

The deferral controls plant defects of the scope worklist's processing (`reclamation/owned.rs`,
`process`), each against `several_handles_of_one_scope_released_in_one_step_are_all_performed`,
three references of one abandoned scope deferred in one step:

- `deferral-one-release.patch` performs one release where `n - 1` are owed; the count still clears,
  one reference leaks and the scope block is never freed, which the test's release check must name.
- `deferral-all-releases-first.patch` performs all `n` releases before the count is cleared; the
  last frees the block and the clear that follows touches freed memory, which Miri must report under
  both aliasing models.

The abandoned-scope controls plant defects of an abandoned scope's shared custody
(`reclamation/owned.rs`, `ScopeRef::observe_abandoned` and the scope's dispatch unit), each against
`an_abandoned_scope_is_reported_once_by_its_handles_under_its_owner`, two record handles observed
after their scope's authority is dropped. Each must fail naming "the abandoned scope block, reported
once under its owner":

- `abandoned-scope-unreported.patch` stops a record handle's observation at its record, so no handle
  reports the scope block it keeps alive; in a recorded run the refinement machine names the block's
  permit missing at that checkpoint.
- `abandoned-scope-reported-twice.patch` removes the sink's `shared` gate, so every handle reports
  the block; in a recorded run the collector refuses the capture as `DuplicatePermit`.
- `abandoned-scope-owner-misattributed.patch` writes the dispatch unit with no owner, so the block
  is reported in a group no stored owner names; in a recorded run the collector refuses the capture
  as `Unowned`.

`record-payload-custody-unobserved.patch` stops a record's observation at its block's permit
(`reclamation.rs`, `Record::observe_custody`, which every holder of a record calls, its handle and
the queue alike), so a payload holding other records reports none of them. The same witness's
grouped observation of the holder's custody, taken before the drain, must fail naming "the holder's
custody does not report its three held records".

The unsafe-impl census (`tests/unsafe_census.rs`,
`every_unsafe_impl_of_a_governed_trait_is_listed_and_names_its_obligations`) governs every public
unsafe trait an implementer upholds for the engine: each trait's `# Safety` section labels its
obligations (`UNSAFE_TRAITS`), every shipped impl, the derive's generated ones included, is listed
(`UNSAFE_IMPLS`), and its `// SAFETY:` comment names each label. Two controls plant a gap the census
must name:

- `reclaim-safety-count-unnamed.patch` drops the `count` justification from the scalar bindings'
  `Reclaim` SAFETY comment (`in_place/scalars.rs`):
  `unsafe impl Reclaim for macro_rules! scalar: its SAFETY comment names no ["count"]`.
- `derived-variants-unlisted.patch` removes the derive's generated `Variants` impl from the listing:
  `unsafe impl Variants for expand: not listed`.

`deferral-clear-unchecked.patch` replaces the compare-exchange from 1 to 0 in `process` by a store.
A deferral another thread makes between the load and the store is then cleared without its release,
so the scope block outlives the drain. The concurrent model `deferral_races_processing`
(`src/sync/models.rs`), whose workers reclaim records of an abandoned scope in place, must fail in
some interleaving under loom and under shuttle: "deferral racing processing: a record or the scope
outlived the drain".

Overstated declarations are sound and kept: the derive declares five levels more than it dispatches
per derived level, for the stack frames the dispatch count does not see; `Parsed` one, for its input
handle chain's frames; `Option` and `StableOption` one each, which no frame accounts for, kept for
the declarations composed from them. Each margin is stated beside its declaration and pinned exactly
by one of two censuses, whose tests are source-reviewed here: the bindings' (`in_place.rs`,
`tests::adversarial`, `every_bindings_declaration_exceeds_its_dispatch_by_its_recorded_margin`,
through the standalone driver: 0 for the leaves, sequences and tree, 1 for the options, 5, 10 and 15
for derived records one, two and three levels deep, 5 for a derived enum) and the records'
(`construct.rs`, `depth`, `every_records_declaration_exceeds_its_dispatch_by_its_recorded_margin`,
through their public steps: `Parsed` 1, `Constructed` 0 by its value and 1 by its document,
`Planned` 0). A change in either direction fails:

- `derive-depth-understated.patch` makes the derive's declaration its deepest field's and 5, not 6
  (`dcbor-derive/src/construction/in_place.rs`); the bindings' census must fail at its first derived
  fixture, `Scalars: declared 6, measured 2`.
- `parsed-depth-margin-changed.patch` makes `Parsed` declare one level more over its input chain
  (`parse.rs`); the records' census must fail at its first case, `Parsed: declared`.
- `constructed-depth-overstated.patch` makes `Constructed` declare one level over its value's
  (`construct.rs`); the records' census must fail at `Constructed, its value: declared`, and
  `a_construction_suspended_at_its_declared_depth_drains_terminally`, whose terminal drain reaches
  the true depth only, must keep its finding "the terminal drain's deepest level".

The CDDL controls plant defects of the CDDL the derives emit, each detected by
`tests/cddl/tests/correspondence.rs` `every_fixtures_cddl_admits_exactly_what_its_decoders_accept`,
which runs every fixture's generated domain through the symbolic decoder, the bounded decoder where
the type has one, and the independent validator (`cddl`, pinned `=0.10.7`), and names each
disagreement by its kind and item:

- `cddl-optional-rendered-required.patch` renders every derived map member required
  (`dcbor-derive/src/cddl.rs`, `member`). A record whose optional field is absent is accepted by
  both decoders and refused by its CDDL: an optionality divergence on `key 2 removed`.
- `cddl-key-off-by-one.patch` renders every member's key one past its own. Every valid sample is
  refused by its CDDL: a domain divergence on `valid`.
- `cddl-tag-omitted.patch` renders a tagged type's rule without its tag. The item with the tag
  stripped is admitted by the CDDL and refused by both decoders: a tag divergence on
  `tag 40000 stripped`.
- `cddl-unknown-keys-forbidden.patch` closes every open derived map to the keys no field names
  (`src/cddl.rs`, `map`). A record with an unknown key is accepted by both decoders and refused by
  its CDDL: an unknown-key divergence on `unknown key 99 added`.
- `cddl-closed-keys-admitted.patch` opens every closed derived map (`#[cbor(closed)]`) to the keys
  no field names (`src/cddl.rs`, `map`). A closed record with an unknown key is refused by both
  decoders and admitted by its CDDL: an unknown-key divergence on `Sealed`'s `unknown key 99 added`.
- `cddl-range-one-too-wide.patch` renders every integer range one past its maximum (`src/cddl.rs`,
  `integer!`). `Record`'s `u8` field replaced by `u8::MAX + 1` is admitted by its CDDL and refused
  by both decoders: a domain divergence on `key 1 > replaced by u8::MAX + 1`.
- `cddl-domain-tag-kind-dropped.patch` removes the foreign-tag value from the mutation domain's
  kinds (`tests/cddl/src/lib.rs`); the domain's own check,
  `the_domain_holds_every_kind_of_mutation_a_control_targets`, must fail naming the missing
  `replaced by tag 2 around a byte string` item, so a control's item cannot silently leave the
  domain.
- `cddl-size-dropped.patch` renders a fixed-length byte string (`FixedBytes`, `src/fixed_bytes.rs`)
  as any byte string, without `.size N`. `Digest`'s item with a field one byte longer is refused by
  both decoders and admitted by its CDDL: a domain divergence on `key 0 > a byte longer`.
- `cddl-domain-length-kind-dropped.patch` removes the longer byte string from the mutation domain
  (`tests/cddl/src/lib.rs`, `mutate`); `the_domain_holds_every_kind_of_mutation_a_control_targets`
  must fail naming the missing `key 0 > a byte longer` item.

The correspondence holds over the generated domain only: its evidence class is checked, never
proved.

The schema controls plant defects of what a type declares of the wire it accepts:

- `typed-decode-profile-ignored.patch` makes a typed decode parse under every document's profile
  (`Options::UNRESTRICTED`) instead of its type's (`construct.rs`, `TypedDecoder::new`). A
  `Vec<u64>` holding an unproven text then reaches construction, refused there as the wrong type:
  `the_typed_decode_runs_under_its_types_wire_profile` must fail with "the parse of a type without
  text admitted unproven text".
- `fields-closed-key-skipped.patch` makes the bounded field engine skip a closed record's unknown
  key as an open record's (`fields.rs`, `Search`). The symbolic decoder still refuses it:
  `a_closed_record_refuses_every_key_no_field_names` (`tests/derive.rs`) must fail with "between the
  fields: the bounded decoder".
- `fixed-copy-unadmitted.patch` makes a fixed-length byte string's bounded binding write each copy
  without admitting it (`in_place/fixed_bytes.rs`, `build_step`).
  `a_fixed_byte_string_copies_every_byte_once_and_allocates_nothing` (`tests/reclamation_owner.rs`),
  whose units are derived by hand from the rule, must fail at its first length with "FixedBytes<0>:
  the bind, 1 copies of 0 bytes".
- `fixed-length-unchecked.patch` makes the same binding accept a byte string longer than its type's,
  copying the first `N` bytes. The symbolic decoder still refuses it:
  `a_fixed_byte_string_is_certified_its_transitions_legal_and_within_its_cost` must fail at the
  empty type with "FixedBytes<0> was built from".

The accounting controls plant defects of the accounting core's axioms (`src/bounded/policy.rs`,
`Authority`), of its cleanup admission seam, and of the shared governance built on it
(`src/bounded/governance.rs`). Shared obligations run for both policies in
`bounded::policy::conformance`; policy-specific witnesses remain in
`bounded::policy::tests::authority` and `bounded::governance::tests`. The
[conformance contract](../../docs/policy-conformance.md) describes the adapters and coverage. The
registry names each exact instantiated test:

- `authority-cleanup-total-refuses.patch` restores checked cleanup addition in
  `Authority::plan_reclaim`. Both policies' `cleanup_never_refuses_for_its_own_total` must fail with
  "a cleanup unit was refused for its total".
- `authority-turn-raises-lifetime.patch` lets a running turn admit past the lifetime allowance
  (`Authority::plan_work` skips `Ceilings::foreground_after`), the conflation of a turn with the
  lifetime ceiling the core removes: `turns_never_raise_lifetime_authorization` must fail with
  "turns raised the lifetime allowance".
- `authority-refusal-commits.patch` commits the lifetime total before the plan's checks
  (`Authority::work`), so a unit the turn refuses is counted: `a_refused_admission_commits_nothing`
  must fail with "a refused unit committed".
- `authority-quantum-is-allowance.patch` takes the turn's allowance for the quantum, so a turn
  granting nothing refuses an admissible unit as impossible instead of deferring it:
  `the_quantum_bounds_a_unit_and_the_allowance_bounds_a_turn` must fail with "left:
  Err(QuantumTooSmall)".
- `authority-unrecorded-grant-kept.patch` keeps a recorded grant's live reservation before the
  session grants its permit record (`Limits::admit`), so a grant refused `Unrecorded` keeps the
  capacity and raises the peak: `an_unrecorded_grant_keeps_nothing_it_reserved` must fail with "an
  unrecorded grant kept what it reserved".
- `cleanup-lifetime-gated.patch` holds a cleanup admission (`Authority::plan_reclaim`) to the
  foreground's lifetime work ceiling, so cleanup cannot complete once the foreground is spent:
  `cleanup_is_never_refused_for_the_foreground` must fail with "cleanup was refused for the lifetime
  allowance".
- `cleanup-deadline-gated.patch` lets the deadline refuse cleanup as it refuses the foreground
  (`Limits::admit`): `cleanup_is_never_refused_for_the_simulated_deadline` must fail with "cleanup
  was refused for the deadline".
- `cleanup-charged-foreground.patch` makes the cleanup capability (`Cleanup`, `reclamation.rs`)
  admit its units as the policy's foreground work:
  `a_unit_under_the_cleanup_capability_is_charged_as_cleanup` must fail with "cleanup was charged to
  the foreground".
- `history-reclaim-as-work.patch` stores a cleanup unit's call under the work kind (`codec.rs`,
  `encode`), so the history reads it back as foreground work: `the_history_names_each_units_account`
  must fail with "a cleanup unit was recorded as foreground work".
- `governor-operation-commits-first.patch` commits an operation's plan before its group decides
  (`OperationBudget::admit`), so a group refusal commits the operation's unit:
  `the_group_work_ceiling_is_aggregate` must fail with "a refused unit committed".
- `governor-flag-ignored.patch` takes the group's admitting flag whatever holds it
  (`Group::admitting`), so a contended admission is admitted:
  `a_contended_group_admission_commits_nothing` must fail with "left: Ok(())".
- `governor-permit-group-unreleased.patch` drops a governed permit without releasing the group's
  live storage (`GovernedPermit::drop`): `live_storage_is_held_at_both_levels` must fail with "left:
  (8, 0)".
- `governor-storage-refusal-kept.patch` never returns a pending reservation (`Reserved::drop`, the
  one storage implementation, `policy.rs`). Both policies' `a_later_refusal_returns_the_reservation`
  must fail with "a later refusal kept the reservation": recording refuses the Limits grant, and
  group capacity refuses the governed grant.
- `governor-peak-raised-on-refusal.patch` raises the peak when a reservation is made
  (`Storage::reserve`), before every level grants the request: both instantiations of the same
  late-refusal test must fail with "a later refusal raised a peak".
- `governor-cleanup-gated.patch` holds the group's cleanup commit to its lifetime work ceiling
  (`OperationBudget::reclaim`): `cleanup_is_never_refused_for_either_ceiling` must fail with
  "cleanup was refused for a lifetime ceiling".
- `governor-terminal-group-uncounted.patch` admits a terminal policy's units without counting them
  on the group (`Operation::count_terminal`):
  `a_terminal_policy_counts_its_cleanup_and_allocates_nothing` must fail with "terminal cleanup went
  uncounted on the group".
- `governor-terminal-operation-uncounted.patch` admits them without counting them on the operation:
  the same test must fail with "terminal cleanup went uncounted on the operation".
- `governor-group-cancellation-unobserved.patch` reads only the operation's own cancellation
  (`Operation::cancelled`): `a_cancellation_is_sticky_and_spares_cleanup` must fail with "a group
  cancellation was not observed".
- `governor-cancellation-gates-cleanup.patch` holds cleanup to the operation's standing
  (`OperationBudget::reclaim`): the same test must fail with "cleanup was refused for a
  cancellation".
- `governor-allocation-standing-unchecked.patch` admits a request whatever the operation's standing
  (`OperationBudget::allocate`): `a_monotonic_deadline_refuses_foreground_and_spares_cleanup` must
  fail when a request past the deadline is granted, "unwrap_err()`on an`Ok` value".
- `ascii-rule-widened.patch` admits U+0080 as ASCII (`ascii_text.rs`, `first_non_ascii`):
  `the_ascii_range_is_exactly_below_u_0080` must fail with "U+0080 was accepted as ASCII".
- `ascii-wire-normalizing.patch` declares an ASCII text's wire profile strict
  (`in_place/checked.rs`, `InPlace::WIRE`), so a text the quick check cannot prove is normalized and
  reaches the binding: `an_ascii_text_decodes_quick_only` must fail with "an unproven text reached
  an ASCII text's binding". Under its own control, `ascii-wire-normalizing-parse`, the same diff is
  observed at the parse: `an_ascii_text_is_decoded_under_quick_checks_alone` must fail with "an
  ASCII text's parse normalized an unproven text".
- `authority-share-unclamped.patch` leaves a share's live ceiling above its family's:
  `no_ceiling_is_raised_by_a_builder_or_a_share` must fail when a request beyond the family's whole
  ceiling is granted, "unwrap_err()`on an`Ok` value".
