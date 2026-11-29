# FREEDOM native Android lab v2

FREEDOM can take one approved synthetic repair through diagnosis, a constrained proposal, a file change, independent testing, and delivery. This release verifies that path on unprivileged Linux. The Android worker is awaiting disposable commissioning. The current deployment decision for the Samsung is **HOLD**.

## Luna's next action

Download `FREEDOM_Native_v2.zip` and use the existing authenticated GitHub CLI from the same Termux session that published the previous lab. This one command uploads the release to the public emulator lab and prints the matching Actions run URL.

```sh
python -I -S -B ~/storage/downloads/FREEDOM_Native_v2.zip publish
```

The command itself authorizes publication to the fixed `freedom-native-app-v2` branch. The phone runs Python's ZIP reader and the GitHub publisher only. GitHub runs the emulator. Repeating the command recognizes identical published contents and looks up the same run. An unrelated existing branch stops publication. The archive also supports `verify` for an offline integrity check. Compare the archive SHA-256 with the digest supplied with the download.

Luna should return the run URL. In its log, collect `FREEDOM_PHASE` for the two domains before and after reboot, `FREEDOM_ALIAS_AUDIT`, `FREEDOM_HOST_BOOT` and `FREEDOM_FINAL`. If a phase cannot start, collect `FREEDOM_PHASE_BLOCKED`. The legacy gate and both Android contexts must pass for x86 clearance. Hold the Samsung until the separate matching-ARM test and installation review also succeed.

## What the previous run established

Android 15 booted native Termux CPython 3.14.10 as UID 10209 in the x86-64 emulator. In the `runas_app` process, the source file was owned by that UID, mode 0600, on the same device as its parent. Toybox `ln` returned 1 with “Permission denied”. A second ordinary libc link call returned errno 13, `EACCES`. A counted two-link inode was never created. The logs establish the permission denial. Attribution to a particular kernel or SELinux rule needs a matching observation.

A separate failure occurred in 49 of 91 Android unit tests. The supervisor opened `/` for directory reading while trying to reach app-private storage. Those tests stopped during setup. The other 42 completed. The Linux job in that same run passed its 91 worker tests, nine release tests, non-root PTY and checker trace from startup through exit. It observed zero network syscalls and zero unexpected child processes for the previous checker build.

The source archive and all 42 Git blob IDs matched the tested parent commit `d61113bf0d454613b9f671f398880707439abba1`. The logs and hashes are preserved in `evidence/run-46120855724.txt` and `evidence/source-provenance.json`. [Original diagnostic run](https://github.com/jaqenhghar77777-dev/freedom-android-emulator-lab/actions/runs/46120855724)

## Verified in this release

| Executed on unprivileged Linux | Observed result |
| --- | --- |
| Worker, Bridge, custody and recovery | 91 tests passed |
| Directory access, diagnosis, reusable approvals, scheduler registration responses, proposal interchange and local search | 27 tests passed |
| Installation evidence gates | 13 tests passed |
| Android harness and recovery logic | 14 host tests passed |
| GitHub publisher exercised against real local Git objects and refs | 10 tests passed |
| Original v0.3 regression suite from the supplied package | 42 tests passed separately |
| Real Linux PTY | Goal submitted, one confirmation, scheduled entry processed the proposal, upload failed, later poll returned the sealed report, duplicate poll made no edit |
| Synthetic program | 2/5 to 5/5 supplied cases and 55/405 to 405/405 exhaustive cases |
| Exact committed module | SHA-256 `a7bd68acaf1f016f0c0dfdbcb0bd71ee90274d4d5afc647aad87324426c9f8dc` |
| Exact stored and returned envelope | SHA-256 `d8876c9fb0af679ac686d9f3f0c765a6b3c91e2b2b08cd74e6ad5182e39608dc` |
| Independent syscall observation for this build | This host denied PTRACE_TRACEME for both checker modes. The CI workflow runs both traces again. |

The demonstration generated its own proposal from ten public examples. A bounded local expression search evaluated 1,880 candidate expressions, finding 737 distinct output patterns. It proposed `min(cap, max((d + x), 0))`. A separate CPython process checked the candidate and the file after commit against all 405 input combinations. A second regression used the same search to learn subtraction from different examples. The search runs only in the offline lab. Live operation uses the existing free Nemotron route.

The fixture labels appear in the grant, report and evidence. This release made zero provider calls. The supplied real Nemotron receipt 010 used the earlier five-choice format. A new Nemotron program, its native Android commit and a scheduled GitHub delivery are still open. The standalone host has no Android SDK/emulator or KVM. The attached GitHub integration returned HTTP 403 on the first source-blob write. The publisher provides the authenticated handoff.

## The phone worker

The installed system consists of `phone.py`, `worker.py`, `custody.py`, `checker.py` and `scheduled.sh`. Everything under `ci/`, the publisher, local expression search and fixture transport are development tools. The runtime is native Termux Python plus the existing Bridge and Termux job scheduler.

1. Luna submits an ID and goal label with the registered bounded-adjustment policy. Only the synthetic contract for `adjusted(x,d,cap)` is available. The ID starts with `freedom-v10-c-` and takes 8–24 lowercase alphanumeric characters. The remote task itself grants no execution authority.
2. Local `review-next` opens the actual starting file and protected examples, runs the isolated diagnostic checker, and displays its three observed failures, the exact prompt, file hashes and inode identities, sole editable path, maximum edit count, provider, expiry and outbound report path. One TTY confirmation grants one free inference and at most one edit for one hour. Declining or closing the review can be resumed on a complete, byte-identical unapproved request. A partial or altered workspace stays quarantined.
3. The scheduled `once` command rechecks the raw inbox bytes and grant. The supervisor takes the original Bridge lock, uses its shared battery check and three-attempt daily quota, verifies that the existing OpenRouter key is eligible and the exact model prices are zero, and writes the inference claim before the request. The sole model is `nvidia/nemotron-3.5-lightning:free`, with provider fallbacks disabled. The original Bridge source is verified against SHA-256 `73f0b8a71232edcdaefdf145e3d4c79c240e7f68c3facad50689afb07081d681`.
4. A proposal is a JSON array of up to 31 postfix tokens. It can combine `x`, `d`, `cap`, `zero`, `add`, `sub`, `min` and `max`. The trusted renderer produces a single return expression in `work/adjust.py`. An independent AST validator reconstructs canonical source before compilation. Runtime inputs are bounded integers. The checker accepts source bytes on stdin, starts with an empty credential environment and closed extra descriptors, and has no plugin or tool interface.
5. The supervisor checks the baseline and candidate, rechecks their identities and protected files, fsyncs the candidate, atomically replaces the one file, reads it back and tests the committed bytes. The report binds the measured investigation to the task, grant, receipt, original bytes, resulting bytes, protected tests, counts and diff. A returned seal requires an exact GitHub readback before marking delivery.

### Files, credentials and interruptions

Android traversal starts at the fixed OS-assigned Termux home. The authority comes from the literal package-private prefix. Every component beneath it is opened relative to a pinned descriptor with directory and no-follow flags. The worker checks ownership, writable permission bits, names and device/inode identity. The selected private root must be mode 0700. Source and protected test files must be owned regular files, mode 0600, with link count one. A caller's HOME, writable directories, symlink paths and shared-storage locations confer no authority. The model cannot choose a pathname.

The operating system, app UID, installed supervisor and operator are trusted. Another hostile process with the same UID could alter files or read Bridge credentials. The hash seal is a byte-integrity record under that trust model. Arbitrary projects, arbitrary Python, shell commands, plugins, OpenCode and PRoot remain outside the approved scope. The daily phone supplied no development credentials. The reporter and model broker run in the trusted parent.

| State or observation | Action |
| --- | --- |
| Passing committed bytes and protected cases | Seal PASS with the exact tested hashes |
| Candidate fails testing or approved workspace drifts | Seal FAIL and retain the workspace |
| Expired grant, withdrawn task or out-of-grammar proposal | Seal ABSTAIN |
| Prior unsealed edit claim or uncertain provider attempt | Seal OUTCOME_UNKNOWN and quarantine |
| Sealed report, missing upload acknowledgement | Resend exactly the stored bytes and compare remote readback |
| Conflicting remote report, damaged grant or corrupt seal | Pause that mission for inspection |

An unsealed edit claim never triggers another edit. A new coding attempt needs a new ID and approval. The worker does not automatically rewrite history after an uncertain commit. The original Bridge retains its separate receipt under `outbox/v10-<id>.json`. The coding report uses `outbox/<id>.json`.

## Reproduce on disposable Linux

Use an unprivileged account, Python 3.10+ and Git. The worker and tests use Python's standard library. From the unpacked release, run the following.

```sh
sha256sum -c SHA256SUMS
python3 -I -S -B test_finish.py
python3 -I -S -B test_native.py
python3 -I -S -B ci/release_checks.py
python3 -I -S -B ci/test_harness.py
python3 -I -S -B ci/test_publish.py
python3 -I -S -B ci/tty_host.py
python3 -I -S -B ci/verify_evidence.py
python3 -I -S -B lab.py
```

For a fresh export, run `python3 -I -S -B lab.py export /absolute/path/to/new-directory`. Mission IDs, file identities and issue times make seals specific to that run. For a byte-identical ZIP of this published evidence, run `python3 -I -S -B ci/pack.py /absolute/path/to/new.zip`. On a disposable host with working unprivileged strace, run `ci/observe.py` with isolated Python in its default mode and with `diagnose`.

### Verify an exported real proposal independently

The supplied `examples/inbox/freedom-v10-c-example01.json` is a canonical tool-free request. For a separately approved proposal-only experiment, an authorized mailbox writer can generate fresh bytes with `python3 -I -S -B phone.py emit freedom-v10-c-proof0002` and submit them through the existing v1 workflow. The existing phone approval, free eligibility checks and receipt transport apply. This optional path needs no coding installation on the Samsung.

On a disposable host, use the exact task, receipt and SHA-256 values independently obtained from the approved run.

```sh
python3 -I -S -B prove_proposal.py task.json TASK_SHA256 receipt.json RECEIPT_SHA256
```

The verifier binds the receipt to its registered task, reruns the measured diagnosis, validates the proposal and checks its canonical Python bytes. It grants no permission and writes no project. A PASS here proves the supplied program's behavior. Provider provenance depends on the origin of the exported receipt. A fixture can also pass this verifier and is explicitly marked as such in the distributed evidence.

## Disposable Android acceptance and later installation

The public workflow uses the pinned Termux APK and pinned Actions revisions. A fixed host driver checks one non-root emulator, API/ABI and package identity. It stages fixed test files with Android's debug `run-as`, then tests once in that domain and once through the foreground Termux terminal. It injects only one of two literal local launcher paths into a confirmed foreground Termux activity. There is no external command service. Each result includes the actual process domain, architecture, phase and fresh run nonce. Only a matching, complete result is eligible for acceptance. The driver records both contexts' full-suite outcomes, genuine link creation and rejection, generated repair, checker traces and physical reboot recovery independently. An alias denial leaves the job red. A visible enforced AVC is associated with a particular operation only when its inode, distinctive name, source domain, target label and file class match.

Before reboot, each context seals one repair and kills a second worker after rename. After reboot it requires stable file hashes and inode identities, the original completed seal, and OUTCOME_UNKNOWN for the interrupted repair. Android's host-side boot count supplies additional evidence. If the app cannot read kernel boot UUIDs, it can still report the observed file and journal state. Two distinct valid kernel boot UUIDs remain mandatory for commissioning.

| Acceptance gate | Required evidence |
| --- | --- |
| Android x86-64 | Android 15, genuine positive historical Stage B, full 91 + 27 suite in run-as and normal app domains, both checker traces, intact files, real reboot and returned synthetic seal |
| Android ARM64 | Disposable emulator matching the target's API level, native ABI and actual Termux app domain. Full worker suite, actual hard-link guards, both traces, distinct boot IDs, fixture delivery |
| Live phone mission | Later local deployment approval, one locally authorized new task, genuine matching Nemotron receipt, tested committed bytes, exact automatically returned GitHub seal and no re-execution on later poll |

The included x86 workflow starts on the test branch. The same `ci/commission.sh` driver supports an already-booted disposable ARM64 emulator in the identified lab CI. Provisioning a suitable free ARM64 system image/runner remains an external requirement. The Samsung is the eventual target, outside the test harness. A successful x86 job alone cannot authorize deployment.

After independent inspection of successful disposable runs, save the canonical JSON after each `FREEDOM_COMMISSION_RUNAS` or `FREEDOM_COMMISSION_APP` prefix with its newline, and pin its SHA-256 from the trusted run. Later, on separate approval, the installation command in native Termux is:

```sh
python -I -S -B install.py x86-runas.json RUNAS_SHA x86-app.json APP_SHA arm-app.json ARM_SHA
```

The installer checks all three records, the exact release and suite hashes, both x86 boot observations, and the ARM API, ABI and domain. It requires a local installation confirmation. The scheduled launcher uses the separate job ID 31741. After commissioning, register it once with `~/.freedom-finish/app/scheduled.sh schedule`. For each registered goal the local user runs `~/.freedom-finish/app/scheduled.sh review-next` once. Android controls when scheduled jobs run. The permanent runtime has no ChatGPT or Plus dependency.

Implementation and hashes live next to the evidence. `evidence/changes.json` compares source and workflow files to the tested Git parent. `evidence/verified.json` records the verified and open gates. The manifest covers every ZIP member except the manifest itself.
