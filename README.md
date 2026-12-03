# FREEDOM Native v3.1.1

One local approval authorizes one free model request, creation of one new synthetic Python file, independent testing of the committed bytes, and delivery of a sealed report. The registered exercise repairs `adjusted(x, d, cap)`. Android commissioning and Samsung deployment are on hold.

## Luna’s next action

Save `FREEDOM_Native_v3_1_1.zip` to Downloads. In the Termux session with the existing GitHub CLI login used for the disposable lab, run this once and return the Actions URL.

```sh
python -I -S -B ~/storage/downloads/FREEDOM_Native_v3_1_1.zip publish
```

The phone runs only the archive publisher. Once it prints the run URL, Termux can close. The emulator and its Termux installation run on GitHub’s disposable runner. It checks every file, pins the public lab and its parent commit, verifies the entire uploaded tree, and creates the dedicated `freedom-revisions-v311` branch. A repeat checks that same branch and locates its run. The publisher stops on an unexpected branch or parent. `verify` checks the download offline. Compare its printed archive SHA-256 with the delivery message.

A single push starts Linux and Android 15 x86-64. Once both pass the create-only requirements, the same commit starts Android API 37 ARM64. Look at **android-foundation** for the combined verdict and three raw dossier hashes. The legacy in-place result is independent and can keep the overall run red. Download the run artifacts before their seven-day retention expires. A skipped ARM job is an open gate.

The x86 job uses the standard Ubuntu runner. ARM attempts a native ARM Android guest on a standard public Apple Silicon runner, with bounded software emulation. The collector queries the stable Android SDK inventory, requires an approved API 37 ARM image, then measures the actual guest. A boot timeout, unsupported image or inaccessible security measurement is a hold. Each Android evidence file travels by the collector’s immutable artifact ID to a separate Linux verifier. [GitHub runner specifications](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) · [Android emulator options](https://developer.android.com/studio/run/emulator-commandline)

## Why the four Android phases disappeared

A native phase starts with its phase name and session nonce and computes identity before running any coding step. On failure it can legitimately write an error without an identity. In v3.1 the host indexed the missing field first. That second exception replaced the guest error each time. Run 46858222930 retained the 1 → 2 host reboot and zero guest records. Luna’s retained artifacts and the GitHub downloads contain identical bytes. The specific guest probe that failed in that run is unrecoverable. [Original Actions run](https://github.com/jaqenhghar77777-dev/freedom-android-emulator-lab/actions/runs/46858222930)

The corrected producer records each identity measurement independently. A failed fixed command records its return code and bounded output. The collector validates the phase and nonce before archiving the guest record’s size, full SHA-256 and first 4 KiB. Complete captures can be independently decoded and checked against their digest, phase and session. A stale or malformed record cannot be attributed to this run. An oversized diagnostic retains its full digest and a marked prefix. The verifier retains the observed boot count in its refusal and prints validated failed fields, measured values and return codes. A failed measurement stops the guest before any coding step.

A plausible next failure is the in-app SELinux enforcement check. Android 15 restricts the access that can be granted to untrusted apps for `selinuxfs` files. Both retained `Enforcing` results in the old dossier came from the ADB shell. The worker still requires its own positive reading in both domains as well as the shell observations. The fixed collector can identify which probe failed on the next run. [Android 15 platform policy](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/android15-release/private/app_neverallows.te)

| Evidence | Verified result |
| --- | --- |
| v3.1, published GitHub run | The pinned Linux dossier passed the original v3.1 verifier with 252/252 tests and two live checker traces. The pinned Android artifact reproduced the original refusal. x86 API 35 booted and the legacy hard-link fixture recorded `EACCES`. ARM was skipped. |
| v3.1.1, unprivileged Linux | 270/270 release tests, six functional checks and six workflow tests passed. Local `ptrace` permission denied both fresh checker observers. A current complete Linux dossier requires the new GitHub run. |
| v3.1.1, failure path | A controlled failure of the real guest producer was carried intact through both security-domain labels and both reboot phases. The preboot checkpoint survived and the final verifier explained the rejection. Hardware readings and the external reboot were simulated for this regression. |
| v3.1.1, coding exercise | A real pseudo-terminal recorded one approval. Local expression search proposed the repair through the offline fixture transport. The actual created source improved from 2/5 to 5/5 supplied tests and 55/405 to 405/405 exhaustive inputs. A delivery retry returned identical sealed bytes and preserved the inode. |
| Current deployment gates | New native x86 and ARM results, a live free-model coding mission, and scheduled coding delivery on the physical Samsung await verification. Samsung commissioning is on hold. |

Independent review also found that the installer could accept an emulator identity as the physical target. The installer and the operational marker now require the explicit Boolean result for a non-emulator. Native reads use both the kernel and boot emulator indications. Invalid or contradictory results block the worker. Empty properties follow Android’s convention for an unasserted emulator indicator. These indicators do not authenticate physical hardware. CPU ABI and kernel architecture must agree. API 36+ requires an observed minor or full SDK property with cross-checks when both carry a value. [Android Build emulator indicator](https://android.googlesource.com/platform/frameworks/base/+/HEAD/core/java/android/os/Build.java)

## The phone workflow

1. Luna submits a registered mailbox task in the `freedom-v10-r3-*` namespace. The worker measures the baseline. The terminal presents its failures, the exact prompt, free model, task fingerprint, permitted write, receipt destinations, one-call limit and one-hour grant.
2. One local `APPROVE <id>` binds those details to the workspace, installed runtime and protected test bytes. The worker uses the existing Bridge v1.0 lock, battery check, model price check and three-attempt daily budget. It records a durable claim before inference. The model can return one expression of up to 31 postfix tokens using `x`, `d`, `cap`, `zero`, `add`, `sub`, `min` and `max`.
3. The trusted renderer writes a two-line function. A separate checker validates its syntax, canonical bytes and behavior. The sole project write exclusively creates `adjust.r1.py` in the private mission directory. Every occupied name fails. The worker syncs, reopens and tests the actual committed bytes, then matches the inode and bytes again before sealing PASS. The baseline and protected tests are part of the pinned runtime.
4. The existing Bridge returns its inference receipt. The narrow worker returns its own report to `outbox/<id>.json` and confirms the bytes by readback. If delivery fails, a later poll can resend the original seal. If a claim survives an interruption with uncertain effects, it quarantines the result. A fresh mission ID and local grant are required to try another edit.
5. At every operational startup, the worker matches its runtime and the installed platform record before reading Bridge credentials. The measurement includes CPU ABI, kernel architecture, Android major and minor SDK, kernel page size, SELinux process domain and enforcement, and emulator status. Platform drift or an older incomplete record pauses the worker.

| Report | Meaning |
| --- | --- |
| PASS | A newly created revision passed independent verification. The seal identifies the actual tested bytes and file identity. |
| FAIL | A known conflict, occupied name or failed candidate test prevented a verified revision. |
| ABSTAIN | The grant expired, the task was withdrawn, the answer was unusable, or a different approval owned the inference. |
| OUTCOME_UNKNOWN | An inference or creation was interrupted with uncertain effects. Recorded evidence and any bytes stay available for review. |

**Security boundary.** The OS, Termux UID, operator, installed supervisor and pinned Bridge are trusted. The checker runs with fixed arguments, a clean environment, closed inherited descriptors, bounded input and a fixed working directory. The grammar has no file paths, shell, imports, plugins, tools or credential access. A hostile process already holding the Termux UID is outside this threat model. Each seal is an integrity checksum. Live provider provenance requires the actual Bridge claim, receipt and delivery evidence. The original worker and its in-place hard-link checks retain their original acceptance criteria.

## Release gates and evidence

- Linux must pass every named case, including two genuine multi-link controls, single-approval workflow checks and fresh live syscall observations from startup through exit for both checker modes.
- Each Android ABI must run both run-as and the normal Termux app, before and after a real reboot. The gate requires four matching phase records, increasing external boot count, distinct kernel boot IDs, independent captures in both modes, active SELinux enforcement, matching guest platform readings, the 45 create-only tests, 27 regressions, and both fixture and pseudo-terminal repairs. Both workers must recover an interrupted edit and preserve completed reports across the reboot.
- Hard-link fixture denial remains recorded as **89/91**. The create-only gate admits only the two named construction failures with attributed diagnostics and an independently matched native alias probe. A different legacy failure, unrecognized trace or incomplete observation blocks it. The legacy in-place gate still requires a genuine two-name inode and all original tests.
- A guest collector checkpoints the two pre-reboot readings to disk before requesting a single reboot. A failed reconnect produces a partial dossier with its reason. If the collector process stops during reboot, the shell can recover the preboot checkpoint. The verifier refuses incomplete records. Runner loss before artifact upload can still prevent retrieval.
- The Linux verifier checks the externally measured raw-file digest, repository commit, guest ABI and API. Installation requires Linux, x86 API 35 and ARM64 API 37 records for the same commit, runtime and proof suite. The physical platform must match the reviewed ARM major/minor SDK, normal application domain, architecture, page size and enforcement. The operator authenticates the GitHub run that supplied the files and digests.

`evidence/v311-status.json` identifies the historical data, local results and open gates. `evidence/v31-ci/` contains the original GitHub dossiers. `evidence/v311-controlled-rejection.json` contains the explicitly simulated four-phase case. `evidence/v311-collection-red.txt`, `evidence/v311-collection-green.txt` and `evidence/v311-linux.txt` contain the actual test output. `evidence/revision/` contains the fresh grant, claim, journal, receipt, source, original inode identity, terminal transcript, seal and returned bytes. `evidence/v311-changes.json` lists content hashes against v3.1. `SHA256SUMS` covers this release. Older version-prefixed files are historical.

## Reproduce on disposable Linux

Use an unprivileged Linux user, Python 3.10+, Git and strace in a private extraction.

```sh
python3 -I -S -B ci/pack.py verify
python3 -I -S -B ci/check_linux.py
```

The second command exits nonzero if any required observation is missing. The single-approval demonstration and readback of the shipped evidence can also run individually.

```sh
python3 -I -S -B ci/revision_lab.py tty
python3 -I -S -B ci/verify_revision_evidence.py
```

For a fresh private fixture workspace run `python3 -I -S -B ci/revision_lab.py export ../fresh-demo`. The developer-only workflow checks use an environment with PyYAML and Bash and run with `python3 -I -B ci/test_workflows.py`. The worker, release verifier and publisher use the Python standard library. To reproduce the archive use `python3 -I -S -B ci/pack.py ../rebuild.zip` with a fresh destination.

## Later approved deployment

Samsung deployment remains on hold. After a positive three-dossier commissioning run, independent review and separate local deployment approval, use a clean private extraction in native Termux. The operator supplies the actual files and the three independently recorded SHA-256 values.

```sh
python -I -S -B revision_release.py install "$LINUX_JSON" "$LINUX_SHA" "$X86_JSON" "$X86_SHA" "$ARM_JSON" "$ARM_SHA"
```

The installer validates target and evidence before asking for local confirmation. It syncs a private staging directory and publishes the complete installation in one rename. It recognizes an identical retry and stops on a conflicting preexisting installation. The dedicated launcher `~/.freedom-revisions/app/revision-job.sh schedule` requests job 31742 every 30 minutes subject to Android scheduling. The ordinary commands on this launcher are `submit <id> "<goal title>"`, `review-next` and `show <id>`. A poll runs `once`. Provisioning and each coding mission have separate local approvals.

After deployment approval, qualify the provider with one fresh registered live mission. Preserve its task and grant, the real Bridge journal and receipt, the source, the sealed report and its mailbox readback. The included `prove_proposal.py` can verify an exported task/receipt pair by independently obtained hashes. To extend the worker, free models can add a failing synthetic case, change the bounded implementation, run the release tests and submit the new runtime to both disposable guests.
