# FREEDOM Native v3.1.4

This release addresses first-boot Termux focus and ARM runner availability in the disposable lab. The phone worker and production commissioning rules retain their prior behavior.

## Publish the disposable lab run

Save `FREEDOM_Native_v3_1_4.zip` to Downloads. From the existing lab-authenticated Termux session run this once and return the Actions URL.

```sh
python -I -S -B ~/storage/downloads/FREEDOM_Native_v3_1_4.zip publish
```

The publisher verifies the archive, pins the v3.1.3 parent, checks the entire uploaded tree and creates `freedom-revisions-v314` in the public disposable lab. An identical retry checks the same branch for a run. Termux can close after the run URL appears. The host executes only these publishing steps. All Android tests run on disposable GitHub runners.

Linux, x86-64 API 35 and the primary ARM64 API 37 lane start independently. The **android-lab** job requires Linux, x86 and one independently verified ARM64 dossier from this commit. Read that summary and the lane artifacts even if the overall run is red. The legacy in-place verdict has its own job.

## Findings from run 47084743423

The x86 collector ran and reached the real emulator reboot. A missing first-boot Termux focus stopped the app-pre phase before phase input. Both run-as phases and app-post returned records. The run-as post-boot checker and revision recovery passed. The independent verifier correctly rejected the missing app-pre phase. The active blocking window was absent from the historical record. The earlier v3.1.2 x86 lab PASS remains evidence for that release. [GitHub run](https://github.com/jaqenhghar77777-dev/freedom-android-emulator-lab/actions/runs/47084743423)

GitHub’s attempt-specific job response recorded ARM collect as cancelled after about 15 minutes with runner ID 0, an empty runner name, and zero job steps. The logs endpoint returned BlobNotFound and no boot artifact existed. This establishes cancellation before runner assignment. GitHub's response does not identify the reason for cancellation. The v3.1.3 launcher received no execution on that run.

## Reliability changes

The UI harness wakes the disposable emulator, asks Android to dismiss its keyguard, and attempts to open Termux twice within a 45-second wall-clock budget. It records launch status and bounded window labels when focus fails. It can dismiss only Android’s recognized deprecated-SDK dialog for Termux. It checks the exact system window and validates the dialog title, message and single clickable OK button in one hierarchy, then rechecks that window before tapping. Unrecognized dialogs remain blocked. Phase text and Enter each require the same unambiguous user-zero Termux window. The harness never retries a phase after typing or sending Enter. [Android SDK dialog source](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/services/core/java/com/android/server/wm/DeprecatedTargetSdkVersionDialog.java)

If the required primary `macos-26` ARM job fails to produce a successful result, a separate read-only job checks this attempt’s GitHub metadata. Only a matching cancelled-before-assignment record triggers one fallback on standard `macos-15`. An assigned runner, a failed boot, missing metadata or cancellation of the workflow does not trigger it. Either ARM runner must cold-boot the same official API 37 ARM64 image and pass the same artifact-bound verifier. The 15-minute wall-clock boot deadline and separate startup diagnostics from v3.1.3 apply to both lanes. GitHub’s hosted ARM Macs lack nested virtualization, independent of which label is assigned. [Runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#limitations-for-arm64-macos-runners)

## Enforcement and commissioning

The fixed host collector uses the single local emulator serial already authorized by the CI harness. The non-root ADB shell measures its UID, SELinux domain, real kernel boot ID, boot count and `getenforce` immediately before launching each phase and immediately after retrieving its canonical sealed evidence. Both samples must report `Enforcing` in the `shell` domain and must agree. The independent verifier checks each phase SHA-256, the exact session and phase, one emulator serial, both independently reported kernel boot IDs and their matching external boot counts. It also checks the Git commit, immutable artifact ID and exact dossier SHA-256. These are two authoritative point-in-time readings per phase. The disposable runner, guest system image and its ADB shell are trusted. No step changes policy or SELinux mode.

The guest still tries its own read. The lab variant can continue on the exact observed permission denial when every other platform measurement is valid. It saves the denial as such. A guest reading of `Permissive`, a contradictory observation or any secondary platform error blocks the phase. The lab uses only synthetic fixtures, including the model and mailbox fixture. Failed or incomplete observations stay available, with a preboot checkpoint. Both input domains, distinct boot IDs, tracer output, original alias diagnostics, approved-scope demo and crash recovery are still verified. An inaccessible guest reading blocks a strict legacy verdict even if its other test steps pass.

The lab verifier marks every report with its restricted scope. The phone installer rejects that dossier type, including simple relabeling, and the scheduled worker still requires fresh direct native enforcement before opening Bridge credentials. Bridge v1.0, the worker and checker's byte custody, and hard-link checks are preserved. The app-denied read is a separate unresolved requirement for physical commissioning. A supported trusted measurement available at phone startup would need independent verification on that target. The CI observer is available only in the disposable lab.

## Evidence and acceptance

| Check | Result |
| --- | --- |
| Historical Linux v3.1.3 CI | 287/287, two live checker observations and a valid Linux dossier |
| Historical Android v3.1.3 CI | x86 app-pre focus refusal, verified reboot and run-as recovery. ARM cancelled before assignment. |
| Historical Android v3.1.2 CI | Independent x86 lab PASS. 405/405 in both Termux domains. |
| Current unprivileged Linux | 291/291 release tests, six functional checks and six workflow tests. The host’s ptrace policy blocked live checker tracing. |
| Current synthetic repair | Single terminal approval, 5/5 supplied and 405/405 exhaustive cases. The offline model fixture and sealed report verify against the pinned runtime. |
| Current Android and production | New x86 focus and the ARM launcher remain pending CI. Samsung commissioning stays on HOLD. Live free-provider and scheduled phone delivery remain unverified. |

`evidence/v313-ci/` contains original x86 and Linux dossiers and the ARM runner assignment record. `evidence/v314-*` contains the status, host test output and file hashes. `evidence/revision/` contains the synthetic demo grant, receipt, source and seal. `SHA256SUMS` covers the shipped files.

## Reproduce on disposable Linux

Use an unprivileged Linux account, Python 3.10+, Git and strace. The separate workflow test uses Bash and PyYAML. A blocked observer leaves the full Linux release gate open.

```sh
python3 -I -S -B ci/pack.py verify
python3 -I -S -B ci/check_linux.py
python3 -I -B ci/test_workflows.py
python3 -I -S -B ci/verify_revision_evidence.py
```

## Intended phone workflow after commissioning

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

