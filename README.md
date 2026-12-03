# FREEDOM Native v3.1.3

This release changes ARM64 lab provisioning and boot diagnosis. The phone worker, Bridge, lab phase verifier and production installation gates retain their prior behavior.

## Publish the disposable lab run

Save `FREEDOM_Native_v3_1_3.zip` to Downloads. From the existing lab-authenticated Termux session run this once and return the Actions URL.

```sh
python -I -S -B ~/storage/downloads/FREEDOM_Native_v3_1_3.zip publish
```

The publisher verifies the archive, pins the v3.1.2 parent, checks the entire uploaded tree and creates `freedom-revisions-v313` in the public disposable lab. An identical retry checks the same branch for a run. Termux can close after the run URL appears. The host executes only these publishing steps. All Android tests run on disposable GitHub runners.

Linux, x86-64 API 35 and ARM64 API 37 start independently. An x86 failure leaves ARM evidence collection available. The ARM job still requires a supported host and stable image and may report an infrastructure hold. The **android-lab** job requires both independent verifiers and Linux to pass, and records the three raw dossier digests. The legacy in-place verdict has its own job. Keep both Android artifacts even when the run is red.

## ARM64 boot

Run 47053791565 passed the original Linux and x86 lab verifiers. The x86 emulator demonstrated both application domains, one approval per synthetic exercise, 405/405 cases, checker tracing, physical emulator reboot and sealed report recovery. The legacy alias fixture was denied. The ARM job selected the stable 37.0 Google APIs ARM64 image and exercised ADB, but Android never reported a completed boot. No ARM guest qualification code ran. The emulator reported that HVF was unavailable. GitHub documents the lack of nested virtualization on its Apple Silicon runners. [Original run](https://github.com/jaqenhghar77777-dev/freedom-android-emulator-lab/actions/runs/47053791565) · [GitHub runner limits](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#limitations-for-arm64-macos-runners)

The previous action based its timeout on a retry count with a delay between calls. ADB calls themselves extended the 20-minute setting to nearly 47 minutes. The new launcher owns one fixed local emulator and an isolated fresh AVD directory. It uses HVF only when the official emulator’s probe confirms it. The software experiment keeps the stable ARM64 API 37 image and changes the rendering configuration to a 480 × 800 display using SwiftShader with Vulkan disabled. This is a targeted attempt to reduce boot overhead and eliminate one graphics dependency. The prior logs do not identify the first guest component that stalled. [Android emulator troubleshooting](https://developer.android.com/studio/run/emulator-troubleshooting)

A 900-second monotonic budget covers the boot polling, including ADB command time. A responsive transport alone is insufficient. The guest must report `sys.boot_completed=1`, have package and window services, and return the expected API, ABI, emulator indicator, non-root shell UID and positive SELinux reading. Only then does the existing two-domain harness begin. The launcher captures boot transitions and a bounded filtered kernel excerpt. The separate `arm-boot-diagnostics-*` artifact can be available even when the guest verifier skips. It carries no qualification verdict. A successful native ARM64 dossier still requires the same independently verified native evidence as before.

If the bounded software boot fails, use its first missing milestone and kernel excerpt to distinguish a kernel failure from an Android framework stall. A genuine ARM64 guest boot is a prerequisite. GitHub’s lack of ARM hardware acceleration and the lack of suitable local lab hardware remain material constraints. The tests on the local Linux host simulate the boot boundary.

## Enforcement and commissioning

The fixed host collector uses the single local emulator serial already authorized by the CI harness. The non-root ADB shell measures its UID, SELinux domain, real kernel boot ID, boot count and `getenforce` immediately before launching each phase and immediately after retrieving its canonical sealed evidence. Both samples must report `Enforcing` in the `shell` domain and must agree. The independent verifier checks each phase SHA-256, the exact session and phase, one emulator serial, both independently reported kernel boot IDs and their matching external boot counts. It also checks the Git commit, immutable artifact ID and exact dossier SHA-256. These are two authoritative point-in-time readings per phase. The disposable runner, guest system image and its ADB shell are trusted. No step changes policy or SELinux mode.

The guest still tries its own read. The lab variant can continue on the exact observed permission denial when every other platform measurement is valid. It saves the denial as such. A guest reading of `Permissive`, a contradictory observation or any secondary platform error blocks the phase. The lab uses only synthetic fixtures, including the model and mailbox fixture. Failed or incomplete observations stay available, with a preboot checkpoint. Both input domains, distinct boot IDs, tracer output, original alias diagnostics, approved-scope demo and crash recovery are still verified. An inaccessible guest reading blocks a strict legacy verdict even if its other test steps pass.

The lab verifier marks every report with its restricted scope. The phone installer rejects that dossier type, including simple relabeling, and the scheduled worker still requires fresh direct native enforcement before opening Bridge credentials. Bridge v1.0, the worker and checker's byte custody, and hard-link checks are preserved. The app-denied read is a separate unresolved requirement for physical commissioning. A supported trusted measurement available at phone startup would need independent verification on that target. The CI observer is available only in the disposable lab.

## Evidence and acceptance

| Check | Result |
| --- | --- |
| Historical Linux v3.1.2 CI | 280/280, two live checker observations and a valid Linux dossier |
| Historical Android v3.1.2 CI | Independent x86 lab PASS. 405/405 in both domains. Legacy link fixture denied. ARM boot timed out before guest tests. |
| Current unprivileged Linux | 287/287 release tests, six functional checks and six workflow tests. Both live checker invocations blocked by the local ptrace policy. |
| Current synthetic repair | One PTY approval. Bounded local search through the fixture transport. The committed source passed 5/5 examples and 405/405 inputs. Verifier confirmed the inode identity and byte-identical sealed delivery. |
| Current Android lab | x86 and ARM64 tests, traces, post-reboot recovery, and lab verdict await the new CI run. |
| Phone and live provider | Physical commissioning remains on hold. New live free-model proposal and scheduled phone delivery remain unverified. |

`evidence/v312-ci/` contains the original x86 and Linux dossiers and the ARM boot excerpt. `evidence/v313-*` contains the release status, change hashes and actual host test output. `evidence/revision/` contains the retained synthetic demo grant, receipt, source and seal for the unchanged runtime. `SHA256SUMS` covers the shipped files.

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

