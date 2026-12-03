# FREEDOM Native v3.1.5

This is a boot-diagnostics release for the disposable lab. Publication runs only the two ARM64 cold boots. The verified v3.1.4 Linux and x86 dossiers are included, with their original hashes. The qualification workflows, Android verifier, create-only worker and physical installation gate remain pinned to their existing rules.

## Publish the comparison

Save `FREEDOM_Native_v3_1_5.zip` to Downloads, then run this once from the existing lab-authenticated Termux session and return the Actions URL.

```sh
python -I -S -B ~/storage/downloads/FREEDOM_Native_v3_1_5.zip publish
```

The publisher pins the v3.1.4 Git parent, verifies every file and creates `freedom-arm-compare-v315`. Termux only publishes to GitHub and can close when the URL appears. Download `arm-api36-vs-api37-macos26-*` after the run, including after a failed leg.

## Evidence and experiment

Run 47114251017 passed 291 Linux release tests with both live observers, and independently passed the disposable x86 lab. Both Termux domains reached 405/405 while the legacy hard-link gate remained blocked. In the ARM job the SDK probe selected HVF. ADB became responsive at about 144 seconds. The process disappeared at about 175 seconds before boot completion. The original artifact lacks its return code and host crash report. The available evidence cannot attribute that exit to memory, graphics or HVF. The SDK probe's result does not establish stable hypervisor operation. [Original run](https://github.com/jaqenhghar77777-dev/freedom-android-emulator-lab/actions/runs/47114251017) · [GitHub runner limits](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#limitations-for-arm64-macos-runners)

Both cases run on a single standard `macos-26` job, sequentially in fresh no-snapshot AVDs on a fixed local emulator serial. API 36 is the control. API 37.0 is the target. Both use stable Google APIs ARM64 images, 4096 MB of guest RAM, two guest vCPUs, a 480 × 800 display, SwiftShader and Vulkan disabled. Google’s stable release notes document the API 37 phone-AVD RAM floor. The generated AVD metadata is captured before adjustment. The narrowly scoped repair normalizes `target=android-0` only for a proven API 37 image in a fresh lab AVD. Other target and ABI mismatches stop the launch. A second AVD must start with an empty ADB device list. [Emulator release notes](https://developer.android.com/studio/releases/emulator#36-6-11-stable-jun-2-2026) · [MAUI issue 388](https://github.com/dotnet/maui-labs/issues/388)

Each leg has six minutes of boot polling plus a short readiness check. The launcher requires Android boot completion, package and window services, the actual ARM64 ABI and requested API, and a stable system_server PID across a ten-second window. The diagnostic saves SDK and image versions, requested settings, effective hardware configuration when available, the acceleration probe return code and output, phase timing, bounded host and guest logs, memory counters, and the process's exit code or signal before and after cleanup. A host crash excerpt must match a newly created report for the emulator PID or its helper. Missing reports remain unavailable. Both profiles are compared separately as requested and effective settings. A host process exit before cleanup invalidates the readiness result.

A successful API 36 boot supplies a control. A successful API 37 boot only qualifies the next attempt at the existing full ARM64 lab workflow. Neither diagnostic leg starts Termux, runs FREEDOM guest phases or supplies a commissioning artifact. A separate `macos-15` comparison is deferred until this result can justify it. Android containers share a host kernel, and translated ARM app execution does not establish native ARM64 Android reboot or policy behavior. Physical Samsung commissioning remains **HOLD**.

## Verification and reproducibility

The archive contains the authenticated v3.1.4 Linux, Android x86 and ARM boot artifacts in `evidence/v314-ci/`. Their archive digests are preserved in `evidence/v315-status.json`. The v3.1.4 verifier was run locally on the original Linux and x86 dossier bytes. `evidence/v315-*` includes actual local test outputs and changed-file hashes. Local x86 Linux cannot run the new macOS diagnostic or obtain the two live traces under its ptrace policy. Use an unprivileged disposable Linux account, Python 3.10+, Git, strace, Bash and PyYAML as applicable.

```sh
python3 -I -S -B ci/pack.py verify
python3 -I -S -B ci/test_arm_compare.py
python3 -I -B ci/test_workflows.py
python3 -I -S -B ci/check_linux.py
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

