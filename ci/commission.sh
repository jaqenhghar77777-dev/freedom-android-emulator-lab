#!/usr/bin/env bash
# Test only the single disposable emulator attached to this public lab job.
set -euo pipefail
[[ $# == 0 || ( $# == 1 && ( "$1" == collect || "$1" == collect-lab ) ) ]] || exit 20
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == jaqenhghar77777-dev/freedom-android-emulator-lab ]]
serial=$(adb get-serialno)
[[ "$serial" =~ ^emulator-[0-9]+$ && "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]]
observed_abi=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')
observed_api=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
echo "FREEDOM_TARGET requested=${FREEDOM_EXPECT_ABI:-none}/${FREEDOM_EXPECT_API:-none} observed=$observed_abi/$observed_api"
[[ "$observed_abi" == "${FREEDOM_EXPECT_ABI:?}" && "$observed_api" == "${FREEDOM_EXPECT_API:?}" ]]
bash ci/stage_a.sh
p=/data/data/com.termux/files/usr
h=/data/data/com.termux/files/home
abi=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
if [[ "$abi" == "x86_64" ]]; then
    set +e
    bash ci/stage_b.sh 2>&1 | tee "$out/stage-b.log"
    b=${PIPESTATUS[0]}
    set -e
else
    [[ "$abi" == "arm64-v8a" ]]
    adb shell "run-as com.termux $p/bin/env -i HOME=$h PREFIX=$p TMPDIR=$p/tmp PATH=$p/bin:/system/bin LANG=C.UTF-8 $p/bin/bash -c 'apt-get update -qq && apt-get install -y python'"
    b=0
    echo 'ARM lab. Historical Stage B is independently required on x86.' > "$out/stage-b.log"
fi
adb logcat -b all -d 2>/dev/null | grep -E 'avc: *denied.*\{ *link *\}.*(freedom-b-|name="file"|errno-fixture)' | tail -5 || :
# Keep the legacy result as captured. No fixture denial is a passing gate.
awk '/^FREEDOM_ALIAS_DIAGNOSTIC |^STAGE_B_PASS: /' "$out/stage-b.log" | tr -d '\r' > stage-b-record
if ! adb shell "run-as com.termux $p/bin/env -i HOME=$h PREFIX=$p TMPDIR=$p/tmp PATH=$p/bin:/system/bin LANG=C.UTF-8 $p/bin/apt-get install -y strace"; then
    echo "Observer package unavailable. The trace probe will record its own result."
fi
n=0
mode=()
if [[ "${1:-}" == collect-lab ]]; then mode+=(lab-observed); fi
python3 -I -S -B ci/android_host.py stage-b-record "${mode[@]}" || n=$?
echo "FREEDOM_FINAL legacy_stage_b_rc=$b legacy_phases_rc=$n"
if [[ "$n" != 0 && ! -e revision-android.json && -s revision-android.preboot.json ]]; then
    cp revision-android.preboot.json revision-android.json
    echo 'Incomplete guest observation. Only the pre-reboot checkpoint survived.'
fi
if [[ -f revision-android.json ]]; then shasum -a 256 revision-android.json; fi
legacy=fail
if [[ "$b" == 0 && "$n" == 0 ]]; then legacy=pass; fi
if [[ "${1:-}" == collect || "${1:-}" == collect-lab ]]; then
    [[ -s revision-android.json ]] || { echo "No raw Android observations"; exit 1; }
    (set -C; printf '%s\n' "$legacy" > legacy-result.txt)
    exit 0
fi
[[ "$legacy" == pass ]]
