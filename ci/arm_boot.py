"""Boot one disposable API 37 ARM64 guest and retain startup evidence."""
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
REPO = "jaqenhghar77777-dev/freedom-android-emulator-lab"
PORT = "5554"
SERIAL = "emulator-" + PORT
BOOT_SECONDS = 900


class Hold(Exception):
    pass


def unassigned_primary(data, run_id, attempt, commit):
    jobs = data.get("jobs",[]) if isinstance(data,dict) else []
    if not isinstance(jobs,list):
        return False
    candidates = [job for job in jobs if isinstance(job,dict) and job.get("name")=="arm64 / collect"]
    if len(candidates)!=1:
        return False
    job=candidates[0]
    return (job.get("run_id")==run_id and type(job.get("run_attempt")) is int and job["run_attempt"]==attempt
            and job.get("head_sha")==commit and job.get("labels")==["macos-26"]
            and job.get("status")=="completed" and job.get("conclusion")=="cancelled"
            and type(job.get("runner_id")) is int and job["runner_id"]==0
            and job.get("runner_name")=="" and job.get("steps")==[])


def retry_decision():
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("GITHUB_REPOSITORY")!=REPO:
        raise Hold("fixed_public_lab_required")
    data=sys.stdin.buffer.read(524289)
    if len(data)>524288:
        raise Hold("oversized_actions_jobs")
    eligible=unassigned_primary(json.loads(data),int(os.environ["GITHUB_RUN_ID"]),
                                int(os.environ["GITHUB_RUN_ATTEMPT"]),os.environ["GITHUB_SHA"])
    print("retry="+str(eligible).lower())
    if eligible:
        print("Primary ARM job cancelled with no runner assigned. One alternate standard runner is eligible.",file=sys.stderr)
    else:
        print("No qualifying unassigned cancellation. The primary outcome stands.",file=sys.stderr)
    return 0


def capture(argv, env, timeout=12):
    return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, errors="replace", timeout=timeout, check=False)


def boot_options(accelerator):
    return ["-port", PORT, "-avd", "freedom-arm", "-accel", accelerator,
            "-no-snapshot", "-no-window", "-no-audio", "-no-boot-anim", "-no-metrics",
            "-gpu", "swiftshader", "-feature", "-Vulkan", "-show-kernel"]


def configure_display(config):
    # A real-sized logical display keeps Android's window and Termux UI
    # usable while reducing the number of pixels rendered in software.
    settings = {"hw.lcd.width":"480", "hw.lcd.height":"800", "hw.lcd.density":"200",
                "skin.name":"480x800", "skin.path":"_no_skin", "skin.dynamic":"yes"}
    original = config.read_text(encoding="utf-8").splitlines()
    retained = [line for line in original if line.partition("=")[0].strip() not in settings]
    rendered = retained + [f"{key}={value}" for key,value in settings.items()]
    config.write_text("\n".join(rendered)+"\n",encoding="utf-8")


def hypervisor(result):
    lines = result.stdout.strip().splitlines()
    return (result.returncode == 0 and len(lines) == 4 and lines[:2] == ["accel:", "0"]
            and "Hypervisor.Framework" in lines[2] and lines[3] == "accel")


def await_boot(adb, child_status, report, *, seconds=BOOT_SECONDS, now=time.monotonic, pause=time.sleep):
    start = now()
    deadline = start + seconds
    previous = None
    while now() < deadline:
        if child_status() is not None:
            raise Hold("emulator_process_exited_before_boot")
        state = {}
        for key, args in (
            ("transport", ("get-state",)),
            ("boot_completed", ("shell", "getprop", "sys.boot_completed")),
            ("package", ("shell", "service", "check", "package")),
            ("window", ("shell", "service", "check", "window")),
        ):
            if key != "transport" and state["transport"] != "device":
                break
            left = deadline - now()
            if left <= 0:
                raise Hold("boot_deadline_exceeded")
            try:
                result = adb(*args, timeout=min(6, left))
                state[key] = result.stdout.strip()[:100] if result.returncode == 0 else "unavailable"
            except subprocess.TimeoutExpired:
                state[key] = "command_timeout"
        if state != previous:
            report(dict(state, elapsed_seconds=int(now()-start)))
            previous = state
        if (now() < deadline and state == {"transport":"device", "boot_completed":"1",
                                         "package":"Service package: found", "window":"Service window: found"}):
            return
        pause(max(0, min(3, deadline-now())))
    raise Hold("boot_deadline_exceeded")


def confirm_target(adb):
    checks = (
        (("shell","getprop","ro.kernel.qemu"), "1"),
        (("shell","getprop","ro.product.cpu.abi"), "arm64-v8a"),
        (("shell","getprop","ro.build.version.sdk"), "37"),
        (("shell","/system/bin/id","-u"), "2000"),
        (("shell","/system/bin/getenforce"), "Enforcing"),
    )
    for args, expected in checks:
        result = adb(*args, timeout=10)
        if result.returncode or result.stdout.strip() != expected:
            raise Hold("wrong_or_unverified_android_target")


def stop_process(process):
    if process.poll() is None:
        try:
            os.killpg(process.pid,signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=8)


def boot_excerpt(rows):
    keep = re.compile(r"kernel panic|Linux version|boot_progress|init:|zygote|SurfaceFlinger|"
                      r"SystemServer|CANNOT LINK EXECUTABLE|FATAL EXCEPTION|HVF|TCG",re.I)
    exclude = re.compile(r"pubkey|password|token|credential|private.key|auth.*key",re.I)
    return "\n".join(line[:300] for line in rows[-300:] if keep.search(line) and not exclude.search(line))[-8192:]


def safe_tail(path, size=32768):
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size-size))
        rows = stream.read(size).decode("utf-8","replace").splitlines()
    return boot_excerpt(rows)


def guest_excerpt(adb):
    try:
        emulator = adb("shell","getprop","ro.kernel.qemu",timeout=4)
        if emulator.returncode or emulator.stdout.strip() != "1":
            return ""
        events = adb("logcat","-b","events","-b","crash","-d","-t","300",timeout=6)
        return boot_excerpt(events.stdout.splitlines()) if events.returncode == 0 else ""
    except (OSError,subprocess.TimeoutExpired):
        return ""


def main():
    expected = {"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":REPO,"FREEDOM_EXPECT_ABI":"arm64-v8a",
                "FREEDOM_EXPECT_API":"37","RUNNER_ARCH":"ARM64","RUNNER_OS":"macOS"}
    if any(os.environ.get(name) != value for name, value in expected.items()) or platform.machine() != "arm64":
        raise Hold("fixed_public_apple_silicon_lab_required")
    if sys.argv[1:] != []:
        raise Hold("unexpected_launcher_arguments")
    image_api = os.environ.get("IMAGE_API","")
    image_tag = os.environ.get("IMAGE_TAG","")
    if image_api not in ("37","37.0","37.1","37.2") or image_tag not in ("google_apis","google_apis_ps16k"):
        raise Hold("unchecked_android_image")
    sdk = Path(os.environ["ANDROID_HOME"]).resolve(strict=True)
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    avd_home = Path(os.environ["ANDROID_AVD_HOME"]).resolve(strict=True)
    if avd_home.parent != runner or not re.fullmatch(r"freedom-avd\.[A-Za-z0-9]+",avd_home.name):
        raise Hold("fresh_private_avd_required")
    configure_display(avd_home/"freedom-arm.avd"/"config.ini")
    adb_path = str(sdk/"platform-tools/adb")
    emulator = str(sdk/"emulator/emulator")
    diagnostics = ROOT/"arm-boot-diagnostics"
    diagnostics.mkdir(mode=0o700)
    with ((diagnostics/"boot.jsonl").open("x",encoding="utf-8") as evidence,
          tempfile.TemporaryDirectory(dir=runner,prefix="freedom-arm-") as temp):
        def report(row):
            print(json.dumps(row,sort_keys=True),file=evidence,flush=True)
            print("FREEDOM_ARM_BOOT "+json.dumps(row,sort_keys=True),flush=True)

        env = dict(os.environ)
        env.pop("ADB_SERVER_SOCKET",None)
        env.pop("ANDROID_ADB_SERVER_ADDRESS",None)
        env.pop("ANDROID_ADB_SERVER_PORT",None)
        env["ANDROID_SERIAL"]=SERIAL
        env["PATH"]=str(sdk/"platform-tools")+os.pathsep+os.environ["PATH"]

        def adb(*args, timeout=12):
            return capture([adb_path,"-s",SERIAL,*args],env,timeout)

        def interrupt(_signum, _frame):
            raise Hold("runner_interrupted")

        signal.signal(signal.SIGTERM,interrupt)
        log = Path(temp)/"emulator.log"
        proc = None
        try:
            devices = capture([adb_path,"devices"],env)
            if devices.returncode or devices.stdout.strip().splitlines() != ["List of devices attached"]:
                raise Hold("adb_server_has_existing_devices")
            probe = capture([emulator,"-accel-check"],env)
            accelerated = hypervisor(probe)
            if accelerated:
                env.pop("ANDROID_I_WANT_MY_TCG",None)
            else:
                env["ANDROID_I_WANT_MY_TCG"]="yes"
            report({"backend":"hvf" if accelerated else "tcg", "boot_seconds":BOOT_SECONDS,
                    "image_api":image_api, "image_tag":image_tag,"gpu":"swiftshader","vulkan":False})
            with log.open("xb",buffering=0) as output:
                proc = subprocess.Popen([emulator,*boot_options("on" if accelerated else "off")],cwd=temp,env=env,
                                        stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
                await_boot(adb,proc.poll,report)
                confirm_target(adb)
                report({"status":"BOOTED","abi":"arm64-v8a","api":"37","serial":SERIAL})
                return subprocess.run(["/bin/bash","ci/commission.sh","collect-lab"],cwd=ROOT,
                                      stdin=subprocess.DEVNULL,env=env,check=False).returncode
        except (Hold,OSError,subprocess.TimeoutExpired) as exc:
            report({"status":"BLOCKED","reason":str(exc)[:200]})
            if proc is not None and proc.poll() is None:
                (diagnostics/"guest-boot-tail.txt").write_text(guest_excerpt(adb),encoding="utf-8")
            return 2
        finally:
            if proc is not None:
                stop_process(proc)
            if log.exists():
                (diagnostics/"kernel-tail.txt").write_text(safe_tail(log),encoding="utf-8")


if __name__ == "__main__":
    try:
        sys.exit(retry_decision() if sys.argv[1:]==["retry-decision"] else main())
    except (Hold, OSError, KeyError) as exc:
        sys.exit("ARM64 lab held: "+str(exc))
