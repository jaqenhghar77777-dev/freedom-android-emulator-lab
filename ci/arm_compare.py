"""Diagnostic-only API 36/37 cold boots on one disposable Apple Silicon runner."""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import arm_boot as arm

IMAGES = {36: "36", 37: "37.0"}
RAM_MB = 4096
BOOT_SECONDS = 360
DIAG = "arm-compare"
CONFIG_FIELDS = ("image.sysdir.1", "abi.type", "hw.cpu.arch", "hw.cpu.ncore", "hw.ramSize",
                 "hw.lcd.width", "hw.lcd.height", "hw.lcd.density", "hw.gpu.enabled", "hw.gpu.mode")


def properties(path):
    """Read Android SDK key/value properties and reject ambiguous fields."""
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        key = key.strip()
        if sep and key and not key.startswith(("#", ";")):
            if key in result:
                raise arm.Hold("duplicate_avd_property:"+key)
            result[key] = value.strip()
    return result


def avd_configuration(home, api):
    config = home/"freedom-arm.avd"/"config.ini"
    index = home/"freedom-arm.ini"
    values = properties(config)
    target = properties(index)
    image_dir = "system-images/android-"+IMAGES[api]+"/google_apis/arm64-v8a"
    if values.get("image.sysdir.1","").rstrip("/") != image_dir:
        raise arm.Hold("avd_system_image_mismatch")
    if any(values.get(k, "arm64-v8a") not in allowed for k, allowed in (
        ("abi.type", ("arm64-v8a",)), ("hw.cpu.arch", ("arm64","aarch64","arm64-v8a"))
    )):
        raise arm.Hold("avd_cpu_mismatch")
    if target.get("path")!=str(config.parent):
        raise arm.Hold("avd_path_mismatch")
    original_target = target.get("target")
    if original_target=="android-0" and api==37:
        lines = index.read_text(encoding="utf-8").splitlines()
        index.write_text("\n".join("target=android-37" if line.partition("=")[0].strip()=="target" else line
                                   for line in lines)+"\n",encoding="utf-8")
    elif original_target not in ("android-"+str(api),"android-"+IMAGES[api]):
        raise arm.Hold("avd_invalid_target")
    original_ram = values.get("hw.ramSize")
    lines = config.read_text(encoding="utf-8").splitlines()
    fixed = {"hw.ramSize": str(RAM_MB),"hw.cpu.ncore":"2"}
    lines = [line for line in lines if line.partition("=")[0].strip() not in fixed]
    config.write_text("\n".join(lines+[f"{key}={value}" for key,value in fixed.items()])+"\n",encoding="utf-8")
    arm.configure_display(config)
    values = properties(config)
    return dict(generated_target=original_target, generated_ram=original_ram,
                target=properties(index)["target"],
                config={key:values[key] for key in CONFIG_FIELDS if key in values})


def clip(data, length=2048):
    unsafe = re.compile(r"pubkey|password|token|credential|private.key|auth.*key",re.I)
    return "\n".join(line[:420] for line in data.splitlines() if not unsafe.search(line))[:length]


def status(result, limit=1500):
    return dict(rc=result.returncode, stdout=clip(result.stdout,limit),stderr=clip(result.stderr,limit))


def excerpt(path):
    if not path.is_file():return ""
    with path.open("rb") as stream:
        head=stream.read(8192)
        stream.seek(max(0,path.stat().st_size-32768))
        tail=stream.read(32768)
    lines=(head+b"\n"+tail).decode("utf-8","replace").splitlines()
    interesting=re.compile(r"FATAL|ERROR|WARNING|HVF|TCG|ramSize|memory|SIG[A-Z]+|"
                           r"terminated|killed|panic|boot_progress|Linux version|SurfaceFlinger|"
                           r"system_server|watchdog|zygote|init:|renderer|qemu",re.I)
    return clip("\n".join(line for line in lines if interesting.search(line)),18000)


def crash_fields(path, pid):
    """Accept a recent Apple crash report for this emulator PID or its helper."""
    if path.is_symlink() or path.stat().st_size>524288:
        return None
    with path.open("rb") as stream:
        raw=stream.read(524289)
    if len(raw)>524288:return None
    try:
        first, rest = raw.decode("utf-8").split("\n",1)
        header, payload = json.loads(first), json.loads(rest)
    except (UnicodeError, ValueError):
        return None
    if not isinstance(header,dict) or not isinstance(payload,dict):return None
    name=payload.get("procName",header.get("app_name"))
    if name not in ("emulator","qemu-system-aarch64","qemu-system-aarch64-headless"):
        return None
    if pid not in (payload.get("pid"),payload.get("parentPid")):return None
    picked={"process":name}
    for group, fields in (("exception",("signal","type")),("termination",("namespace","code"))):
        row=payload.get(group)
        if isinstance(row,dict):
            picked[group]={key:value for key in fields if (value:=row.get(key)) is not None
                           and (type(value) is int or isinstance(value,str) and re.fullmatch(r"[A-Za-z0-9_ -]{1,90}",value))}
    return picked


def host_crashes(roots, pid, started):
    rows = []
    for directory in roots:
        if not directory.is_dir():continue
        for path in sorted(directory.glob("*.ips"))[-100:]:
            if not path.name.startswith(("emulator","qemu-system-aarch64")):continue
            try:
                if path.stat().st_mtime<started:continue
                result=crash_fields(path,pid)
                if result and result not in rows:rows.append(result)
            except OSError:
                pass
    return rows[:4]


def child_exit(code):
    if code is None:return None
    if code>=0:return {"returncode":code,"exit_code":code}
    try:
        name=signal.Signals(-code).name
    except ValueError:
        name="UNKNOWN_SIGNAL"
    return {"returncode":code,"signal":-code,"signal_name":name}

def record_pre_cleanup(outcome, initial, final):
    outcome["exit_on_return_from_boot"]=child_exit(initial)
    outcome["exit_before_cleanup"]=child_exit(final)
    if outcome["status"]=="BOOTED" and final is not None:
        outcome.update(status="BLOCKED",framework_was_ready=True,
                       reason="emulator_exited_after_readiness_before_cleanup")

def cleanup_group(proc):
    # The SDK launcher may exit before its same-session QEMU helper.
    # The group ID belongs to the process we started with start_new_session.
    try:
        os.killpg(proc.pid,signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline=time.monotonic()+3
    while time.monotonic()<deadline:
        proc.poll()
        try:
            os.killpg(proc.pid,0)
        except ProcessLookupError:
            return
        time.sleep(0.1)
    try:
        os.killpg(proc.pid,signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait(timeout=5)


def stable_guest(adb, proc, api, pause=time.sleep):
    checks=(
        (("shell","getprop","ro.kernel.qemu"),"1"),
        (("shell","getprop","ro.product.cpu.abi"),"arm64-v8a"),
        (("shell","getprop","ro.build.version.sdk"),str(api)),
        (("shell","/system/bin/id","-u"),"2000"),
    )
    for args, expected in checks:
        result=adb(*args,timeout=6)
        if result.returncode or result.stdout.strip()!=expected:
            raise arm.Hold("unexpected_runtime_identity")
    def live_pid():
        res=adb("shell","pidof","system_server",timeout=6)
        value=res.stdout.strip()
        if proc.poll() is not None or res.returncode or not re.fullmatch(r"[1-9][0-9]{0,8}",value):
            raise arm.Hold("system_server_not_running")
        return value
    before=live_pid()
    pause(10)
    after=live_pid()
    completed=adb("shell","getprop","sys.boot_completed",timeout=6)
    if before!=after or completed.returncode or completed.stdout.strip()!="1":
        raise arm.Hold("system_server_not_stable")
    return after


def find_sdk_tool(sdk):
    tools=sdk/"cmdline-tools"
    options=[tools/"latest/bin/sdkmanager", *sorted(tools.glob("*/bin/sdkmanager"))]
    for tool in options:
        if tool.is_file() and os.access(tool,os.X_OK):return tool
    raise arm.Hold("sdkmanager_unavailable")


def run_install(args, env, input_text, timeout):
    return subprocess.run(args,env=env,input=input_text,capture_output=True,text=True,errors="replace",
                          timeout=timeout,check=False)

def comparison(control,target):
    fields=("hw.ramSize","hw.cpu.ncore","hw.lcd.width","hw.lcd.height","hw.lcd.density")
    def profile(row):
        avd=row.get("avd",{}).get("config",{})
        return (row.get("backend"),row.get("emulator_options"),
                row.get("sdk_versions",{}).get("emulator"),
                row.get("sdk_versions",{}).get("cmdline_tools"),
                *[avd.get(k) for k in fields])
    values=profile(control)
    requested_match=all(item is not None for item in values) and values==profile(target)
    seen=[[row.get("effective_avd",{}).get(k) for k in fields] for row in (control,target)]
    effective_match=None if any(None in settings for settings in seen) else seen[0]==seen[1]
    return dict(scope="boot-diagnostic-only",requested_profiles_matched=requested_match,
                effective_display_cpu_ram_matched=effective_match,
                api36=control.get("status","UNAVAILABLE"),api37=target.get("status","UNAVAILABLE"),
                phone_commissioning="HOLD")


def summarize():
    directory=arm.ROOT/DIAG
    def read(api):
        path=directory/str(api)/"outcome.json"
        return json.loads(path.read_bytes()) if path.exists() else {}
    summary=comparison(read(36),read(37))
    output=json.dumps(summary,sort_keys=True)
    (directory/"comparison.json").write_text(output+"\n",encoding="utf-8")
    print(output)


def main(api):
    expected={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":arm.REPO,"RUNNER_ARCH":"ARM64","RUNNER_OS":"macOS"}
    if any(os.environ.get(k)!=v for k,v in expected.items()) or platform.machine()!="arm64":
        raise arm.Hold("fixed_public_apple_silicon_lab_required")
    sdk=Path(os.environ["ANDROID_HOME"]).resolve(strict=True)
    runner=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    root=arm.ROOT/DIAG/str(api)
    root.mkdir(mode=0o700,parents=True)
    outcome={"scope":"boot-diagnostic-only","api":api,"status":"BLOCKED",
             "image":"system-images;android-"+IMAGES[api]+";google_apis;arm64-v8a",
             "requested_ram_mb":RAM_MB,"head":os.environ.get("GITHUB_SHA"),
             "run_id":os.environ.get("GITHUB_RUN_ID"),"run_attempt":os.environ.get("GITHUB_RUN_ATTEMPT")}
    result_path=root/"outcome.json"
    def save():
        pending=result_path.with_suffix(".tmp")
        pending.write_text(json.dumps(outcome,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        os.replace(pending,result_path)
    save()

    with tempfile.TemporaryDirectory(dir=runner,prefix="freedom-compare-") as temporary:
        tmp=Path(temporary); avd=tmp/"avd"; avd.mkdir(mode=0o700)
        env=dict(os.environ,ANDROID_AVD_HOME=str(avd),ANDROID_SERIAL=arm.SERIAL)
        for key in ("ADB_SERVER_SOCKET","ANDROID_ADB_SERVER_ADDRESS","ANDROID_ADB_SERVER_PORT"):
            env.pop(key,None)
        emulator=str(sdk/"emulator/emulator")
        adb_path=str(sdk/"platform-tools/adb")
        image_root=sdk/"system-images"/("android-"+IMAGES[api])/"google_apis/arm64-v8a"
        added=not image_root.exists()
        proc=None
        launched=None
        manager=None
        started=time.time()
        log=tmp/"emulator.log"
        def adb(*args, timeout=12):
            return arm.capture([adb_path,"-s",arm.SERIAL,*args],env,timeout)
        def report(row):
            with (root/"boot.jsonl").open("a",encoding="utf-8") as stream:
                print(json.dumps(row,sort_keys=True),file=stream)
            print("FREEDOM_ARM_COMPARE "+json.dumps(dict(row,api=api),sort_keys=True),flush=True)
        def interrupted(_signum, _frame):
            raise arm.Hold("runner_interrupted")
        signal.signal(signal.SIGTERM,interrupted)
        try:
            manager=find_sdk_tool(sdk)
            outcome["host"]={"os":platform.mac_ver()[0],"arch":platform.machine(),
                             "image":os.environ.get("ImageOS"),"image_version":os.environ.get("ImageVersion"),
                             "ram":status(arm.capture(["/usr/sbin/sysctl","-n","hw.memsize"],env)),
                             "vm_before":status(arm.capture(["/usr/bin/vm_stat"],env)),
                             "disk_free_before_sdk_bytes":shutil.disk_usage(runner).free}
            prep=run_install([str(manager),"--install","--channel=0","platform-tools","emulator",outcome["image"]],
                             env,"y\n"*40,300)
            outcome["sdk_install"]=status(prep)
            if prep.returncode:raise arm.Hold("sdk_install_failed")
            outcome["sdk_versions"]={
                "emulator":status(arm.capture([emulator,"-version"],env)),
                "cmdline_tools":properties(manager.parent.parent/"source.properties").get("Pkg.Revision"),
                "image":properties(image_root/"source.properties").get("Pkg.Revision")}
            created=run_install([str(manager.with_name("avdmanager")),"create","avd","-n","freedom-arm",
                                 "-k",outcome["image"],"-d","pixel_4"],env,"no\n",80)
            outcome["avd_create"]=status(created)
            if created.returncode:raise arm.Hold("avd_create_failed")
            outcome["avd"]=avd_configuration(avd,api)
            devices=arm.capture([adb_path,"devices"],env)
            if devices.returncode or devices.stdout.strip().splitlines()!=["List of devices attached"]:
                raise arm.Hold("existing_adb_device")
            probe=arm.capture([emulator,"-accel-check"],env)
            outcome["accel_check"]=status(probe)
            accelerated=arm.hypervisor(probe)
            env.pop("ANDROID_I_WANT_MY_TCG",None)
            if not accelerated:env["ANDROID_I_WANT_MY_TCG"]="yes"
            opts=arm.boot_options("on" if accelerated else "off")+["-memory",str(RAM_MB),"-verbose"]
            outcome.update(backend="hvf" if accelerated else "tcg", emulator_options=opts, boot_deadline_seconds=BOOT_SECONDS)
            save()
            with log.open("xb",buffering=0) as output:
                launched=time.monotonic()
                started=time.time()
                proc=subprocess.Popen([emulator,*opts],cwd=tmp,env=env,stdin=subprocess.DEVNULL,
                                      stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
                arm.await_boot(adb,proc.poll,report,seconds=BOOT_SECONDS)
                outcome["system_server_pid"]=stable_guest(adb,proc,api)
                outcome["status"]="BOOTED"
        except (arm.Hold,OSError,ValueError,subprocess.TimeoutExpired) as exc:
            outcome["reason"]=clip(str(exc),200)
        finally:
            if proc is not None:
                seen=proc.poll()
                outcome["elapsed_seconds"]=round(time.monotonic()-launched,3)
                natural=seen
                try:
                    if seen is None and outcome["status"]!="BOOTED":
                        (root/"guest-boot-tail.txt").write_text(arm.guest_excerpt(adb),encoding="utf-8")
                finally:
                    natural=proc.poll()
                    record_pre_cleanup(outcome,seen,natural)
                    try:
                        save()
                    finally:
                        try:
                            cleanup_group(proc)
                        except (OSError,subprocess.SubprocessError) as exc:
                            outcome.update(status="BLOCKED",cleanup_error=type(exc).__name__)
                    outcome["exit_after_cleanup"]=child_exit(proc.poll())
                    outcome["exit_origin"]="observed_before_cleanup" if natural is not None else "after_cleanup_requested"
                    save()
                if natural is not None:
                    roots=[Path.home()/"Library/Logs/DiagnosticReports",Path("/Library/Logs/DiagnosticReports")]
                    for _ in range(4):
                        crashes=host_crashes(roots,proc.pid,started)
                        if crashes:break
                        time.sleep(1)
                    outcome["host_crash_reports"]=crashes
                generated=avd/"freedom-arm.avd/hardware-qemu.ini"
                if generated.is_file():
                    try:
                        observed=properties(generated)
                        outcome["effective_avd"]={k:observed[k] for k in CONFIG_FIELDS if k in observed}
                    except (OSError,arm.Hold) as exc:
                        outcome["effective_avd_error"]=str(exc)
            if log.is_file():
                (root/"emulator-tail.txt").write_text(excerpt(log),encoding="utf-8")
            try:
                outcome["vm_after"]=status(arm.capture(["/usr/bin/vm_stat"],env,timeout=6))
            except (OSError,subprocess.TimeoutExpired):
                outcome["vm_after"]={"status":"unavailable"}
            outcome["disk_free_bytes"]=shutil.disk_usage(runner).free
            save()
            if added and manager is not None and image_root.exists():
                try:
                    remove=run_install([str(manager),"--uninstall",outcome["image"]],env,"",70)
                    outcome["sdk_image_cleanup_rc"]=remove.returncode
                except subprocess.TimeoutExpired:
                    outcome["sdk_image_cleanup_rc"]="timeout"
                save()
    print("FREEDOM_ARM_COMPARE_RESULT",api,outcome["status"],flush=True)
    return 0 if outcome["status"]=="BOOTED" else 2


if __name__=="__main__":
    if sys.argv[1:]==["summarize"]:
        summarize()
        sys.exit(0)
    if sys.argv[1:] not in (["36"],["37"]):
        sys.exit("Expected the fixed API 36 or 37 diagnostic")
    try:
        sys.exit(main(int(sys.argv[1])))
    except (arm.Hold,OSError,KeyError) as exc:
        sys.exit(str(exc))
