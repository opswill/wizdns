"""Prepare isolated Linux memory probes from the project's compiler commands."""
import os
from pathlib import Path
import platform
import shlex
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def run_logged(command, env, output, stage):
    result = subprocess.run(command, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output.with_name(f"{output.name}.{stage}.log").write_text(result.stdout)
    result.check_returncode()
    return result.stdout


def prepare(parser, output, step, name):
    if not __debug__:
        parser.error("memory probes require Python assertions, disable -O and PYTHONOPTIMIZE")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("memory probes require Linux x86_64 GNU ELF")
    output.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("WIZDNS_LISTENER_PROBE_BIN", None)
    env.pop("WIZDNS_MEMORY_REPORT", None)
    args = ["zig", "build", step, "--verbose"]
    if step == "test":
        args.append("-Dtest-filter=native memory quota rejects overflow")
    log = run_logged(args, env, output, "prepare")
    compiler = "test" if step == "test" else "build-exe"
    commands = [line.removeprefix("info(verbose): ") for line in log.splitlines()
                if f"zig {compiler} " in line and f"--name {name} " in line
                and "--listen=-" in line and not line.startswith("failed command:")]
    if len(commands) != 1:
        raise RuntimeError(f"expected one compiler command for {name}")
    command = shlex.split(commands[0])
    command.remove("--listen=-")
    return env, command
