#!/usr/bin/env python3
"""Run native control pressure through the production Zig allocator (Linux x86_64 GNU ELF)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("the linked TLS counter requires Linux x86_64 GNU ELF")
    root = Path(__file__).resolve().parents[2]
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("WIZDNS_TEST_BIN", None)
    env.pop("WIZDNS_MEMORY_REPORT", None)
    prepare = subprocess.run(["zig", "build", "test", "-Dtest-filter=__native_memory_prepare_only__", "--verbose"], cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output.with_suffix(output.suffix + ".prepare.log").write_text(prepare.stdout)
    prepare.check_returncode()
    commands = [line.removeprefix("info(verbose): ") for line in prepare.stdout.splitlines() if "zig test " in line and "--name test-modules " in line and "--listen=-" in line and not line.startswith("failed command:")]
    if len(commands) != 1:
        raise RuntimeError("expected one module compiler command")
    with tempfile.TemporaryDirectory(prefix="wizdns-quic-native-", dir=root / ".zig-cache") as temporary:
        temporary = Path(temporary)
        obj = temporary / "control.o"
        install = root / "deps/install/x86_64-linux-gnu"
        subprocess.run(["zig", "cc", "-std=c11", "-O0", "-g", "-Wall", "-Wextra", "-Werror", "-Dmain=wizdns_ledger_main", "-DHAVE_CONFIG_H", "-DNOMEMPOOL", "-DNGTCP2_STATICLIB", "-Ideps/build/x86_64-linux-gnu/ngtcp2", "-Ideps/build/x86_64-linux-gnu/source/ngtcp2/lib", "-I" + str(install / "include"), "-c", "tests/tools/quic_connection_memory.c", "-o", str(obj)], cwd=root, check=True)
        shutil.copyfile(root / "tests/tools/quic_native_memory.zig", temporary / "probe.zig")
        runner = temporary / "runner.zig"
        runner.write_text('test { _ = @import("probe.zig"); }\n')
        command = shlex.split(commands[0])
        command.remove("--listen=-")
        index = command.index("--test-filter")
        del command[index:index + 2]
        index = next(i for i, value in enumerate(command) if value.startswith("-Mroot="))
        command[index] = "-Mroot=" + str(runner)
        snapshot = root / next(value[9:] for value in command if value.startswith("-Mwizdns="))
        assert (snapshot.parent / "src/runtime/native_memory.zig").read_bytes() == (root / "src/runtime/native_memory.zig").read_bytes()
        command[2:2] = [str(obj)]
        command[command.index("--name") + 1] = "quic-native-memory"
        binary = temporary / "probe"
        command += ["--test-no-exec", "-femit-bin=" + str(binary)]
        subprocess.run(command, cwd=root, env=env, check=True)
        hashes = {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in ("src/runtime/native_memory.zig", "tests/tools/quic_connection_memory.c", "tests/tools/quic_native_memory.zig", "tests/tools/quic_native_memory.py")}
        result = subprocess.run([str(binary)], cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output.with_suffix(output.suffix + ".run.log").write_text(result.stdout)
        result.check_returncode()
        rows = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{"kind":"bounded_control"')]
        assert len(rows) == 1 and rows[0]["final_bytes"] == 0 and rows[0]["replacement_query"]
        output.write_text(json.dumps({"kind": "metadata", "source_sha256": hashes, "scope": "production allocator with a 64 KiB test budget; native encrypted control packets and no-allocation close; not a full listener process or performance measurement"}) + "\n" + json.dumps(rows[0]) + "\n")
        print(output)


if __name__ == "__main__":
    main()
