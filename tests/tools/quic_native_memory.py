#!/usr/bin/env python3
"""Run native control pressure through the production Zig allocator (Linux x86_64 GNU ELF)."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from memory_probe import ROOT, prepare, run_logged


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    env, command = prepare(parser, output, "test", "test-modules")
    with tempfile.TemporaryDirectory(prefix="wizdns-quic-native-", dir=ROOT / ".zig-cache") as temporary:
        temporary = Path(temporary)
        obj = temporary / "control.o"
        install = ROOT / "deps/install/x86_64-linux-gnu"
        subprocess.run(["zig", "cc", "-std=c11", "-O0", "-g", "-Wall", "-Wextra", "-Werror", "-Dmain=wizdns_ledger_main", "-DHAVE_CONFIG_H", "-DNOMEMPOOL", "-DNGTCP2_STATICLIB", "-Ideps/build/x86_64-linux-gnu/ngtcp2", "-Ideps/build/x86_64-linux-gnu/source/ngtcp2/lib", "-I" + str(install / "include"), "-c", "tests/tools/quic_connection_memory.c", "-o", str(obj)], cwd=ROOT, check=True)
        shutil.copyfile(ROOT / "tests/tools/quic_native_memory.zig", temporary / "probe.zig")
        runner = temporary / "runner.zig"
        runner.write_text('test { _ = @import("probe.zig"); }\n')
        index = command.index("--test-filter")
        del command[index:index + 2]
        index = next(i for i, value in enumerate(command) if value.startswith("-Mroot="))
        command[index] = "-Mroot=" + str(runner)
        snapshot = ROOT / next(value[9:] for value in command if value.startswith("-Mwizdns="))
        assert (snapshot.parent / "src/runtime/native_memory.zig").read_bytes() == (ROOT / "src/runtime/native_memory.zig").read_bytes()
        command[2:2] = [str(obj)]
        command[command.index("--name") + 1] = "quic-native-memory"
        binary = temporary / "probe"
        command += ["--test-no-exec", "-femit-bin=" + str(binary)]
        subprocess.run(command, cwd=ROOT, env=env, check=True)
        hashes = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in ("src/runtime/native_memory.zig", "tests/tools/quic_connection_memory.c", "tests/tools/quic_native_memory.zig", "tests/tools/quic_native_memory.py", "tests/tools/memory_probe.py", "tests/support/transport/native_memory.h")}
        log = run_logged([binary], env, output, "run")
        rows = [json.loads(line) for line in log.splitlines() if line.startswith('{"kind":"bounded_control"')]
        assert len(rows) == 1 and rows[0]["final_bytes"] == 0 and rows[0]["replacement_query"]
        output.write_text(json.dumps({"kind": "metadata", "source_sha256": hashes, "scope": "production allocator with a 64 KiB test budget; native encrypted control packets and no-allocation close; not a full listener process or performance measurement"}) + "\n" + json.dumps(rows[0]) + "\n")
        print(output)


if __name__ == "__main__":
    main()
