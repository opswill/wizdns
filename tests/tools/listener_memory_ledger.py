#!/usr/bin/env python3
"""Measure actual listener processes with one application/TLS/QUIC/H2/H3/PCRE2 requested-byte ledger (Linux ELF only)."""
import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="JSONL result file (overwritten)")
    parser.add_argument("--test-filter", required=True, help="existing integration test selector; tests retain their assertions")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("this instrumented archive profile requires Linux x86_64 GNU")
    root = Path(__file__).resolve().parents[2]
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("WIZDNS_TEST_BIN", None)
    env.pop("WIZDNS_MEMORY_REPORT", None)
    prepare = subprocess.run(["zig", "build", "test-integration", "-Dtest-filter=__memory_prepare_only__", "--verbose"], cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output.with_suffix(output.suffix + ".prepare.log").write_text(prepare.stdout)
    prepare.check_returncode()
    commands = [line.removeprefix("info(verbose): ") for line in prepare.stdout.splitlines() if "zig build-exe " in line and "--name wizdns " in line and "--listen=-" in line and not line.startswith("failed command:")]
    if len(commands) != 1:
        raise RuntimeError("expected one production compiler command")
    with tempfile.TemporaryDirectory(prefix="wizdns-listener-memory-", dir=root / ".zig-cache") as temporary:
        temporary = Path(temporary)
        shutil.copytree(root / "src", temporary / "src")
        source = temporary / "src/main.zig"
        original = source.read_text()
        marker = "    const allocator = init.gpa;"
        assert original.count(marker) == 1
        source.write_text(original.replace(marker, '    const memory = @import("listener_memory_ledger.zig");\n    memory.selfCheck();\n    var accounting: memory.Accounting = .{ .inner = init.gpa };\n    defer memory.wizdns_memory_report();\n    const allocator = accounting.allocator();', 1))
        shutil.copyfile(root / "tests/tools/listener_memory_ledger.zig", temporary / "src/listener_memory_ledger.zig")
        install = root / "deps/install/x86_64-linux-gnu"
        counter = temporary / "counter.o"
        subprocess.run(["zig", "cc", "-std=c11", "-O0", "-g", "-Wall", "-Wextra", "-Werror", "-I" + str(install / "include"), "-c", str(root / "tests/tools/listener_memory_ledger.c"), "-o", str(counter)], cwd=root, check=True)
        command = shlex.split(commands[0])
        command.remove("--listen=-")
        index = next(i for i, value in enumerate(command) if value.startswith("-Mroot="))
        command[index] = "-Mroot=" + str(source)
        native_hashes = {}
        for library in ("ngtcp2", "nghttp3", "nghttp2"):
            original_archive = install / "lib" / ("lib" + library + ".a")
            native_hashes[library] = hashlib.sha256(original_archive.read_bytes()).hexdigest()
            archive = temporary / original_archive.name
            shutil.copyfile(original_archive, archive)
            member = library + "_mem.c.o"
            obj = temporary / member
            members = subprocess.check_output(["zig", "ar", "t", str(archive)], cwd=root, text=True).splitlines()
            assert members.count(member) == 1
            obj.write_bytes(subprocess.check_output(["zig", "ar", "p", str(archive), member], cwd=root))
            subprocess.run(["objcopy", "--weaken-symbol=" + library + "_mem_default", str(obj)], check=True)
            symbol = library + "_mem_default"
            definitions = subprocess.check_output(["nm", "--defined-only", str(obj)], text=True).splitlines()
            assert any(line.split()[-2:] == ["W", symbol] for line in definitions)
            subprocess.run(["zig", "ar", "r", str(archive), str(obj)], check=True)
            existing = "deps/install/x86_64-linux-gnu/lib/" + original_archive.name
            assert command.count(existing) == 1
            command[command.index(existing)] = str(archive)
        for library, member, domain in (("ssl", "ssl_buffer.cc.o", "tls_buffer"), ("pcre2-8", "pcre2_context.c.o", "regex")):
            original_archive = install / "lib" / ("lib" + library + ".a")
            native_hashes[library] = hashlib.sha256(original_archive.read_bytes()).hexdigest()
            archive = temporary / original_archive.name
            shutil.copyfile(original_archive, archive)
            members = subprocess.check_output(["zig", "ar", "t", str(archive)], text=True).splitlines()
            assert members.count(member) == 1
            obj = temporary / member
            obj.write_bytes(subprocess.check_output(["zig", "ar", "p", str(archive), member]))
            symbols = {name: "wizdns_" + domain + "_" + name for name in ("malloc", "free")}
            subprocess.run(["objcopy", *("--redefine-sym=" + name + "=" + replacement for name, replacement in symbols.items()), str(obj)], check=True)
            imports = {line.split()[-1] for line in subprocess.check_output(["nm", "--undefined-only", str(obj)], text=True).splitlines()}
            assert set(symbols.values()) <= imports
            assert not set(symbols) & imports
            subprocess.run(["zig", "ar", "r", str(archive), str(obj)], check=True)
            existing = "deps/install/x86_64-linux-gnu/lib/" + original_archive.name
            assert command.count(existing) == 1
            command[command.index(existing)] = str(archive)
        binary = temporary / "wizdns-memory"
        command[2:2] = [str(counter)]
        command += ["-femit-bin=" + str(binary)]
        compiled = subprocess.run(command, cwd=root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output.with_suffix(output.suffix + ".compile.log").write_text(compiled.stdout)
        compiled.check_returncode()
        definitions = subprocess.check_output(["nm", "--defined-only", str(binary)], text=True).splitlines()
        for symbol in ("ngtcp2_mem_default", "nghttp2_mem_default", "nghttp3_mem_default", "OPENSSL_memory_alloc", "wizdns_tls_buffer_malloc", "wizdns_tls_buffer_free", "wizdns_regex_malloc", "wizdns_regex_free"):
            assert any(line.split()[-2:] in (["T", symbol], ["t", symbol]) for line in definitions), symbol
        tree_hashes = {}
        for directory, pattern in (("src", "*"), ("tests", "*.zig")):
            digest = hashlib.sha256()
            for path in sorted((root / directory).rglob(pattern)):
                if path.is_file():
                    digest.update(str(path.relative_to(root)).encode() + b"\0" + path.read_bytes() + b"\0")
            tree_hashes[directory] = digest.hexdigest()
        tool_hashes = {name: hashlib.sha256((root / "tests/tools" / name).read_bytes()).hexdigest() for name in ("listener_memory_ledger.c", "listener_memory_ledger.zig", "listener_memory_ledger.py")}
        metadata = {"kind": "metadata", "test_filter": args.test_filter, "target": "x86_64-linux-gnu", "optimize": "Debug", "zig": subprocess.check_output(["zig", "version"], text=True).strip(), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "native_archive_sha256": native_hashes, "src_tree_sha256": tree_hashes["src"], "test_zig_tree_sha256": tree_hashes["tests"], "tool_sha256": tool_hashes, "classification": {"application": "application allocator including custom ngtcp2/nghttp3 allocations and native quota headers", "tls": "BoringSSL OPENSSL_memory allocator", "tls_buffer": "SSLBuffer malloc/free references in a temporary ssl_buffer.cc.o copy only", "quic": "default ngtcp2 allocator only", "h2_h3": "default nghttp2/nghttp3 allocators", "regex": "PCRE2 default malloc/free in a temporary pcre2_context.c.o copy; production uses no JIT or custom contexts"}, "self_checks": "Zig allocation/resize/remap/free including failures; native allocator overlap/realloc/failure/free; TLS record buffer overlap/failure/free; PCRE2 empty batch without allocation, equal allocation counts for first and last hit, code/match scratch allocation/free and every compile allocation failure for parsed pattern, named groups, lookbehind, Unicode class, scan substring and recurse arguments; counters reset before application", "scope": "process-lifetime requested application allocator + BoringSSL OPENSSL_memory and SSLBuffer + default ngtcp2/nghttp2/nghttp3 and production PCRE2 allocators; excludes std.Io infrastructure, other direct libc allocations/kernel, stacks, allocator overhead and RSS"}
        metadata["snapshots"] = "all accounting updates serialized for coherent component bytes at joint and regex peaks; diagnostic locking changes scheduling, not a performance measurement"
        output.write_text(json.dumps(metadata) + "\n")
        env.update(WIZDNS_TEST_BIN=str(binary), WIZDNS_MEMORY_REPORT=str(output))
        result = subprocess.run(["zig", "build", "test-integration", "-Dtest-filter=" + args.test_filter], cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output.with_suffix(output.suffix + ".run.log").write_text(result.stdout)
        result.check_returncode()
        for library, expected in native_hashes.items():
            original_archive = install / "lib" / ("lib" + library + ".a")
            assert hashlib.sha256(original_archive.read_bytes()).hexdigest() == expected
        rows = [json.loads(line) for line in output.read_text().splitlines()][1:]
        if not rows:
            raise RuntimeError("no product memory report; selected tests did not execute an instrumented process")
        for row in rows:
            assert row["application"]["live_bytes"] == row["tls_buffer"]["live_bytes"] == row["quic"]["live_bytes"] == row["h2"]["live_bytes"] == row["h3"]["live_bytes"] == row["regex"]["live_bytes"] == 0
            assert row["joint_retained_bytes"] == row["tls"]["live_bytes"]
            assert row["joint_peak_bytes"] >= max(row[name]["peak_bytes"] for name in ("application", "tls", "tls_buffer", "quic", "h2", "h3", "regex"))
            assert sum(row["at_joint_peak"].values()) == row["joint_peak_bytes"]
            assert row["at_regex_peak"]["regex"] == row["regex"]["peak_bytes"]
            assert sum(row["at_regex_peak"].values()) <= row["joint_peak_bytes"]
            for snapshot in (row["at_joint_peak"], row["at_regex_peak"]):
                assert set(snapshot) == {"application", "tls", "tls_buffer", "quic", "h2", "h3", "regex"}
                assert all(value <= row[name]["peak_bytes"] for name, value in snapshot.items())
        print(output, len(rows), "actual process ledgers")


if __name__ == "__main__":
    main()
