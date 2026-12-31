#!/usr/bin/env python3
"""Measure actual listener processes with one application/TLS/QUIC/H2/H3/PCRE2 requested-byte ledger (Linux ELF only)."""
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
    parser.add_argument("--output", type=Path, required=True, help="JSONL result file (overwritten)")
    parser.add_argument("--test-filter", required=True, help="existing integration test selector; tests retain their assertions")
    args = parser.parse_args()
    output = args.output.resolve()
    env, command = prepare(parser, output, "test-integration", "wizdns")
    with tempfile.TemporaryDirectory(prefix="wizdns-listener-memory-", dir=ROOT / ".zig-cache") as temporary:
        temporary = Path(temporary)
        shutil.copytree(ROOT / "src", temporary / "src")
        source = temporary / "src/main.zig"
        original = source.read_text()
        marker = "    const allocator = init.gpa;"
        assert original.count(marker) == 1
        source.write_text(original.replace(marker, '    const memory = @import("listener_memory_ledger.zig");\n    memory.selfCheck();\n    var accounting: memory.Accounting = .{ .inner = init.gpa };\n    defer memory.wizdns_memory_report();\n    const allocator = accounting.allocator();', 1))
        shutil.copyfile(ROOT / "tests/tools/listener_memory_ledger.zig", temporary / "src/listener_memory_ledger.zig")
        install = ROOT / "deps/install/x86_64-linux-gnu"
        counter = temporary / "counter.o"
        subprocess.run(["zig", "cc", "-std=c11", "-O0", "-g", "-Wall", "-Wextra", "-Werror", "-I" + str(install / "include"), "-c", str(ROOT / "tests/tools/listener_memory_ledger.c"), "-o", str(counter)], cwd=ROOT, check=True)
        index = next(i for i, value in enumerate(command) if value.startswith("-Mroot="))
        command[index] = "-Mroot=" + str(source)
        native_hashes = {}
        members = (
            ("ngtcp2", "ngtcp2_mem.c.o", None),
            ("nghttp3", "nghttp3_mem.c.o", None),
            ("nghttp2", "nghttp2_mem.c.o", None),
            ("ssl", "ssl_buffer.cc.o", "tls_buffer"),
            ("pcre2-8", "pcre2_context.c.o", "regex"),
        )
        for library, member, domain in members:
            original_archive = install / "lib" / ("lib" + library + ".a")
            native_hashes[library] = hashlib.sha256(original_archive.read_bytes()).hexdigest()
            archive = temporary / original_archive.name
            shutil.copyfile(original_archive, archive)
            entries = subprocess.check_output(["zig", "ar", "t", archive], text=True).splitlines()
            assert entries.count(member) == 1
            obj = temporary / member
            obj.write_bytes(subprocess.check_output(["zig", "ar", "p", archive, member]))
            if domain is None:
                symbol = library + "_mem_default"
                subprocess.run(["objcopy", "--weaken-symbol=" + symbol, obj], check=True)
                definitions = subprocess.check_output(["nm", "--defined-only", obj], text=True).splitlines()
                assert any(line.split()[-2:] == ["W", symbol] for line in definitions)
            else:
                symbols = {name: f"wizdns_{domain}_{name}" for name in ("malloc", "free")}
                replacements = [f"--redefine-sym={key}={value}" for key, value in symbols.items()]
                subprocess.run(["objcopy", *replacements, obj], check=True)
                imports = subprocess.check_output(["nm", "--undefined-only", obj], text=True).splitlines()
                names = {line.split()[-1] for line in imports}
                assert set(symbols.values()) <= names and not names.intersection(symbols)
            subprocess.run(["zig", "ar", "r", archive, obj], check=True)
            existing = str(original_archive.relative_to(ROOT))
            assert command.count(existing) == 1
            command[command.index(existing)] = str(archive)
        binary = temporary / "wizdns-memory"
        command[2:2] = [str(counter)]
        command += ["-femit-bin=" + str(binary)]
        run_logged(command, env, output, "compile")
        definitions = subprocess.check_output(["nm", "--defined-only", str(binary)], text=True).splitlines()
        for symbol in ("ngtcp2_mem_default", "nghttp2_mem_default", "nghttp3_mem_default", "OPENSSL_memory_alloc", "wizdns_tls_buffer_malloc", "wizdns_tls_buffer_free", "wizdns_regex_malloc", "wizdns_regex_free"):
            assert any(line.split()[-2:] in (["T", symbol], ["t", symbol]) for line in definitions), symbol
        tree_hashes = {}
        for directory, pattern in (("src", "*"), ("tests", "*.zig")):
            digest = hashlib.sha256()
            for path in sorted((ROOT / directory).rglob(pattern)):
                if path.is_file():
                    digest.update(str(path.relative_to(ROOT)).encode() + b"\0" + path.read_bytes() + b"\0")
            tree_hashes[directory] = digest.hexdigest()
        tool_hashes = {name: hashlib.sha256((ROOT / "tests/tools" / name).read_bytes()).hexdigest() for name in ("listener_memory_ledger.c", "listener_memory_ledger.zig", "listener_memory_ledger.py", "memory_probe.py")}
        tool_hashes["native_memory.h"] = hashlib.sha256((ROOT / "tests/support/transport/native_memory.h").read_bytes()).hexdigest()
        metadata = {"kind": "metadata", "test_filter": args.test_filter, "target": "x86_64-linux-gnu", "optimize": "Debug", "zig": subprocess.check_output(["zig", "version"], text=True).strip(), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "native_archive_sha256": native_hashes, "src_tree_sha256": tree_hashes["src"], "test_zig_tree_sha256": tree_hashes["tests"], "tool_sha256": tool_hashes, "classification": {"application": "application allocator including custom ngtcp2/nghttp3 allocations and native quota headers", "tls": "BoringSSL OPENSSL_memory allocator", "tls_buffer": "SSLBuffer malloc/free references in a temporary ssl_buffer.cc.o copy only", "quic": "default ngtcp2 allocator only", "h2_h3": "default nghttp2/nghttp3 allocators", "regex": "PCRE2 default malloc/free in a temporary pcre2_context.c.o copy; production uses no JIT or custom contexts"}, "self_checks": "Zig allocation/resize/remap/free including failures; native allocator overlap/realloc/failure/free; TLS record buffer overlap/failure/free; PCRE2 empty batch and anchored prefix misses without allocation, no additional allocation on a last hit with reused scratch, code/match scratch allocation/free and every compile allocation failure for parsed pattern, named groups, lookbehind, Unicode class, scan substring and recurse arguments; counters reset before application", "scope": "process-lifetime requested application allocator + BoringSSL OPENSSL_memory and SSLBuffer + default ngtcp2/nghttp2/nghttp3 and production PCRE2 allocators; excludes std.Io infrastructure, other direct libc allocations/kernel, stacks, allocator overhead and RSS"}
        metadata["snapshots"] = "all accounting updates serialized for coherent component bytes at joint and regex peaks; diagnostic locking changes scheduling, not a performance measurement"
        output.write_text(json.dumps(metadata) + "\n")
        env.update(WIZDNS_TEST_BIN=str(binary), WIZDNS_MEMORY_REPORT=str(output))
        run_logged(["zig", "build", "test-integration", "-Dtest-filter=" + args.test_filter], env, output, "run")
        for library, expected in native_hashes.items():
            original_archive = install / "lib" / ("lib" + library + ".a")
            assert hashlib.sha256(original_archive.read_bytes()).hexdigest() == expected
        rows = [json.loads(line) for line in output.read_text().splitlines()][1:]
        if not rows:
            raise RuntimeError("no product memory report; selected tests did not execute an instrumented process")
        domains = {"application", "tls", "tls_buffer", "quic", "h2", "h3", "regex"}
        for row in rows:
            assert all(row[name]["live_bytes"] == 0 for name in domains - {"tls"})
            assert row["joint_retained_bytes"] == row["tls"]["live_bytes"]
            assert row["joint_peak_bytes"] >= max(row[name]["peak_bytes"] for name in domains)
            assert sum(row["at_joint_peak"].values()) == row["joint_peak_bytes"]
            assert row["at_regex_peak"]["regex"] == row["regex"]["peak_bytes"]
            assert sum(row["at_regex_peak"].values()) <= row["joint_peak_bytes"]
            for snapshot in (row["at_joint_peak"], row["at_regex_peak"]):
                assert set(snapshot) == domains
                assert all(value <= row[name]["peak_bytes"] for name, value in snapshot.items())
        print(output, len(rows), "actual process ledgers")


if __name__ == "__main__":
    main()
