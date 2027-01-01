#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: 2026 Sasank Vishnubhatla
"""Benchmark harness (CV-035; SPEC 24, COV-PERF-001/005/007).

Runs paired coverage-off/coverage-on measurements under the frozen
``bench/protocol.json`` and writes one canonical raw-result bundle
(``sv0cov.benchmark-results`` 1.0). The protocol's SHA-256 is pinned here;
the harness refuses to run against any other protocol bytes, so warmup,
sample count, ordering, retries, and invalidation cannot drift after results
are seen.

A run plan is JSON: ``{"corpus": {...}, "fixtures": [fixture, ...]}`` where a
fixture is::

    {"id": "...", "category": "...", "cwd": "<dir>",
     "arms": {"off": {"argv": [...], "expect": {"exit_code": 0, "stdout_sha256": "..."}},
              "on": {...} | null}}

``stdout_sha256`` may be null when a fixture validates only its exit code.
The plan is produced by ``bench/corpus.py plan``; the harness never invents
commands.

On Linux a program's ``ru_maxrss`` includes the peak of the process that
spawned it, so a small program reads as large as this harness. Where that is
possible, the slot's memory comes from a repeat run under the tiny
``bench/peak_rss.c``, after every timed run of the fixture; wall times are
never taken from a repeat.

    python3 bench/harness.py run --plan plan.json --stage managed-ci-provisional --out results.json
    python3 bench/harness.py host --stage managed-ci-provisional
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import platform
import re
import resource
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sv0cov.formats.canonical_json import decode_canonical, encode  # noqa: E402

PROTOCOL_FILE = ROOT / "bench" / "protocol.json"
PROTOCOL_SHA256 = "e630003f16f609f08fb5a7f3cdb4ec9ac982cf6d608599855457b302b0bdb67e"
STAGES = ("managed-ci-provisional", "managed-ci-recorded", "reference-dedicated", "local-development")
#: What each stage's bundle is (SPEC 24.1, DEC-087). Only reference-dedicated bundles claim conformance
#: themselves; a managed-ci-recorded bundle satisfies an R1 gate only through bench/evaluate.py with the
#: DEC-087 exception record for that gate (CV-410).
LABELS = {
    "managed-ci-provisional": "provisional trend evidence; not performance conformance",
    "managed-ci-recorded": "managed-ci-recorded evidence; satisfies an R1 gate only with its DEC-087 exception record",
    "reference-dedicated": "reference-dedicated evidence",
    "local-development": "provisional trend evidence; not performance conformance",
}
UNKNOWN = "unknown"
DESCRIPTOR_KEYS = (
    "architecture", "clock_source", "c_compiler", "cpu_model", "filesystem", "installed_memory_bytes", "isolation",
    "kernel", "libc", "logical_cpus", "os_build", "os_name", "os_version", "physical_cpus", "power_mode",
    "provider", "python", "runner_image", "runner_label", "stage", "storage_class", "throttling_check",
    "toolchain_revision", "virtualization",
)


class HarnessError(Exception):
    pass


# --- protocol ---------------------------------------------------------------


def load_protocol(path: Path = PROTOCOL_FILE) -> dict:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != PROTOCOL_SHA256:
        raise HarnessError("bench/protocol.json does not match the frozen protocol digest")
    return decode_canonical(data)


def slot_order(slot: int, arms: list[str]) -> list[str]:
    """Counterbalanced ABBA: even slots run off then on, odd slots on then off."""
    if arms == ["off"]:
        return ["off"]
    return ["off", "on"] if slot % 2 == 0 else ["on", "off"]


# --- host descriptor --------------------------------------------------------


def _run_text(argv: list[str]) -> str:
    exe = argv[0]
    if not os.path.isabs(exe) or not os.access(exe, os.X_OK):
        return UNKNOWN
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return UNKNOWN
    return out.splitlines()[0].strip() if out else UNKNOWN


ARM_IMPLEMENTERS = {0x41: "Arm", 0x51: "Qualcomm", 0x61: "Apple", 0x6D: "Microsoft", 0xC0: "Ampere"}
ARM_PARTS = {
    (0x41, 0xD03): "Cortex-A53", (0x41, 0xD07): "Cortex-A57", (0x41, 0xD08): "Cortex-A72", (0x41, 0xD09): "Cortex-A73",
    (0x41, 0xD0A): "Cortex-A75", (0x41, 0xD0B): "Cortex-A76", (0x41, 0xD0C): "Neoverse-N1", (0x41, 0xD0D): "Cortex-A77",
    (0x41, 0xD40): "Neoverse-V1", (0x41, 0xD41): "Cortex-A78", (0x41, 0xD49): "Neoverse-N2", (0x41, 0xD4F): "Neoverse-V2",
    (0x41, 0xD8E): "Neoverse-N3", (0x41, 0xD83): "Neoverse-V3",
    (0xC0, 0xAC3): "Ampere-1", (0xC0, 0xAC4): "Ampere-1A",
    (0x6D, 0xD49): "Cobalt-100",
}


def _cpuinfo_model(text: str) -> str:
    """CPU model from /proc/cpuinfo text: x86 ``model name`` or Arm implementer+part ids."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        value = value.strip()
        if key in ("model name", "cpu model") and value:
            return value
        if key in ("cpu implementer", "cpu part") and value and key not in fields:
            fields[key] = value
    try:
        impl = int(fields["cpu implementer"], 0)
        part = int(fields["cpu part"], 0)
    except (KeyError, ValueError):
        return UNKNOWN
    name = ARM_PARTS.get((impl, part))
    vendor = ARM_IMPLEMENTERS.get(impl)
    if name:
        return f"{vendor} {name}" if vendor and not name.startswith(vendor) else name
    return f"arm implementer {impl:#x} part {part:#x}"


def _cpu_model() -> str:
    if sys.platform == "darwin":
        return _run_text(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"])
    try:
        return _cpuinfo_model(Path("/proc/cpuinfo").read_text())
    except OSError:
        return UNKNOWN


def _unescape_mount(field: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def _mountinfo_fstype(text: str, path: str) -> str:
    """Filesystem type of the longest mount point containing ``path`` (Linux mountinfo text)."""
    best, best_type = -1, UNKNOWN
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        parts = left.split()
        rest = right.split()
        if not sep or len(parts) < 5 or not rest:
            continue
        mount = _unescape_mount(parts[4])
        inside = mount == "/" or path == mount or path.startswith(mount.rstrip("/") + "/")
        if inside and len(mount) > best:
            best, best_type = len(mount), rest[0]
    return best_type


def _work_dir() -> str:
    return os.path.realpath(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir())


def _mount_output_fstype(text: str, path: str) -> str:
    """Filesystem type from macOS ``mount`` output (``dev on /point (type, flags)``)."""
    best, best_type = -1, UNKNOWN
    for line in text.splitlines():
        m = re.match(r"^.+? on (/.*) \(([^,)\s]+)", line)
        if not m:
            continue
        mount = m.group(1)
        inside = mount == "/" or path == mount or path.startswith(mount.rstrip("/") + "/")
        if inside and len(mount) > best:
            best, best_type = len(mount), m.group(2)
    return best_type


def _filesystem(path: str | None = None) -> str:
    path = path or _work_dir()
    if sys.platform == "darwin":
        exe = "/sbin/mount"
        if not os.access(exe, os.X_OK):
            return UNKNOWN
        try:
            return _mount_output_fstype(subprocess.run([exe], capture_output=True, text=True, timeout=10).stdout, path)
        except (OSError, subprocess.SubprocessError):
            return UNKNOWN
    try:
        return _mountinfo_fstype(Path("/proc/self/mountinfo").read_text(), path)
    except OSError:
        return UNKNOWN


def _memory_bytes() -> int | str:
    if sys.platform == "darwin":
        text = _run_text(["/usr/sbin/sysctl", "-n", "hw.memsize"])
        return int(text) if text.isdigit() else UNKNOWN
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError):
        pass
    return UNKNOWN


def _physical_cpus() -> int | str:
    if sys.platform == "darwin":
        text = _run_text(["/usr/sbin/sysctl", "-n", "hw.physicalcpu"])
        return int(text) if text.isdigit() else UNKNOWN
    return UNKNOWN


def _os_version() -> str:
    if sys.platform == "darwin":
        return platform.mac_ver()[0] or UNKNOWN
    try:
        return platform.freedesktop_os_release().get("PRETTY_NAME", UNKNOWN)
    except OSError:
        return UNKNOWN


def host_descriptor(stage: str, toolchain_revision: str = UNKNOWN) -> dict:
    """Observed host facts; anything not observable is the string ``unknown``.

    Contains no absolute path, user name, or host name: the interpreter is
    identified by version, implementation, and executable digest.
    """
    if stage not in STAGES:
        raise HarnessError(f"stage must be one of {', '.join(STAGES)}")
    exe = os.path.realpath(sys.executable)
    with open(exe, "rb") as f:
        exe_digest = hashlib.file_digest(f, "sha256").hexdigest()
    uname = platform.uname()
    github = os.environ.get("GITHUB_ACTIONS") == "true"
    libc = platform.libc_ver()
    d = {
        "architecture": uname.machine or UNKNOWN,
        "clock_source": "time.perf_counter_ns",
        "c_compiler": _run_text(["/usr/bin/cc", "--version"]),
        "cpu_model": _cpu_model(),
        "filesystem": _filesystem(),
        "installed_memory_bytes": _memory_bytes(),
        "isolation": "shared managed runner" if github else UNKNOWN,
        "kernel": uname.release or UNKNOWN,
        "libc": f"{libc[0]} {libc[1]}".strip() if libc[0] else ("darwin libSystem" if sys.platform == "darwin" else UNKNOWN),
        "logical_cpus": os.cpu_count() or UNKNOWN,
        "os_build": uname.version or UNKNOWN,
        "os_name": {"darwin": "macos", "linux": "linux"}.get(sys.platform, sys.platform),
        "os_version": _os_version(),
        "physical_cpus": _physical_cpus(),
        "power_mode": UNKNOWN,
        "provider": "github-actions" if github else UNKNOWN,
        "python": {"executable_sha256": exe_digest, "implementation": sys.implementation.name, "version": platform.python_version()},
        "runner_image": f"{os.environ.get('ImageOS', UNKNOWN)} {os.environ.get('ImageVersion', '')}".strip() if github else UNKNOWN,
        "runner_label": os.environ.get("SV0COV_RUNNER_LABEL", UNKNOWN),
        "stage": stage,
        "storage_class": UNKNOWN,
        "throttling_check": UNKNOWN,
        "toolchain_revision": toolchain_revision,
        "virtualization": "virtual machine" if github else UNKNOWN,
    }
    check_descriptor(d)
    return d


def check_descriptor(d: dict) -> None:
    if sorted(d) != sorted(DESCRIPTOR_KEYS):
        raise HarnessError("host descriptor must have exactly the descriptor keys")
    if d["stage"] not in STAGES:
        raise HarnessError("host descriptor has an unknown stage")
    for key, value in d.items():
        if key == "python":
            if sorted(value) != ["executable_sha256", "implementation", "version"]:
                raise HarnessError("python descriptor must have executable_sha256, implementation, version")
            continue
        if not (isinstance(value, str) and value) and not (isinstance(value, int) and not isinstance(value, bool) and value > 0):
            raise HarnessError(f"descriptor {key} must be a nonempty string or positive integer")
        if isinstance(value, str) and ("/Users/" in value or "/home/" in value):
            raise HarnessError(f"descriptor {key} contains a user path")


def series_key(d: dict) -> str:
    """Results join one trend series only when provider, label, image, and CPU agree."""
    return "|".join(str(d[k]) for k in ("provider", "runner_label", "os_name", "architecture", "cpu_model"))


# --- execution --------------------------------------------------------------


def _maxrss_bytes(ru_maxrss: int) -> int:
    return ru_maxrss if sys.platform == "darwin" else ru_maxrss * 1024


def arm_env(env: dict | None) -> dict:
    """The inherited environment without any SV0COV_* variable, plus ``env`` (a
    coverage-on arm's run ID and profile directory). The runtime refuses to profile
    when an unrecognized SV0COV_* name is set (SPEC 14.3), so a stray one such as
    SV0COV_RUNNER_LABEL would silently time an arm that records nothing."""
    return {**{k: v for k, v in os.environ.items() if not k.startswith("SV0COV_")}, **(env or {})}


def run_once(argv: list[str], cwd: str, expect: dict, timeout: int, env: dict | None = None) -> dict:
    """One measured process: wall time and its max RSS (wait4; on Linux never below this
    harness's own peak, see ``own_memory``), then validation.
    ``env`` is added to the inherited environment as ``arm_env`` builds it."""
    with tempfile.TemporaryFile() as out:
        fired = threading.Event()
        try:
            start = time.perf_counter_ns()
            proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                                    env=arm_env(env))
        except OSError as exc:
            return {"detail": type(exc).__name__, "invalid": "spawn-failure"}

        def kill() -> None:
            fired.set()
            proc.kill()

        timer = threading.Timer(timeout, kill)
        timer.start()
        try:
            _, status, rusage = os.wait4(proc.pid, 0)
        finally:
            timer.cancel()
        elapsed = time.perf_counter_ns() - start
        proc.returncode = os.waitstatus_to_exitcode(status)
        if fired.is_set():
            return {"invalid": "timeout"}
        out.seek(0)
        data = out.read()
    result = {"exit_code": proc.returncode, "rss_bytes": _maxrss_bytes(rusage.ru_maxrss), "wall_ns": elapsed}
    reason = _invalid_reason(proc.returncode, data, expect)
    if reason:
        result["invalid"] = reason
    return result


def _invalid_reason(exit_code: int, stdout: bytes, expect: dict) -> str | None:
    if exit_code != expect["exit_code"]:
        return "nonzero-or-unexpected-exit"
    if expect.get("stdout_sha256") is not None and hashlib.sha256(stdout).hexdigest() != expect["stdout_sha256"]:
        return "output-validation-failure"
    return None


@functools.cache
def _peak_rss_tool() -> tuple[tempfile.TemporaryDirectory, str]:
    """``bench/peak_rss.c`` built once per harness process, in a directory removed at exit."""
    td = tempfile.TemporaryDirectory(prefix="sv0cov-peak-rss-")
    exe = os.path.join(td.name, "peak_rss")
    try:
        subprocess.run([os.environ.get("CC") or "cc", "-O2", "-o", exe, str(ROOT / "bench" / "peak_rss.c")], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise HarnessError("measuring a small program's memory on Linux needs a C compiler for bench/peak_rss.c") from exc
    return td, exe


def own_memory(run: dict, argv: list[str], cwd: str, expect: dict, timeout: int, env: dict | None = None) -> None:
    """Replaces a Linux run's ``rss_bytes`` with the program's own when it may be this harness's:
    a repeat run under ``peak_rss``. A reading above twice the harness's peak (the kernel's
    counters are approximate) is the program's already. A failing repeat invalidates the run."""
    if sys.platform != "linux" or run["rss_bytes"] > 2 * _maxrss_bytes(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss):
        return
    tool, exe = _peak_rss_tool()
    report = Path(tool.name, "report")
    report.unlink(missing_ok=True)
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen([exe, str(report), *argv], cwd=cwd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                                env=arm_env(env), start_new_session=True)
        try:
            proc.wait(timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)  # the tool and the program it runs
            proc.wait()
            run["invalid"] = "timeout"
            return
        if proc.returncode != 0:
            run["invalid"] = "spawn-failure"
            return
        out.seek(0)
        data = out.read()
    exit_code, maxrss = map(int, report.read_text().split())
    reason = _invalid_reason(exit_code, data, expect)
    if reason:
        run["invalid"] = reason
    else:
        run["rss_bytes"] = _maxrss_bytes(maxrss)


def run_fixture(fixture: dict, protocol: dict) -> dict:
    arms = ["off"] if fixture["arms"].get("on") is None else ["off", "on"]
    warmup = protocol["samples"]["warmup_slots"]
    measured = protocol["samples"]["measured_slots"]
    attempts_max = protocol["retry"]["max_attempts_per_slot"]
    timeout = protocol["timeout_seconds"]
    slots = []
    invalid_slots = 0
    for slot in range(warmup + measured):
        attempts = []
        for _ in range(attempts_max):
            runs = {}
            for arm in slot_order(slot, arms):
                spec = fixture["arms"][arm]
                runs[arm] = run_once(spec["argv"], fixture["cwd"], spec["expect"], timeout, spec.get("env"))
            attempts.append({"order": slot_order(slot, arms), "runs": runs})
            if not any("invalid" in r for r in runs.values()):
                break
        slots.append({"attempts": attempts, "slot": slot, "warmup": slot < warmup})
    for s in slots:  # after every timed run, so no repeat run sits between two timed ones
        runs = s["attempts"][-1]["runs"]
        if not any("invalid" in r for r in runs.values()):
            for arm, run in runs.items():
                spec = fixture["arms"][arm]
                own_memory(run, spec["argv"], fixture["cwd"], spec["expect"], timeout, spec.get("env"))
        s["valid"] = not any("invalid" in r for r in runs.values())
        if not s["valid"] and not s["warmup"]:
            invalid_slots += 1
    budget = protocol["retry"]["max_invalid_slots_basis_points"]
    fixture_valid = invalid_slots * 10000 <= measured * budget
    stats = {arm: statistics([s["attempts"][-1]["runs"][arm] for s in slots if s["valid"] and not s["warmup"]]) for arm in arms}
    result = {
        "arms": arms,
        "category": fixture["category"],
        "id": fixture["id"],
        "invalid_slots": invalid_slots,
        "slots": slots,
        "statistics": stats,
        "valid": fixture_valid,
    }
    if fixture.get("facts"):
        result["facts"] = fixture["facts"]  # planned points, artifact sizes: what the budgets compare with
    if not fixture_valid:
        result["invalid"] = "invalid-slots-over-budget"
    if arms == ["off", "on"] and fixture_valid and stats["off"]["wall_ns"]["p95"]:
        result["overhead_p95_ratio_ppm"] = stats["on"]["wall_ns"]["p95"] * 1_000_000 // stats["off"]["wall_ns"]["p95"]
    return result


def nearest_rank(sorted_values: list[int], q_num: int, q_den: int) -> int:
    """Nearest-rank quantile q = q_num/q_den over sorted values (no interpolation)."""
    rank = max(1, -(-len(sorted_values) * q_num // q_den))
    return sorted_values[rank - 1]


# Sample variance is in squared measurement units, so in raw nanoseconds or bytes it
# leaves the canonical-JSON integer range (2**64 - 1) as soon as the standard deviation
# passes ~4.3 s or ~4.3 GB (a noisy managed macOS runner does that on a long fixture).
# It is therefore reported in a coarser, recorded unit: (divisor, unit label).
VARIANCE_UNITS = {"wall_ns": (1_000, "us^2"), "rss_bytes": (1_024, "KiB^2")}


def statistics(runs: list[dict]) -> dict:
    out = {}
    for key in ("wall_ns", "rss_bytes"):
        values = sorted(r[key] for r in runs)
        if not values:
            out[key] = {"count": 0}
            continue
        n = len(values)
        mean_num = sum(values)
        div, var_unit = VARIANCE_UNITS[key]
        var = sum((v * n - mean_num) ** 2 for v in values) // (n * n * (n - 1) * div * div) if n > 1 else 0
        q1, q3 = nearest_rank(values, 1, 4), nearest_rank(values, 3, 4)
        iqr = q3 - q1
        out[key] = {
            "count": n,
            "iqr": iqr,
            "max": values[-1],
            "mean": mean_num // n,
            "median": nearest_rank(values, 1, 2),
            "min": values[0],
            "outliers": sum(1 for v in values if v < q1 - 3 * iqr or v > q3 + 3 * iqr),
            "p95": nearest_rank(values, 95, 100),
            "variance": var,
            "variance_unit": var_unit,
        }
    return out


# --- bundle -----------------------------------------------------------------


def run_plan(plan: dict, stage: str, toolchain_revision: str = UNKNOWN) -> bytes:
    protocol = load_protocol()
    host = host_descriptor(stage, toolchain_revision)
    results = [run_fixture(f, protocol) for f in plan["fixtures"]]
    if host_descriptor(stage, toolchain_revision) != host:
        raise HarnessError("host descriptor drifted during the campaign; results are invalid")
    bundle = {
        "conformance": stage == "reference-dedicated",
        "corpus": plan["corpus"],
        "fixtures": results,
        "host": host,
        "label": LABELS[stage],
        "protocol_sha256": PROTOCOL_SHA256,
        "schema": "sv0cov.benchmark-results",
        "series": series_key(host),
        "version": "1.0",
    }
    data = encode(bundle)
    validate_bundle(data)
    return data


def validate_bundle(data: bytes) -> dict:
    b = decode_canonical(data)
    keys = ["conformance", "corpus", "fixtures", "host", "label", "protocol_sha256", "schema", "series", "version"]
    if sorted(b) != keys or b["schema"] != "sv0cov.benchmark-results" or b["version"] != "1.0":
        raise HarnessError("not an sv0cov.benchmark-results 1.0 bundle")
    if b["protocol_sha256"] != PROTOCOL_SHA256:
        raise HarnessError("bundle was produced under a different protocol")
    check_descriptor(b["host"])
    if b["conformance"] != (b["host"]["stage"] == "reference-dedicated"):
        raise HarnessError("only reference-dedicated bundles may claim conformance")
    if b["label"] != LABELS[b["host"]["stage"]]:
        raise HarnessError("the bundle's label is not its stage's")
    if b["series"] != series_key(b["host"]):
        raise HarnessError("series key does not match the host descriptor")
    ids = [f["id"] for f in b["fixtures"]]
    if len(set(ids)) != len(ids):
        raise HarnessError("fixture ids must be unique")
    return b


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--plan", type=Path, required=True)
    r.add_argument("--stage", required=True, choices=STAGES)
    r.add_argument("--toolchain-revision", default=UNKNOWN)
    r.add_argument("--out", type=Path, required=True)
    h = sub.add_parser("host")
    h.add_argument("--stage", required=True, choices=STAGES)
    h.add_argument("--toolchain-revision", default=UNKNOWN)
    args = ap.parse_args()
    if args.cmd == "host":
        sys.stdout.buffer.write(encode(host_descriptor(args.stage, args.toolchain_revision)))
        return 0
    plan = json.loads(args.plan.read_bytes())
    data = run_plan(plan, args.stage, args.toolchain_revision)
    args.out.write_bytes(data)
    bad = [f["id"] for f in json.loads(data)["fixtures"] if not f["valid"]]
    print(f"harness: {len(json.loads(data)['fixtures'])} fixture(s), invalid: {bad or 'none'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
