#!/usr/bin/env python3
"""
Compute function-level overlap between our fuzzing coverage and OSS-Fuzz (FuzzIntrospector).

Inputs:
  - Project name (mapped to an OSS-Fuzz project name, used to call
    `https://introspector.oss-fuzz.com/api/all-functions?project=<project>`).
  - Our own function-coverage JSON (produced by `profdata_coverage_export`).

Outputs:
  - A JSON blob that summarizes:
      * Functions only covered by us (`mine_not_oss`)
      * Functions only covered by OSS-Fuzz (`oss_not_mine`)
      * Functions covered by both (`both`)
      * Functions covered by us but not present in FuzzIntrospector's function table
        (`mine_not_in_oss_function_list`)
      * Functions covered by us that exist in the OSS function table but are
        uncovered by OSS-Fuzz at runtime (`mine_in_oss_but_uncovered_by_oss`)
  - A short human-readable summary on stdout.

Matching strategy (core idea):
  - OSS-Fuzz side: prefer `raw_function_name` as the canonical key
    (for C it often equals the normal function name; for C++ it is the mangled
     name, e.g. `_ZN3re23RE2C2EPKc`).
  - Our side: extract a canonical key from `covered_functions[i]["name"]`:
      * If a colon is present, e.g. `re2.cc:_ZZN3re23RE24Init...` or
        `cmsxform.c:SetWhitePoint`, use the part after the last colon
        (e.g. `_ZZ...` / `SetWhitePoint`).
      * Otherwise, use the full string (e.g. `ares_addr_is_linklocal`,
        `cmsxyY2XYZ`).
  - Both sides compare sets of these "raw symbol" keys so that C and C++ match
    as much as possible.

If `llvm-cxxfilt` is installed, C++-looking mangled names are demangled for
readability (this does not affect matching, only the output fields).

References:
  - FuzzIntrospector all-functions API: `https://introspector.oss-fuzz.com/api/all-functions?project=re2`
  - JSON structure exported by `profdata_coverage_export.rs` in this repository.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import requests

FUZZINTROSPECTOR_API = "https://introspector.oss-fuzz.com/api"


# Keep the same project-name mapping convention as `compare_with_oss-fuzz.py`.
PROJECT_NAME_MAPPING: Dict[str, str] = {
    "cJSON": "cjson",
    "cre2": "re2",
    "libmagic": "file",
    # Extend as needed
}


def _detect_cxxfilt() -> Optional[str]:
    """
    Detect a suitable C++ demangler binary.

    Priority:
      1) Respect an explicit override via $LLVM_CXXFILT, if it points to an
         existing executable.
      2) Look for 'llvm-cxxfilt' on PATH.
      3) Look for any 'llvm-cxxfilt-<version>' on PATH (e.g. llvm-cxxfilt-18).
      4) Fall back to 'c++filt' if present.
    """
    # 1) Explicit override.
    override = os.environ.get("LLVM_CXXFILT")
    if override and shutil.which(override):
        return override

    # 2) Plain llvm-cxxfilt.
    path = shutil.which("llvm-cxxfilt")
    if path:
        return path

    # 3) Any llvm-cxxfilt-<version> on PATH.
    for dir_path in os.environ.get("PATH", "").split(os.pathsep):
        if not dir_path:
            continue
        try:
            for name in os.listdir(dir_path):
                if not name.startswith("llvm-cxxfilt"):
                    continue
                candidate = os.path.join(dir_path, name)
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    return candidate
        except OSError:
            continue

    # 4) Generic c++filt as a last resort.
    path = shutil.which("c++filt")
    if path:
        return path

    return None


# Discover demangler once at import time to avoid repeated PATH scans.
CXXFILT_PATH: Optional[str] = _detect_cxxfilt()


def map_project_name(project: str) -> str:
    mapped = PROJECT_NAME_MAPPING.get(project, project)
    if mapped != project:
        print(f"[info] Map project name: {project} -> {mapped}")
    return mapped


def get_cache_dir() -> Path:
    """
    Return the cache directory for FuzzIntrospector data, creating it if needed.
    By default this is:
      - $XDG_CACHE_HOME/FuzzIntrospector if XDG_CACHE_HOME is set, or
      - ~/.cache/FuzzIntrospector otherwise.
    """
    base_env = os.environ.get("XDG_CACHE_HOME")
    if base_env:
        base = Path(base_env)
    else:
        base = Path.home() / ".cache"
    cache_dir = base / "FuzzIntrospector"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir


def _safe_cache_key(s: str) -> str:
    """
    Make a string safe to use as part of a filename.
    """
    s = s.strip()
    if not s:
        return "unknown"
    # Replace path separators and other unsafe chars with '_'.
    s = s.replace(os.sep, "_").replace("/", "_")
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", s)
    return s[:200]


def _looks_like_cpp_mangled(name: str) -> bool:
    """
    Heuristically decide whether this looks like a C++ mangled name (Itanium ABI):
      - Typical prefix: _Z...
      - Lambdas / internal names also start with _Z, e.g. _ZZN3re2...
    """
    return name.startswith("_Z")


@lru_cache(maxsize=4096)
def demangle_if_possible(name: str) -> Optional[str]:
    """
    Demangle a C++ symbol using llvm-cxxfilt if available.
    - Only attempt if the name looks like a C++ mangled symbol.
    - If `llvm-cxxfilt` is not available or demangling fails, return None.
    """
    if not _looks_like_cpp_mangled(name):
        return None

    if not CXXFILT_PATH:
        return None

    try:
        proc = subprocess.run(
            [CXXFILT_PATH, name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return None
        out = proc.stdout.strip()
        return out or None
    except Exception:
        return None


def canonicalize_symbol_key(symbol: str) -> str:
    """
    Build a canonical key for a symbol name, aiming for a stable identifier that
    matches between our coverage JSON and FuzzIntrospector's all-functions.

    Strategy:
      - Prefer a *demangled* view of the symbol, then normalize away
        implementation details like `std::__1::` vs `std::`, ABI tags, and
        whitespace differences.
      - Fall back to a lightly-normalized mangled form if demangling fails.
    """
    symbol = (symbol or "").strip()
    if not symbol:
        return symbol

    if _looks_like_cpp_mangled(symbol):
        dem = demangle_if_possible(symbol)
        if dem:
            s = dem.strip()
            # Strip ABI annotations and libc++'s std::__1 namespace tag.
            s = re.sub(r"\[abi:[^\]]+\]", "", s)
            s = s.replace("std::__1::", "std::")
            # Normalize whitespace.
            s = re.sub(r"\s+", " ", s)
            return s.strip()

        # Fallback: normalize common Itanium ABI tags in the mangled name itself,
        # e.g. B5cxx11 that appears before the final 'E'.
        stripped = re.sub(r"B[0-9A-Za-z_]+(?=E)", "", symbol)
        return stripped

    # Non-mangled, likely already a human-readable name or signature.
    s = symbol.strip()
    s = re.sub(r"\[abi:[^\]]+\]", "", s)
    s = s.replace("std::__1::", "std::")
    s = re.sub(r"\s+", " ", s)
    return s.strip()


def canonicalize_my_name(name: str) -> str:
    """
    Canonicalization rules on *our* side
    (the `covered_functions[i].name` field from `profdata_coverage_export`):
      - C examples:
          * "ares_addr_is_linklocal"
          * "ares_addrinfo2hostent.c:ai_naddr"
      - C++ examples:
          * "re2.cc:_ZZN3re23RE24InitESt17basic_string_viewIcSt11char_traitsIcEERKNS0_7OptionsEENK3$_0clEv"
          * "simplify.cc:_ZN3re2L16ChildArgsChangedEPNS_6RegexpEPS1_"
      - lcms examples:
          * "cmsxform.c:PrecalculatedXFORM"
          * "cmsxform.c:SetWhitePoint"
          * "cmsxyY2XYZ"

    Strategy:
      - If there is a colon, take the substring after the last colon
        (to support patterns like "re2.cc:..." / "file.c:FuncName").
      - Then normalize that substring with `canonicalize_symbol_key`, so that
        C++ ABI differences (e.g. B5cxx11, [abi:cxx11]) do not break matching.
    """
    if ":" in name:
        base = name.rsplit(":", 1)[1]
    else:
        base = name
    return canonicalize_symbol_key(base)


def canonicalize_oss_entry(entry: Dict[str, Any]) -> Optional[str]:
    """
    Compute the canonical key for a FuzzIntrospector all-functions entry:
      - Prefer mangled `raw_function_name` (more stable for matching).
      - Fall back to `function_name` / `name` / `debug_summary.name` when
        raw name is missing (common for plain C code).
    """
    raw = entry.get("raw_function_name")
    if isinstance(raw, str) and raw.strip():
        return canonicalize_symbol_key(raw)

    name = (
        entry.get("function_name")
        or entry.get("name")
        or (entry.get("debug_summary") or {}).get("name")
    )
    if isinstance(name, str) and name.strip():
        return canonicalize_symbol_key(name)
    return None


def _get_oss_runtime_signal(entry: Dict[str, Any]) -> float:
    """
    Extract the runtime-coverage "signal" from a FuzzIntrospector function entry.
    Currently (see `compare_with_oss-fuzz.py`) we look at:
      - runtime_coverage_percent
      - runtime_hitcount / hitcount / runtime_hits
    """
    for key in ("runtime_coverage_percent", "runtime_hitcount", "hitcount", "runtime_hits"):
        val = entry.get(key)
        if isinstance(val, (int, float)):
            return float(val)
    return 0.0


def fetch_oss_functions(project: str) -> List[Dict[str, Any]]:
    """
    Call FuzzIntrospector `/api/all-functions?project=...`.
    Example: `https://introspector.oss-fuzz.com/api/all-functions?project=re2`
    """
    def _extract_functions_from_payload(payload: Any, label: str) -> List[Dict[str, Any]]:
        """
        Normalize different payload shapes into a list of function entries.
        """
        if isinstance(payload, dict):
            if payload.get("result") == "error":
                return []
            fns = payload.get("functions")
            if isinstance(fns, list):
                print(f"[info]   got {len(fns)} entries for {label}")
                return fns
        if isinstance(payload, list):
            print(f"[info]   got {len(payload)} entries (list payload) for {label}")
            return payload
        return []

    cache_dir = get_cache_dir()
    cache_key = _safe_cache_key(project)
    cache_path = cache_dir / f"all-functions_{cache_key}.json"

    # Try cache first.
    if cache_path.is_file():
        try:
            with open(cache_path, "r") as f:
                payload = json.load(f)
            print(f"[info] Loaded all-functions from cache: {cache_path}")
            cached_fns = _extract_functions_from_payload(payload, f"{project} (cache)")
            if cached_fns:
                return cached_fns
        except Exception as e:
            print(f"[warn] Failed to read cache file {cache_path}: {e}")

    # Fallback to live API requests.
    session = requests.Session()
    variants = [project, project.lower(), project.upper()]
    last_err: Optional[str] = None
    for variant in variants:
        url = f"{FUZZINTROSPECTOR_API}/all-functions?project={variant}"
        print(f"[info] Fetch all-functions from: {url}")
        try:
            resp = session.get(url, timeout=60)
            if resp.status_code != 200:
                last_err = f"HTTP {resp.status_code}"
                continue
            payload = resp.json()
            fns = _extract_functions_from_payload(payload, variant)
            if not fns:
                # No usable function list in this payload.
                continue
            # Save payload to cache for next time.
            try:
                with open(cache_path, "w") as f:
                    json.dump(payload, f, indent=2)
                print(f"[info] Cached all-functions payload to: {cache_path}")
            except Exception as e:
                print(f"[warn] Failed to write cache file {cache_path}: {e}")
            return fns
        except Exception as e:
            last_err = str(e)
            continue

    print(f"[warn] Failed to fetch all-functions for {project} (last error: {last_err})")
    return []


@dataclass
class MyFunctionInfo:
    canonical: str
    total_count: int = 0
    raw_names: Set[str] = field(default_factory=set)


@dataclass
class OssFunctionInfo:
    canonical: str
    runtime_signal: float = 0.0
    function_name: Optional[str] = None
    function_filename: Optional[str] = None
    reached_by_fuzzers: Any = None


def load_my_functions(json_path: str) -> Dict[str, MyFunctionInfo]:
    """
    Load our coverage JSON (output of `profdata_coverage_export`) and aggregate
    by canonical key.
    Expected structure (from `profdata_coverage_export.rs`):
      {
        "covered_functions": [
          {"name": "<func-name>", "count": <u64>},
          ...
        ],
        ...
      }
    """
    with open(json_path, "r") as f:
        data = json.load(f)

    items = data.get("covered_functions") or []
    if not isinstance(items, list):
        raise SystemExit(f"Input JSON {json_path!r} does not contain 'covered_functions' list")

    out: Dict[str, MyFunctionInfo] = {}
    for it in items:
        if not isinstance(it, dict):
            continue
        name = it.get("name")
        count = it.get("count", 0)
        if not isinstance(name, str):
            continue
        if not isinstance(count, int):
            try:
                count = int(count)
            except Exception:
                count = 0

        canon = canonicalize_my_name(name)
        if not canon:
            continue

        info = out.get(canon)
        if not info:
            info = MyFunctionInfo(canonical=canon, total_count=0, raw_names=set())
            out[canon] = info
        info.total_count += count
        info.raw_names.add(name)

    return out


def build_oss_function_map(entries: List[Dict[str, Any]], only_covered: bool = True) -> Dict[str, OssFunctionInfo]:
    """
    Convert FuzzIntrospector all-functions entries into a canonical-key -> info map.
    By default we only keep functions that have a non-zero runtime signal
    (runtime_signal > 0), which represent functions covered by OSS-Fuzz.
    """
    out: Dict[str, OssFunctionInfo] = {}
    for fn in entries or []:
        if not isinstance(fn, dict):
            continue
        canon = canonicalize_oss_entry(fn)
        if not canon:
            continue
        runtime = _get_oss_runtime_signal(fn)
        if only_covered and runtime <= 0.0:
            continue

        info = out.get(canon)
        if not info:
            info = OssFunctionInfo(
                canonical=canon,
                runtime_signal=runtime,
                function_name=(
                    fn.get("function_name")
                    or fn.get("name")
                    or (fn.get("debug_summary") or {}).get("name")
                ),
                function_filename=fn.get("function_filename") or fn.get("file_path") or fn.get("filename"),
                reached_by_fuzzers=fn.get("reached_by_fuzzers"),
            )
            out[canon] = info
        else:
            # 多个条目同一 canonical 时，累加 runtime_signal
            info.runtime_signal += runtime

    return out


def compute_overlap(
    my_funcs: Dict[str, MyFunctionInfo],
    oss_funcs: Dict[str, OssFunctionInfo],
    oss_all_keys: Set[str],
) -> Dict[str, Any]:
    """
    Compute the set relations:
      - mine_only: canonical keys that appear only in our coverage
      - oss_only: canonical keys that appear only in OSS-Fuzz coverage
      - both: canonical keys that appear in both sets
    """
    my_keys = set(my_funcs.keys())
    # print(my_keys)
    oss_keys = set(oss_funcs.keys())
    # print(oss_keys)
    mine_only = sorted(my_keys - oss_keys)
    oss_only = sorted(oss_keys - my_keys)
    both = sorted(my_keys & oss_keys)

    # Further split our-only coverage into:
    #   - mine_not_in_oss_list:
    #       covered by us, but the symbol does not appear at all in the
    #       FuzzIntrospector all-functions list.
    #   - mine_in_oss_but_uncovered_by_oss:
    #       appears in all-functions, covered by us, but uncovered by OSS-Fuzz
    #       (i.e., runtime_signal == 0 on the OSS side).
    mine_not_in_oss_list = sorted(my_keys - oss_all_keys)
    mine_in_oss_but_uncovered_by_oss = sorted((my_keys & oss_all_keys) - oss_keys)

    # Precompute demangled names in parallel where possible, to avoid
    # serially calling llvm-cxxfilt for thousands of symbols.
    demangled_cache: Dict[str, Optional[str]] = {}
    if CXXFILT_PATH:
        to_demangle = [k for k in (my_keys | oss_keys) if _looks_like_cpp_mangled(k)]
        if to_demangle:
            workers = min(32, (os.cpu_count() or 4))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for k, dm in zip(to_demangle, pool.map(demangle_if_possible, to_demangle)):
                    demangled_cache[k] = dm

    def _fmt_demangled(k: str) -> Optional[str]:
        if k in demangled_cache:
            return demangled_cache[k]
        return demangle_if_possible(k)

    res: Dict[str, Any] = {
        "summary": {
            "my_total_functions": len(my_keys),
            "oss_total_functions": len(oss_keys),
            "intersection": len(both),
            "mine_not_oss": len(mine_only),
            "oss_not_mine": len(oss_only),
            # Extra finer-grained stats:
            "mine_not_in_oss_function_list": len(mine_not_in_oss_list),
            "mine_in_oss_but_uncovered_by_oss": len(mine_in_oss_but_uncovered_by_oss),
        },
        "mine_not_oss": [
            {
                "symbol": k,
                "demangled": _fmt_demangled(k),
                "my_total_count": my_funcs[k].total_count,
                "my_raw_names": sorted(my_funcs[k].raw_names),
            }
            for k in mine_only
        ],
        "oss_not_mine": [
            {
                "symbol": k,
                "demangled": _fmt_demangled(k),
                "oss_runtime_signal": oss_funcs[k].runtime_signal,
                "oss_function_name": oss_funcs[k].function_name,
                "oss_function_filename": oss_funcs[k].function_filename,
                "oss_reached_by_fuzzers": oss_funcs[k].reached_by_fuzzers,
            }
            for k in oss_only
        ],
        "both": [
            {
                "symbol": k,
                "demangled": _fmt_demangled(k),
                "my_total_count": my_funcs[k].total_count,
                "oss_runtime_signal": oss_funcs[k].runtime_signal,
                "my_raw_names": sorted(my_funcs[k].raw_names),
                "oss_function_name": oss_funcs[k].function_name,
                "oss_function_filename": oss_funcs[k].function_filename,
            }
            for k in both
        ],
        "mine_not_in_oss_function_list": [
            {
                "symbol": k,
                "demangled": _fmt_demangled(k),
                "my_total_count": my_funcs[k].total_count,
                "my_raw_names": sorted(my_funcs[k].raw_names),
            }
            for k in mine_not_in_oss_list
        ],
        "mine_in_oss_but_uncovered_by_oss": [
            {
                "symbol": k,
                "demangled": _fmt_demangled(k),
                "my_total_count": my_funcs[k].total_count,
                "my_raw_names": sorted(my_funcs[k].raw_names),
            }
            for k in mine_in_oss_but_uncovered_by_oss
        ],
    }
    return res


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Compare our function coverage JSON (from profdata_coverage_export) "
            "with OSS-Fuzz function coverage from FuzzIntrospector all-functions API."
        )
    )
    p.add_argument(
        "-p",
        "--project",
        required=True,
        help="Local project name (will be mapped to an OSS-Fuzz project name, e.g. cre2 -> re2).",
    )
    p.add_argument(
        "-j",
        "--my-json",
        required=True,
        help="Path to our function-coverage JSON file (output of profdata_coverage_export).",
    )
    p.add_argument(
        "-o",
        "--output",
        help="Write comparison result JSON to this file (defaults to printing on stdout).",
    )
    p.add_argument(
        "--include-oss-uncovered",
        action="store_true",
        help=(
            "By default we only compare against functions *covered* by OSS-Fuzz "
            "(runtime_signal > 0). If this flag is set, all functions from "
            "FuzzIntrospector (including uncovered ones) are included in the OSS set."
        ),
    )
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    args = parse_args(argv)

    project = args.project
    oss_project = map_project_name(project)

    if not os.path.isfile(args.my_json):
        raise SystemExit(f"My coverage JSON file not found: {args.my_json}")

    print(f"[info] Project (local / oss-fuzz): {project} / {oss_project}")
    print(f"[info] Loading our coverage JSON: {args.my_json}")
    my_funcs = load_my_functions(args.my_json)
    print(f"[info]   loaded {len(my_funcs)} unique canonical functions from our JSON")

    print(f"[info] Fetching OSS-Fuzz function table via FuzzIntrospector API")
    oss_entries = fetch_oss_functions(oss_project)
    if not oss_entries:
        raise SystemExit("No OSS-Fuzz function entries fetched from all-functions API.")
    print(f"[info]   raw entries: {len(oss_entries)}")

    # All canonical keys present in all-functions (regardless of coverage).
    oss_all_keys: Set[str] = set()
    for e in oss_entries:
        if not isinstance(e, dict):
            continue
        canon = canonicalize_oss_entry(e)
        if canon:
            oss_all_keys.add(canon)

    oss_funcs = build_oss_function_map(oss_entries, only_covered=not args.include_oss_uncovered)
    print(
        f"[info]   canonical OSS functions (only_covered={not args.include_oss_uncovered}): "
        f"{len(oss_funcs)}"
    )

    result = compute_overlap(my_funcs, oss_funcs, oss_all_keys)
    result["project"] = project
    result["oss_fuzz_project"] = oss_project

    # Short summary to stdout.
    summary = result["summary"]
    print("\n=== Function Coverage Overlap Summary ===")
    print(f"  Our functions:           {summary['my_total_functions']}")
    print(f"  OSS-Fuzz functions:      {summary['oss_total_functions']}")
    print(f"  Intersection (both):     {summary['intersection']}")
    print(f"  Only ours (mine_not_oss): {summary['mine_not_oss']}")
    print(f"  Only OSS-Fuzz (oss_not_mine): {summary['oss_not_mine']}")
    print(
        f"  Ours but NOT in all-functions list: "
        f"{summary['mine_not_in_oss_function_list']}"
    )
    print(
        f"  Ours in all-functions but uncovered by OSS-Fuzz: "
        f"{summary['mine_in_oss_but_uncovered_by_oss']}"
    )

    # 输出 JSON
    if args.output:
        with open(args.output, "w") as f:
            json.dump(result, f, indent=2)
        print(f"\n[info] Detailed overlap JSON written to: {args.output}")
    else:
        print("\n=== Full JSON result ===")
        json.dump(result, sys.stdout, indent=2)
        print()


if __name__ == "__main__":
    main()


