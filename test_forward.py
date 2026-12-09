#!/usr/bin/env python3
"""Unit tests for the forwarder's pure logic: event classification and field sanitising.
Run: python3 -I test_forward.py"""
import importlib.util, os, sys

spec = importlib.util.spec_from_file_location(
    "authelia_forward", os.path.join(os.path.dirname(os.path.abspath(__file__)), "authelia_forward.py"))
fwd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fwd)

CASES_EVENT = [
    # (successful, banned, expected)
    (0, 0, "auth_fail"),
    (1, 0, "auth_success"),
    (0, 1, "ban"),
    (1, 1, "ban"),      # a banned attempt is a ban regardless of the success flag
]
CASES_SANI = [
    ("alice", "alice"),
    ("a b c", "a_b_c"),
    ("drop;table--", "droptable--"),     # punctuation stripped, no injection into the syslog line
    ("", "-"),
    ("10.66.66.66", "10.66.66.66"),
]


def main():
    fails = 0
    for s, b, exp in CASES_EVENT:
        got = fwd.event_of(s, b)
        ok = got == exp
        fails += not ok
        print(f"  event_of({s},{b}) = {got:13} {'ok' if ok else 'FAIL expected ' + exp}")
    for v, exp in CASES_SANI:
        got = fwd.sani(v)
        ok = got == exp
        fails += not ok
        print(f"  sani({v!r:16}) = {got!r:14} {'ok' if ok else 'FAIL expected ' + exp!r}")
    print("ALL_TESTS_PASS" if fails == 0 else f"TESTS_FAILED {fails}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
