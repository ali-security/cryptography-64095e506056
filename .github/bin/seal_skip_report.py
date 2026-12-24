# seal: print the pytest result totals and one line per skip reason from the
# JUnit XML the test step wrote, as the job's last output. pytest's own `-rs`
# block scrolls far above the end of the job log (rust coverage processing and
# the cache post-steps follow it), so the reasons are repeated here compactly.
import collections
import re
import sys
import xml.etree.ElementTree as ET

BACKEND_RE = re.compile(r"\s*\(<\w*Backend\(.*?\)>\)")
ADDRESS_RE = re.compile(r" at 0x[0-9a-f]+")


def normalize(msg):
    msg = BACKEND_RE.sub("", msg or "")
    msg = ADDRESS_RE.sub("", msg)
    msg = " ".join(msg.split())
    return msg[:150] or "(no message)"


def main(paths):
    totals = collections.Counter()
    reasons = collections.Counter()
    found = False
    for path in paths:
        try:
            root = ET.parse(path).getroot()
        except (OSError, ET.ParseError):
            continue
        found = True
        for case in root.iter("testcase"):
            totals["tests"] += 1
            skipped = case.find("skipped")
            if case.find("failure") is not None:
                totals["failed"] += 1
            elif case.find("error") is not None:
                totals["errors"] += 1
            elif skipped is not None:
                totals["skipped"] += 1
                reasons[normalize(skipped.get("message", ""))] += 1
            else:
                totals["passed"] += 1
    if not found:
        print("seal test report: no pytest JUnit XML in this leg (no pytest run)")
        return 0
    print(
        "seal test report: {tests} tests: {passed} passed, {failed} failed, "
        "{errors} errors, {skipped} skipped".format(
            tests=totals["tests"],
            passed=totals["passed"],
            failed=totals["failed"],
            errors=totals["errors"],
            skipped=totals["skipped"],
        )
    )
    if reasons:
        print("seal skip reasons (count x reason, as reported by the tests):")
        for reason, count in sorted(reasons.items(), key=lambda kv: -kv[1]):
            print(f"  {count:5d} x {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
