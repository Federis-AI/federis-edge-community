#!/usr/bin/env python3
"""Check a fork PR against the clearance record on its protected base."""
import json
import re
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def verify(base, head, number, author_id):
    for revision in (base, head):
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("Expected full GitHub commit SHA")
    entries = json.loads(git("show", f"{base}:.github/contributor-clearances.json"))
    entry = entries.get(number, {})
    reviewed = entry.get("head", "")
    if (
        entry.get("author_id") != author_id
        or not re.fullmatch(r"[0-9a-f]{40}", reviewed)
        or not re.fullmatch(r"CLR-[A-Z0-9-]{4,40}", entry.get("record", ""))
    ):
        raise ValueError("No verified contributor clearance on the protected base")

    if head == reviewed:
        return

    # Strict required checks need an up-to-date PR. Permit exactly one clean
    # merge of the protected base into the reviewed head so a clearance commit
    # can land without invalidating the signed contribution.
    parents = git("show", "-s", "--format=%P", head).split()
    if parents != [reviewed, base]:
        raise ValueError("Contribution changed after clearance")
    expected_tree = git("merge-tree", "--write-tree", reviewed, base)
    if git("show", "-s", "--format=%T", head) != expected_tree:
        raise ValueError("Base sync merge contains additional changes")


if __name__ == "__main__":
    try:
        verify(*sys.argv[1:])
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
    print("PASS: protected-base contributor clearance covers this revision")
