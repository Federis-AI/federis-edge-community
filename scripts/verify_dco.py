#!/usr/bin/env python3
"""Check author-matching Developer Certificate of Origin trailers for a PR range."""
import argparse
import re
import subprocess


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def signed_off(author, trailers):
    return any(match.group(1).casefold() == author.casefold() for line in trailers.splitlines()
               if (match := re.fullmatch(r"Signed-off-by:\s+[^<>]+<([^<>\s]+)>\s*", line, re.I)))


def is_ancestor(commit, base):
    result = subprocess.run(["git", "merge-base", "--is-ancestor", commit, base], check=False)
    if result.returncode not in (0, 1):
        result.check_returncode()
    return result.returncode == 0


def clean_base_sync(commit, base):
    parents = git("show", "-s", "--format=%P", commit).split()
    if len(parents) != 2 or is_ancestor(parents[0], base) or not is_ancestor(parents[1], base):
        return False
    merge = subprocess.run(["git", "merge-tree", "--write-tree", *parents],
                           capture_output=True, text=True, check=False)
    return merge.returncode == 0 and merge.stdout.strip() == git("show", "-s", "--format=%T", commit).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", nargs="?")
    parser.add_argument("head", nargs="?")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        assert signed_off("a@example.com", "Signed-off-by: A <a@example.com>")
        assert not signed_off("a@example.com", "Signed-off-by: B <b@example.com>")
        assert not signed_off("a@example.com", "Not-signed-off-by: A <a@example.com>")
        print("PASS: DCO trailer positive and negative fixtures")
        return
    for revision in (args.base, args.head):
        assert revision and re.fullmatch(r"[0-9a-f]{40,64}", revision), "Expected pinned Git commit"
    commits = git("rev-list", f"{args.base}..{args.head}").splitlines()
    assert commits, "No contributing commits"
    signed = 0
    syncs = 0
    for commit in commits:
        author = git("show", "-s", "--format=%ae", commit).strip()
        body = git("show", "-s", "--format=%B", commit)
        trailers = subprocess.check_output(["git", "interpret-trailers", "--parse"], input=body, text=True)
        if signed_off(author, trailers):
            signed += 1
        elif clean_base_sync(commit, args.base):
            syncs += 1
        else:
            parser.exit(1, f"Missing author DCO sign-off: {commit}\n")
    print(f"PASS: {signed} author-matching DCO trailers, {syncs} clean base sync merges")


if __name__ == "__main__":
    main()
