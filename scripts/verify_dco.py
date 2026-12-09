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
    for commit in commits:
        author = git("show", "-s", "--format=%ae", commit).strip()
        body = git("show", "-s", "--format=%B", commit)
        trailers = subprocess.check_output(["git", "interpret-trailers", "--parse"], input=body, text=True)
        assert signed_off(author, trailers), f"Missing author DCO sign-off: {commit}"
    print(f"PASS: {len(commits)} author-matching DCO trailers")


if __name__ == "__main__":
    main()
