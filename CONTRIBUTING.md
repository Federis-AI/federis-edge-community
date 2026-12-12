# Contributing to Federis Edge

Bug reports, device test results and synthetic reproductions are welcome. Pick a roadmap issue and tell us what you’d like to work on. Please keep customer data, private prompts, credentials, model weights and proprietary code out of GitHub. Use the private channel in [SECURITY.md](SECURITY.md) for vulnerabilities.

## Code, tests and documentation

External code, tests and documentation are welcome under the [contributor agreement](CONTRIBUTOR_AGREEMENT.md).

1. Discuss the proposed change in an issue, fork the repository, and open a draft pull request. Use `git commit -s` on every contributing commit. Disclose third-party material, co-authors, and employer or client rights before review.
2. Sign the agreement for the exact pull request revision and send it to contact@federis.in. If an organization owns the contribution, its authorized representative must sign. Keep signatures, contact details and identity evidence out of GitHub.
3. A maintainer verifies identity, authority, provenance and coverage of every contributing commit, then stores the evidence privately. A separate protected pull request records the clearance in `.github/contributor-clearances.json`, keyed by the contribution PR number, GitHub author ID, exact reviewed head SHA and an opaque evidence reference.
4. After the clearance record lands, merge the current base into the contribution branch. The gate accepts a clean base sync merge and checks the exact reviewed head. A rebase or any content change requires fresh clearance. Keep CI and independent code-owner approval as merge requirements. Review changes against the protected base, and require a separate maintainer PR for any change to CI, clearance records, or verification scripts.

If GitHub marks a same-repository submitter as a contributor without maintainer association, the same protected clearance record is required. DCO sign-off records provenance. The agreement supplies the express grant AI Arsenal needs to offer both community and enterprise licenses. Verification includes any co-authored commits and third-party material, whose original terms continue to apply. A maintainer should remove a clearance through a protected PR if its basis changes.

Keep governance fail-closed. Add relevant denial and audit tests, preserve the runtime adapter boundary, and discuss new dependencies before adding them.

Maintainer ledger format (example only): `{"42":{"author_id":"12345","head":"<full reviewed SHA>","record":"CLR-EXAMPLE"}}`. For a clean sync, merge the current protected base as the second parent. DCO also accepts an unsigned sync merge when Git reproduces its exact tree without conflicts. Every commit that introduces content still requires author sign-off. If automatic merging has conflicts, clear the resolved revision before proceeding.
