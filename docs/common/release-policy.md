# Release policy

Narwhal Platform and Narwhal IDP Portal use independent Semantic Versioning
sequences. A Platform release is `vX.Y.Z`; a Portal release is
`portal/vX.Y.Z`. Neither release increments or retags the other product.

## Tag routing and release gates

- A pushed `v*` tag runs `.github/workflows/release.yml` and creates the
  Platform GitHub Release from the root `CHANGELOG.md`.
- A pushed `portal/v*.*.*` tag runs the Portal image publisher. After that
  workflow succeeds, `.github/workflows/portal-release.yml` verifies the tag
  points to the publishing run's commit, checks the published multi-architecture
  image and creates the Portal GitHub Release from `portal/CHANGELOG.md`.
- Each release requires a non-empty section whose heading begins with
  `## [X.Y.Z]` in its own changelog. Missing notes fail the job before release
  creation; no placeholder notes are published. Portal automation already
  enforces this; the root Platform workflow follows the same rule.
- Platform releases also fail closed on duplicate tags: because
  `softprops/action-gh-release` updates an existing release instead of failing,
  `.github/workflows/release.yml` queries GitHub releases via `gh api` before
  release creation and aborts if a release (including a draft) already exists
  for the pushed tag.

## Portal deployment pin

The Platform version identifies the integrated platform state; it does not
imply a matching Portal version. GitOps pins the Portal container separately
at `ghcr.io/dasomel/narwhal-portal:<portal-version>`. That pin is a published
Portal release and may lag the in-repository Portal HEAD. Recent practice is
to prepare the Portal release (including its package version and changelog),
then make a separate GitOps pin update after the release is available. The
commit history includes `chore(portal): prepare the 1.1.42 release` followed
by `chore(gitops): pin the IDP portal to 1.1.42`; this reflects separate
version and deployment changes, not coupled Platform versioning.

## Current process and scope

The root changelog records Platform changes. `portal/CHANGELOG.md` records
Portal changes, and the Portal release workflow adds the verified image digest
and links its Korean changelog. Existing `scripts/ci/` checks validate Portal
release references and other CI contracts; they do not define an additional
release approval or Platform metadata process. No separate automated inventory
of Platform images/charts, SBOM attachment, or reproducible README statistics
is established here. Any new approval, metadata, inventory, or release process
beyond the gates above is **proposed**, not current practice.
