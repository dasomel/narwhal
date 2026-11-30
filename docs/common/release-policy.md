# Release Policy

This document defines the independent release lifecycle for the Narwhal platform and Narwhal Portal.

## Product boundaries

| Product | Tag namespace | Version source | Release responsibility |
|---|---|---|---|
| Narwhal platform | `vMAJOR.MINOR.PATCH` | Root `CHANGELOG.md` | Integrated platform state, compatibility, installation and operational verification evidence |
| Narwhal Portal | `portal/vMAJOR.MINOR.PATCH` | `portal/CHANGELOG.md` | Portal application behavior, UI/API changes and Portal-specific regression evidence |

The two products are released independently. A Portal release MUST NOT create, move, or imply a platform tag or version. A platform release MUST NOT create, move, or imply a Portal tag or version. Neither release workflow may update the other product's changelog or version metadata.

## Semantic versioning

Both products use Semantic Versioning 2.0.0:

- **MAJOR**: incompatible public behavior or contract changes.
- **MINOR**: backward-compatible functionality.
- **PATCH**: backward-compatible fixes and maintenance.

A tag is immutable once published. Do not force-update or reuse a released tag.

## Platform release gate

A platform release is eligible only when all of the following are true:

1. The pushed tag exactly matches `vMAJOR.MINOR.PATCH`.
2. Root `CHANGELOG.md` contains a matching `## [MAJOR.MINOR.PATCH]` section.
3. That section contains non-empty release content after blank lines are removed.
4. The release notes identify the changes and distinguish automated checks from live-cluster evidence.
5. The release notes disclose known limitations and any verification that remains manual or unperformed.
6. The tag resolves to the source commit represented by the release.

The release workflow fails closed for invalid tags or missing/empty changelog sections. It MUST NOT manufacture placeholder release notes and continue.

## Required release evidence

Every platform release record should make these fields explicit:

- Platform version and immutable tag.
- Tag commit SHA.
- Change summary, grouped by user-visible capability or operational area.
- Verification scope: CI/static checks, integration tests, and live-cluster checks reported separately.
- Supported architectures and deployment targets actually verified.
- Air-gap, install, upgrade, and rollback results, each marked verified, not run, or not applicable.
- Known limitations and follow-up work.
- Links to the applicable SBOM, image/chart inventory, and license/NOTICE evidence when those artifacts are produced.

Do not infer live-cluster success from a passing static CI job. Do not claim an architecture, air-gap path, upgrade, or rollback is verified unless evidence exists for that exact scope.

## Portal release evidence

Portal releases use `portal/vMAJOR.MINOR.PATCH` and `portal/CHANGELOG.md`. Portal-specific CI and artifact publication are the Portal release gate. The Portal release must not modify the root platform changelog or publish a platform release.

## Release automation ownership

- The root release workflow owns only `v*` platform tags.
- The Portal release workflow owns only `portal/v*` tags.
- Each workflow validates its own tag namespace and changelog.
- Release notes must retain the source tag and commit identity.
- A release workflow failure must prevent GitHub Release publication.

## Candidate releases

A candidate version such as `v1.6.0` is not a release commitment. Create the tag only after the release-preparation checklist is complete and the maintainer explicitly approves publication.
