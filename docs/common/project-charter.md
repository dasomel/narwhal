# Narwhal Project Charter

## Project identity

**Name:** Narwhal  
**Category:** Cloud Native Integration & Verification Platform

Narwhal is an open-source platform for reproducing and verifying integration, compatibility,
operational behavior, and upgrade readiness across independently developed Cloud Native projects.

Narwhal treats the boundaries between upstream projects as a first-class engineering concern.
It captures integration contracts, provides a reproducible reference environment, and turns
diagnosed failures into repeatable verification so that integration knowledge survives upgrades
and maintenance changes.

## Problem statement

Cloud Native platforms are assembled from independently released projects. Each project can be
healthy in isolation while the combined system fails at boundaries such as identity claims,
TLS and certificate trust, DNS, network policy, service routing, storage semantics, startup order,
artifact availability, and version compatibility.

These failures are often rediscovered during installation, upgrades, or incident response.
Narwhal aims to make those integration assumptions explicit, reproducible, and testable.

## Core responsibilities

1. **Integration Compatibility** — define and validate integration contracts between upstream
   projects, including identity, certificates, DNS, networking, storage, APIs, and version
   compatibility.
2. **End-to-End Verification** — verify behavior across the cluster and integrated platform,
   while clearly separating static checks, component tests, and live-cluster evidence.
3. **GitOps-based Reconciliation** — manage desired platform state declaratively and reconcile it
   through GitOps workflows.
4. **Air-gapped Reproducibility** — make required artifacts available offline and verify deployment
   with external network access deliberately disabled.
5. **Regression Knowledge Automation** — preserve incident findings as discriminators and
   executable regression checks, linking observed failures to durable verification.
6. **Operational Readiness** — provide operational checks, evidence, documented limitations, and
   lifecycle guidance so operators can assess readiness. Automated upgrade, rollback, and full
   lifecycle verification are explicit maturity goals, not assumed capabilities.

## Non-goals and upstream relationship

Narwhal is an integration and verification layer, not a replacement for upstream projects.
It does not seek to reimplement Kubernetes, a CNI, service mesh, identity provider, observability
backend, storage engine, backup controller, or GitOps controller.

Narwhal should prefer upstream APIs, operators, charts, and supported extension points. Changes
that belong in an upstream project should be proposed upstream where practical. Narwhal-specific
code should focus on integration contracts, reproducibility, orchestration, verification, and
evidence.

The reference platform is not itself the project's sole value. The same integration contracts and
verification approach should be understandable, reusable, and where practical executable against
supported deployment targets beyond one local Vagrant environment.

## Current implementation boundary

The repository currently provides a Kubernetes-based reference environment integrating GitOps,
IAM/SSO, networking, service mesh, observability, security policy, storage, backup, and a management
portal. It includes static regression checks, live-cluster verification scripts, air-gap packaging
and isolation checks, and a dated integration lessons log.

Coverage is not uniform across all lifecycle stages. Static CI checks are automated; several
end-to-end, failure-injection, upgrade, rollback, and isolation scenarios still require a live
cluster or additional implementation. The test strategy document is authoritative for current
coverage and must be updated when capabilities change.

Counts in README files and release notes are snapshots, not project guarantees. They must be
revalidated against the repository and CI before publication.

## Design principles

- **Upstream-first:** compose existing projects; avoid unnecessary forks and duplicate control
  planes.
- **Evidence over claims:** distinguish implemented behavior, automated checks, live verification,
  and planned work.
- **Reproducibility:** pin and record versions, artifacts, configuration, and test inputs.
- **Fail visibly:** missing telemetry, unavailable dependencies, and unverified states must not
  be represented as healthy.
- **Portable verification:** keep integration contracts and tests as independent of a single
  infrastructure provider as practical.
- **Secure by default:** protect credentials, minimize privileges, document trust boundaries, and
  provide a responsible vulnerability-reporting path.
- **Community maintainability:** keep contribution, release, security, and decision-making
  processes documented and open to external participation.

## Terminology

- **Integration contract:** a machine-checkable or documented expectation at a boundary between
  two or more components.
- **Verification evidence:** a timestamped result identifying what was checked, against which
  versions/configuration, and whether it passed, failed, or could not be evaluated.
- **Reference environment:** a reproducible deployment used to exercise integration contracts.
- **Regression knowledge:** a diagnosed failure, its discriminator, and the repeatable check that
  prevents silent recurrence.

## CNCF alignment

Narwhal is designed around Cloud Native composition, upstream collaboration, declarative
operations, reproducible verification, and community-maintained integration knowledge. This
charter describes project intent; it does not imply CNCF acceptance, endorsement, or affiliation.
