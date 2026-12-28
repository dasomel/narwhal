# Narwhal

Narwhal is an open-source **Cloud Native Integration & Verification Platform**.
It makes independently developed Cloud Native projects work together predictably by defining,
reproducing, and verifying their integration, compatibility, operational behavior, and upgrade
readiness.
Narwhal uses Kubernetes, GitOps, and established upstream projects as its integration environment;
it does not replace or fork those projects. It supports ARM64/AMD64, cloud and on-premises
deployments, and air-gapped environments.

**Verified against this repo as of v1.5.0:** 1370 commits (`git rev-list --count v1.5.0`), 23 tags
(`git tag --merged v1.5.0 | wc -l`), 530 dated integration incidents in
[`lessons-log.md`](docs/common/lessons-log.md) (rows matching `| YYYY-MM-DD |`), and 447 regression
checks in [`scripts/test/regression-check-kakao.sh`](scripts/test/regression-check-kakao.sh)
(`check`/`check_not` call sites).

[![GitHub Release](https://img.shields.io/github/v/release/dasomel/narwhal)](https://github.com/dasomel/narwhal/releases/latest)
[![License](https://img.shields.io/github/license/dasomel/narwhal)](LICENSE)

English | [한국어](README-ko.md)

> **Narwhal** - A whale inhabiting the Arctic Ocean, characterized by a single long spiral tusk growing from its head. Called the "unicorn of the sea," it provides a powerful platform in a single cluster, just like this project.

## Cloud Native Integration & Verification Platform

Narwhal provides a reproducible environment and an evidence-driven workflow for integrating
independent Cloud Native projects. Its product is the integration contract and the verification
that proves whether the combined system behaves as expected—not a replacement for Kubernetes or
the upstream projects it brings together.

The platform currently integrates GitOps, IAM/SSO, service mesh, observability, registry, storage,
backup, policy, an API gateway, and a management portal. It can be deployed on a laptop, in a cloud,
on-premises, or in a fully air-gapped network. Upgrade/rollback and parts of live end-to-end
verification remain manual; see [`docs/common/test-strategy.md`](docs/common/test-strategy.md)
for the exact boundary between automated CI checks and tests that require a live cluster.

### Core responsibilities

- **Integration Compatibility** — define and validate the contracts at boundaries between upstream
  projects, including identity, certificates, DNS, networking, storage, and version compatibility.
- **End-to-End Verification** — verify platform behavior across cluster, platform services, SSO,
  backup, and network isolation; distinguish static checks from live-cluster evidence.
- **GitOps-based Reconciliation** — express platform desired state declaratively and reconcile it
  through Argo CD.
- **Air-gapped Reproducibility** — package required images, charts, binaries, manifests, and OS
  packages, then verify installation under enforced network isolation.
- **Regression Knowledge Automation** — turn diagnosed integration failures into documented
  discriminators and repeatable regression checks.
- **Operational Readiness** — expose operational checks, evidence, and known limitations so users
  can assess readiness; full automated upgrade, rollback, and lifecycle validation remain a work
  in progress.

> **Project boundary:** Narwhal composes and verifies upstream projects. It does not aim to
> reimplement their schedulers, CNI, service mesh, observability backends, identity providers,
> storage engines, or backup controllers.

See the [Project Charter](docs/common/project-charter.md) for the problem statement, scope,
non-goals, design principles, and current implementation boundary. The [platform architecture](docs/common/architecture.md)
and [test strategy](docs/common/test-strategy.md) describe the implementation and its verified coverage.

## Why Narwhal

Every component in the table below is excellent on its own. The cost is never a single component;
it is the seams between them:

- which `aud` claim the API server will accept from the identity provider
- which SSO cookie the service mesh silently corrupts
- which chart repository becomes unreachable the moment the network is cut
- which policy denies tomorrow a pod that ran fine today

Narwhal treats those seams as the product: they are scripted, verified in CI, and never thrown away.

### Integration knowledge as tests

Narwhal does not discard the failures it hits while integrating. Every one is written down —
**500+ dated incidents** in [`lessons-log.md`](docs/common/lessons-log.md) — and each row records
more than a fix:

- what the cause actually was
- **how to tell it apart from the causes it resembles** (the discriminator)
- which tempting fixes do not work, and why

Those rows then become checks. The chain is deliberate:

```text
Incident  →  Lesson  →  Discriminator  →  Regression test
```

Checks in the suite map back to specific dated incidents, so an integration bug that was solved
once cannot quietly return at the next Kubernetes or component upgrade. That loop — not the commit
count — is how this project is maintained.

### Project status

| | |
|---|---|
| Activity | Active development since 2026-02-08; see the [commit history](https://github.com/dasomel/narwhal/commits/main/) and [CHANGELOG](CHANGELOG.md) |
| Verification | 400+-check regression suite runs in CI on every push, plus cluster, SSO, backup and network-isolation test scripts |
| Integration knowledge | [500+ documented incidents](docs/common/lessons-log.md), newest first, each with a discriminator |
| Deployment targets | Vagrant (ARM64) · Kakao Cloud (AMD64) · fully air-gapped |
| Offline install | ~110 container images, 27 Helm charts, binaries, remote manifests and OS packages, bundled per architecture |
| Integrated components | ~60 GitOps-managed Argo CD Applications |

Built on the [dasomel/ubuntu-26.04-xfs](https://dasomel.github.io/kube-ready-box/boxes/ubuntu-26.04-xfs.json)
box (XFS, project quota), produced by
[kube-ready-box](https://github.com/dasomel/kube-ready-box) — a Packer build with Ubuntu 26.04 and
the Kubernetes prerequisites pre-installed.

## Features

- **Kubernetes v1.38** - Supported upstream release branch; default local profile is HA (3 control planes + 3 workers, tolerates 1 control-plane failure). A single-node local profile is available for development, without HA guarantees.
- **GitOps** - ArgoCD + Gitea (App-of-Apps pattern)
- **SSO** - Keycloak OIDC (via APISIX openid-connect plugin, App integration: ArgoCD, Grafana, Gitea, Harbor, Headlamp)
- **Observability** - Prometheus, Grafana, Loki, Tempo, Hubble
- **Storage** - NFS persistent storage, RWX via `nfs.csi.k8s.io` + SeaweedFS (Object/S3) + [nfs-quota-agent](https://github.com/dasomel/nfs-quota-agent)
- **Backup** - Velero + CNPG barman
- **Service Mesh** - Istio ambient mode (mTLS, zero sidecars, ztunnel)
- **Security** - cert-manager (TLS), OpenBao (Secrets), Kyverno (Policy)
- **Networking** - Cilium (CNI), APISIX (API Gateway, OIDC), MetalLB (LoadBalancer), kube-vip (VIP HA)

## Requirements

- [Vagrant](https://developer.hashicorp.com/vagrant/install) 2.4+
- [VMware Fusion](https://www.vmware.com/products/fusion.html) on an **Apple Silicon (arm64)** host, with the `vagrant-vmware-desktop` plugin. The base box (kube-ready-box 0.3.x) is published for **arm64 `vmware_desktop` only** in 0.3.0; the 0.3.1 catalog also lists a `virtualbox` amd64 build that this repo has not run, so VMware Fusion on arm64 is the only validated local path (the Vagrantfile's VirtualBox blocks stay for it and older boxes).
- 48GB+ RAM: 3 masters x 6GB + 3 workers x 8GB = 42GB for the HA VMs. Single-node development profile: 10 vCPU / 24GB by default; see [Vagrant operations](docs/vagrant/operations.md#17-single-node-local-topology-d-single-node).
- HA profile uses 18 vCPU (3 masters x 2 + 3 workers x 4); host CPU contention depends on concurrent workloads (#660). Override the worker size with `NARWHAL_WORKER_CPUS` (default 4; 2 runs out of CPU requests once the full platform is up).
- 30GB+ Disk per VM (recommended for full IDP deployment)
- Node OS: **Ubuntu 24.04 or 26.04 only** (apt/.deb provisioning and air-gap bundle). Any other OS (Rocky, RHEL, Debian, other Ubuntu releases) stops before the apt-based node scripts change a node (Vagrant provisioners), and the Kakao scripts (`stage-kakao-nodes.sh`, `configure-node-proxy.sh`, `provision-kakao.sh`) check every node over ssh before changing any, printing the detected `ID`/`VERSION_ID`. To knowingly test another Ubuntu release, export `NARWHAL_ALLOW_UNSUPPORTED_OS=1` on the operator host (forwarded to the nodes by the Vagrantfile and `provision-kakao.sh`; loud warning, unsupported). Node scripts that run no apt (`00-kube-vip.sh`, `06-boot-heal-install.sh`, `02-join-*`, `10-worker-dns.sh`, `scripts/airgap/06-configure-mirrors.sh`) are not guarded themselves: in the normal order `01-prerequisites.sh` runs first. The bastion (`setup-bastion-proxy.sh`, `provision-kakao.sh` `stage_registry`) is outside this guard.

### VirtualBox Disk Expansion

This applies only to the VirtualBox provider (not the validated VMware Fusion path). To automatically expand disk size in VirtualBox, install the `vagrant-disksize` plugin:

```bash
vagrant plugin install vagrant-disksize
```

> **Note**: VMware Fusion is automatically handled via `vmx` settings.
> A 1TB thin-provisioned template is used.

## Quick Start

```bash
# Clone
git clone https://github.com/dasomel/narwhal.git
cd narwhal

# Build the host-architecture airgap bundle once (use AIRGAP_ARCH_SUFFIX: arm64 on Apple silicon, amd64 on Intel)
AIRGAP_ARCH=arm64 scripts/airgap/07-save-binaries.sh
AIRGAP_ARCH=linux/arm64 scripts/airgap/03-save-helm-charts.sh
# On Intel, use amd64 above and linux/amd64 for the charts command.

# Create cluster
./scripts/up.sh

# Check status
vagrant ssh master-1 -c "kubectl get nodes"

# Destroy
vagrant destroy -f
```

## Architecture

```text
┌──────────────────────────────────────────────────┐
│                    Vagrant VMs                   │
├──────────────────┬─────────────┬─────────────────┤
│  master-1        │  master-2/3 │ worker-1/2/3    │
│  192.168.56.10   │  .11 / .12  │ .21 / .22 / .23 │
│  2 CPU, 6GB      │  2 CPU, 6GB │ 2 CPU, 8GB      │
│  NFS, dnsmasq    │  dnsmasq    │                 │
└──────────────────┴─────────────┴─────────────────┘
         │                │            │
         └────────────────┼────────────┤
                           │            │
            ┌──────────────┴────────────┴────┐
            │  VIP: 192.168.56.100           │
            │       (kube-vip API HA)        │
            │  LB:  192.168.56.200           │
            │       (MetalLB/APISIX)         │
            │  DNS: 192.168.56.10:53         │
            │  (*.local.narwhal.internal)    │
            └────────────────────────────────┘
```

## Components

Minor versions only — **[VERSIONS.md](VERSIONS.md) is the authority** for exact chart and image
versions, pinned digests, upstream state and known compatibility issues. Keeping the precise
numbers in one file is deliberate: duplicated version strings rot at different rates, and the copy
a reader trusts is whichever they hit first.

### Base Infrastructure (Script-installed)

| Component | Version | Description |
|-----------|---------|-------------|
| Kubernetes | v1.38.x | Container orchestration |
| Cilium | v1.19.x | CNI + kube-proxy replacement |
| Hubble | v1.19.x | Network observability |
| kube-vip | v1.3.x | Control plane VIP HA |
| MetalLB | v0.16.x | Bare-metal LoadBalancer |
| APISIX | 3.15.x | API Gateway (TLS + OIDC via openid-connect plugin) |
| cert-manager | v1.20.x | TLS automation |
| CloudNative-PG | v1.31.x | PostgreSQL Operator |
| Keycloak | 26.5.x | IAM / SSO (Operator) |
| Gitea | v28.4.x | Git server |
| ArgoCD | v3.4.x | GitOps CD |
| Istio | v1.30.x | Service mesh (ambient mode) |

### IDP Apps (ArgoCD GitOps)

| Component | Version | Description |
|-----------|---------|-------------|
| Prometheus Stack | v0.95.x | Monitoring (Prometheus + Grafana + Alertmanager) |
| Loki | 3.7.x | Log aggregation |
| Grafana Alloy | v1.22.x | Log collector (replaces Promtail; Promtail reached EOL 2026-03-02) |
| Tempo | 3.1.x | Distributed tracing |
| Harbor | v2.16.x | Container registry. Official multi-arch (amd64+arm64) `docker.io/goharbor` images; the earlier ARM64 rebuild `ghcr.io/dasomel/goharbor` (v2.15.x and older) is retired |
| OpenBao | v2.5.x | Secret management |
| Kyverno | v1.18.x | Policy engine |
| Headlamp | v0.46.x | Kubernetes UI |
| APISIX | 3.15.x | API Gateway (TLS + OIDC) |
| SeaweedFS | v4.58.x | Object storage (S3) |
| Velero | v1.19.x | Backup & Restore |

## Management Portal

The cluster ships with the **Narwhal IDP Portal** (Next.js 16 + React 19), whose source lives in this repo under [`portal/`](portal/) (image `ghcr.io/dasomel/narwhal-portal`, tags `portal/vX.Y.Z`; see [ADR-0001](docs/adr/0001-consolidate-narwhal-portal-into-monorepo.md)) for day-2 operations — real-time metrics, GitOps status, security, cost, and self-service. Reachable at `https://portal.local.narwhal.internal` after install.

| Dashboard | Architecture |
| :---: | :---: |
| ![Dashboard](docs/images/portal-dashboard.png) | ![Architecture](docs/images/portal-architecture.png) |
| _Real-time metrics, ArgoCD apps & alerts_ | _Nodes, namespaces & service graph_ |
| **Security** | **Cost** |
| ![Security](docs/images/portal-security.png) | ![Cost](docs/images/portal-cost.png) |
| _Trivy vulnerability reports_ | _Namespace cost breakdown_ |
| **Governance** | **Catalog** |
| ![Governance](docs/images/portal-governance.png) | ![Catalog](docs/images/portal-catalog.png) |
| _Scorecard, DORA & distribution_ | _Self-service app catalog_ |

> Drop captures into [`docs/images/`](docs/images/) ([details](docs/images/README.md)). Full UI gallery: [`portal/`](portal/).

## Access Services

### DNS Access (Recommended)

Access services via HTTPS domains using APISIX API Gateway and cert-manager self-signed TLS.

DNS Configuration: Configure the client's DNS to `192.168.56.10` or add entries to `/etc/hosts`.

| Service | URL | Credentials |
|--------|-----|-----------|
| ArgoCD | <https://argocd.local.narwhal.internal> | admin / (auto-generated secret) or Keycloak SSO |
| Grafana | <https://grafana.local.narwhal.internal> | Keycloak SSO (or the generated local admin) |
| Gitea | <https://gitea.local.narwhal.internal> | gitea-admin / see show-credentials.sh or Keycloak SSO |
| Harbor | <https://harbor.local.narwhal.internal> | admin / see show-credentials.sh or Keycloak SSO |
| Keycloak | <https://keycloak.local.narwhal.internal> | platform-admin / (auto-generated, `iam/keycloak-admin`) |
| Headlamp | <https://headlamp.local.narwhal.internal> | Keycloak SSO |
| OpenBao | <https://openbao.local.narwhal.internal> | root token (`bao operator init`) |
| Hubble | <https://hubble.local.narwhal.internal> | - |

> **Note**: Due to the use of self-signed certificates, a security warning will be displayed in your browser. Access the service by clicking "Advanced" → "Proceed".

### Port-Forward Access (Alternative)

```bash
# ArgoCD (GitOps)
kubectl port-forward svc/argocd-server -n devtools 8443:443
# https://localhost:8443 (admin / kubectl -n devtools get secret argocd-initial-admin-secret -o jsonpath="{.data.password}" | base64 -d)

# Keycloak (IAM)
kubectl port-forward svc/keycloak-service -n iam 8080:8080
# http://localhost:8080

# Grafana (Monitoring)
kubectl port-forward svc/prometheus-stack-grafana -n monitoring 3000:80
# http://localhost:3000 (Keycloak SSO (or the generated local admin))

# Gitea (Git)
kubectl port-forward svc/gitea-http -n devtools 3001:3000
# http://localhost:3001 (gitea-admin / see show-credentials.sh)

# Harbor (Registry)
kubectl port-forward svc/harbor -n devtools 8081:80
# http://localhost:8081 (admin / see show-credentials.sh)

# Headlamp (K8s UI)
kubectl port-forward svc/headlamp -n devtools 4466:80
# http://localhost:4466 (Keycloak SSO)
```

## Keycloak SSO

All apps are integrated with Keycloak OIDC. (HTTPS required, K8s 1.35+)

| SSO Integrated App | Client ID | Authentication Method |
|-------------|-----------|-----------|
| ArgoCD | `argocd` | OIDC config in argocd-cm |
| Grafana | `grafana` | grafana.ini auth.generic_oauth |
| Gitea | `gitea` | OAuth2 auth source (openidConnect) |
| Harbor | `harbor` | configureUserSettings OIDC |
| Headlamp | `headlamp` | OIDC config + CA cert mount |

| Group | K8s Role | App Role |
|-------|----------|----------|
| cluster-admin | cluster-admin | Admin |
| developer | edit (dev NS) | Editor |
| viewer | view | Viewer |
| guest | - | - (Web UI only) |

**Default Users:**

- `admin` — cluster-admin
- `dev` — developer
- `view` — viewer
- `guest` — guest

For details, run `scripts/test/show-credentials.sh` — passwords are generated by the cluster, so they are not written down here.

## Verification

Verification runs at three levels, each answering a different question:

| Layer | Scale | Question it answers |
|---|---|---|
| Cluster verification | 120+ checks | Is the cluster and every platform app actually healthy? |
| SSO verification | 49 checks | Does identity work end to end, for every integrated app? |
| **CI regression suite** | **400+ checks** | Has any previously diagnosed integration failure come back? |

The first two run against a live cluster. The third runs in CI on every push and is the one tied to
the incident log.

```bash
# Full verification (120+ checks)
vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-cluster.sh"

# Phase 1 only (Cluster infrastructure)
vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-cluster.sh --stage=phase1"

# Phase 2 only (Platform apps)
vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-cluster.sh --stage=phase2-apps"

# SSO tests (49 checks)
vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/test-sso.sh"

# Quick verification
vagrant ssh master-1 -c "kubectl get nodes && kubectl get pods -A | grep -v Running"
```

The regression suite ([`scripts/test/regression-check-kakao.sh`](scripts/test/regression-check-kakao.sh))
maps each check to a dated row in the incident log, so it grows by one entry every time something
breaks — the practice that keeps fixed defects from returning silently.

Not every incident becomes its own CI check: many are covered by a shared check, and some are only
observable against a live cluster, so they live in the cluster or SSO suites instead. The check count
differs from the incident count for that reason, not because the rest were forgotten.

## Air-Gapped Installation

Narwhal installs with **no route to the internet**, on both Vagrant and Kakao Cloud. This is not
"images are mirrored and the rest is hoped for": the bundle carries container images, Helm charts,
binaries, remote manifests and OS packages, and the isolation is enforced rather than assumed.

```bash
# Build the bundle: images, charts, binaries, OS packages
./scripts/airgap/02-save-images.sh --list scripts/airgap/images.txt
./scripts/airgap/03-save-helm-charts.sh
./scripts/airgap/07-save-binaries.sh
./scripts/airgap/07-save-apt-packages.sh

# Install with the default route dropped and APT switched to the local bundle
AIRGAP=1 scripts/up.sh

# Verify the nodes are genuinely isolated — route, networkd drop-in,
# direct egress, mirror reachability, APT sources, metadata routes
scripts/test/verify-isolation.sh local
```

| | |
|---|---|
| Container images | ~110, per architecture |
| Helm charts | 27, served from the in-cluster Gitea package registry |
| Also bundled | helm/cilium/hubble/yq binaries, remote manifests, 149 OS packages |
| Isolation | networkd `UseGateway=false` drop-in — survives DHCP renewal, unlike `ip route del` |

`AIRGAP=1` switches APT to `file:///srv/airgap/apt` and drops the default route, so a component that
quietly reaches the internet fails the install instead of hiding behind an egress proxy. See
[`docs/common/airgap-isolation-testing.md`](docs/common/airgap-isolation-testing.md).

## GitOps Structure

```text
gitops/
├── apps/
│   └── app-of-apps.yaml          # the only Application here; points ArgoCD at charts/narwhal-apps
├── charts/
│   ├── narwhal-apps/             # ~60 ArgoCD Applications, rendered by the app-of-apps chart
│   │   └── templates/            #   argocd, harbor, istio*, kyverno, loki, velero, ...
│   ├── narwhal-platform/         # domain-bearing platform resources
│   │   └── templates/            #   apisix-infra/-routes, keycloak-cr, narwhal-portal-k8s, ...
│   └── kubernetes-dashboard/     # vendored (upstream Helm index 404s)
└── resources/                    # raw manifests referenced by the Applications
    ├── gitea-db.yaml
    ├── harbor-db.yaml
    ├── kisa-compliance.yaml
    ├── network-policies.yaml
    └── ...
```

`gitops/` maps onto the in-cluster Gitea repository that ArgoCD watches: its **contents** are that
repository's root. Changes reach the cluster through
[`scripts/gitops/push-to-gitea.sh`](scripts/gitops/push-to-gitea.sh) — `kubectl apply` is reverted
by selfHeal, and a local commit alone is invisible to ArgoCD.

## Backup

| Target | Method | Storage | Schedule |
|--------|--------|---------|----------|
| PostgreSQL | CNPG barman (base backup + WAL archive) | SeaweedFS S3 (`s3://cnpg-backup/narwhal-db`) | Daily 02:00 UTC |
| PVC | Velero Kopia (five owner-only volumes excluded, see below) | SeaweedFS S3 | Daily 02:00 |
| OpenBao | Encrypted raft snapshot collected by Velero (`daily-openbao`) | PVC `openbao-snapshots` | Daily 04:30 UTC; recipient fingerprint and backup resources configured in GitOps (#613) |
| Gitea | Daily copy (`git fsck --full`) + CMS encryption (`gitea-backup`) | SeaweedFS S3 (`s3://gitea-backup`) | Daily 02:40 UTC; shares operator recipient cert (`devtools/openbao-backup-recipient`), 14d/14-run retention (#1207; runs on the local cluster; restored in an isolated namespace) |

Under NFS `root_squash` Velero cannot read owner-only volumes, so five are excluded from its
fs-backup and are **not protected by Velero**: OpenBao `data`, CNPG `pgdata`, Gitea `data`, Harbor
jobservice `job-logs` and SeaweedFS master `data-storage`. PostgreSQL is covered by CNPG barman; Gitea
persistent paths are covered by the encrypted `devtools/gitea-backup` CronJob
([runbook](docs/runbooks/gitea-backup.md), paired with CNPG PITR, restore drilled in an isolated namespace on 2026-12-28);
the OpenBao snapshot backup needs operator setup and has not been restore-drill-verified
([runbook](docs/runbooks/openbao-snapshot-backup.md),
[policy](docs/common/storage-protection-policy.md)); Harbor job-logs and SeaweedFS master data have
no other backup either.

```bash
# Manual backup
kubectl exec -n storage deployment/velero -- /velero backup create my-backup --include-namespaces=default

# Restore
kubectl exec -n storage deployment/velero -- /velero restore create --from-backup my-backup

# List backups
kubectl exec -n storage deployment/velero -- /velero backup get
```

## Configuration

`Vagrantfile` variables:

```ruby
K8S_VERSION = "1.38"           # Kubernetes version
MASTER_COUNT = 3               # Master nodes (HA, 1 fault tolerance)
WORKER_COUNT = 3               # Worker nodes
MASTER_MEMORY = 6144           # Master RAM (MB) - control-plane + DaemonSets headroom
WORKER_MEMORY = 8192           # Worker RAM (MB) - platform apps run here
VIP_ADDRESS = "192.168.56.100" # Control plane VIP
```

## Commands

```bash
# Start cluster (Phase 1 + 2 run automatically)
vagrant up --provider=vmware_desktop

# Start specific node
vagrant up master-1
vagrant up worker-1

# SSH access
vagrant ssh master-1

# Manual execution of Phase 2 only (after cluster creation)
vagrant provision master-1 --provision-with phase2-platform

# Reprovision
vagrant provision master-1

# Halt
vagrant halt

# Destroy
vagrant destroy -f
```

### SSO User Accounts

**Authentication and authorization are separate here.** The APISIX `openid-connect` plugin only
proves who you are, so by itself every user in the `narwhal` realm reaches the application. Gitea
stays login-only (it maps groups itself); Hubble, Prometheus, Alertmanager and NFS Quota add a
gateway check that only members of the Keycloak group `cluster-admin` pass (others get HTTP 403).
What each user may then _do_ elsewhere is enforced by the application itself and by Kubernetes
RBAC, per the mapping above. The table describes authorization; the sentence below describes the
gateway:

| User | Group | Password Verification |
|---------|-----------------|------------------------|
| `admin` | `cluster-admin` | `kubectl get secret keycloak-user-passwords -n iam -o jsonpath='{.data.admin}' \| base64 -d` |
| `dev` | `developer` | `kubectl get secret keycloak-user-passwords -n iam -o jsonpath='{.data.dev}' \| base64 -d` |
| `view` | `viewer` | `kubectl get secret keycloak-user-passwords -n iam -o jsonpath='{.data.view}' \| base64 -d` |
| `guest` | `guest` | `kubectl get secret keycloak-user-passwords -n iam -o jsonpath='{.data.guest}' \| base64 -d` |

Checking account and group state, and changing a password: [docs/common/sso-accounts.md](docs/common/sso-accounts.md) (Korean).

## Documentation

Docs are split by **deployment target** — the platform layer is shared, but nodes,
load balancers, DNS and image delivery differ entirely. Start at the index:
**[docs/README.md](docs/README.md)**.

- [VERSIONS.md](VERSIONS.md) - Component versions

**Deployment-target agnostic** — [`docs/common/`](docs/common/)

- [architecture.md](docs/common/architecture.md) - Architecture (infra section is Vagrant-based)
- [kubeconfig.md](docs/common/kubeconfig.md) - kubectl authentication (cert / token / OIDC)
- [developer-onboarding.md](docs/common/developer-onboarding.md) - Developer onboarding
- [database.md](docs/common/database.md) - Database (CNPG) management
- [gitops-push.md](docs/common/gitops-push.md) - Applying changes through GitOps
- [troubleshooting.md](docs/common/troubleshooting.md) - Troubleshooting
- [security.md](docs/common/security.md) - Security policy
- [lessons-log.md](docs/common/lessons-log.md) - Incident history

**Vagrant (local)** — [`docs/vagrant/`](docs/vagrant/)

- [dns-access.md](docs/vagrant/dns-access.md) - `*.local.narwhal.internal` DNS and service access
- [operations.md](docs/vagrant/operations.md) - Operations guide
- [disaster-recovery.md](docs/vagrant/disaster-recovery.md) - Disaster recovery runbook
- [etcd-recovery-cnpg.md](docs/vagrant/etcd-recovery-cnpg.md) - CNPG primary check during an etcd recovery

**Kakao Cloud** — [`docs/kakao/`](docs/kakao/)

- [cloud-deployment.md](docs/kakao/cloud-deployment.md) - Topology, egress proxy, airgap registry, provider-aware GitOps
- [service-domains.md](docs/kakao/service-domains.md) - `*.kakao.narwhal.internal` per-service domains, SSO modes, access
- [csp/kakao-cloud/terraform/README.md](csp/kakao-cloud/terraform/README.md) - Terraform usage

## Who Narwhal Is For

- **Platform engineers** building an internal developer platform from open source rather than
  buying one
- **Teams operating private, on-premises or hybrid clouds**, where a managed control plane is not
  an option
- **Regulated and air-gapped environments** that must install and upgrade with no route out
- **Kubernetes administrators and SRE teams** who need a reproducible reference for how these
  components fit together
- **Developers** who want a realistic, full-stack cluster on a laptop instead of a toy one

## Relationship to the Cloud-Native Ecosystem

Narwhal replaces nothing. It adds no proprietary component and maintains no fork; it provides the
layer that the individual projects do not own — **making projects that already exist work together
as an operable platform.**

Its deliverable is not any component but the integration between them:

- version and configuration compatibility across every integrated component
- end-to-end SSO and identity flow
- GitOps-based deployment and continuous reconciliation
- a full offline software supply chain for air-gapped networks
- upgrade and recovery procedures
- a regression suite that tests the boundaries rather than the parts

Every individual project passing its own tests does not make the platform correct. Narwhal takes
the problems that appear **where two or more projects meet** as its own responsibility — to verify,
and to write down.

> **Narwhal does not replace the cloud-native ecosystem. It makes the ecosystem work together.**

Sibling projects: [kube-ready-box](https://github.com/dasomel/kube-ready-box) (Packer base box),
[nfs-quota-agent](https://github.com/dasomel/nfs-quota-agent) (per-PVC NFS quota).

## AI-Assisted Maintenance

Integrating this many independent projects means every Kubernetes release, chart bump and security
update has to be re-validated across configuration, API behaviour, authentication, networking,
policy, storage, GitOps reconciliation and the air-gapped bundle. That work is repetitive, and it
is the part that scales worst with a small maintainer team.

Planned areas for AI-assisted maintenance:

- upgrade impact analysis across components
- configuration and compatibility review
- regression test generation from incident rows
- issue triage
- security and dependency review
- release validation, changelog and documentation

The goal is not to replace maintainers, but to automate the repetitive analysis and verification an
integration platform demands, so that limited maintainer time goes to architecture, reliability and
the community instead.

## Roadmap

- Kubernetes and component upgrade automation, with rollback
- Control-plane certificate lifecycle management (kubeadm's default is one year)
- Private CA hardening: OpenBao PKI as a cert-manager issuer, shorter certificate lifetimes
- KMS-backed etcd encryption via the OpenBao transit engine
- Broader security validation and continuous compliance reporting
- Additional deployment targets beyond Vagrant and Kakao Cloud

## Contributing

Contributions, issues and feedback are welcome. Please open an issue to discuss a significant
change before sending a pull request.

Two conventions matter more than the rest here:

1. **Every fix records a row in [`lessons-log.md`](docs/common/lessons-log.md)** — including
   mistakes made _while_ fixing, which are often the more useful entries. Record the discriminator,
   not the conclusion.
2. **Every shell script uses `set -euo pipefail`**, and shell and YAML both indent two spaces. CI checks
   the second; nothing checks the first, so removing it fails silently.

See [`AGENTS.md`](AGENTS.md) for the full working guide and [`docs/README.md`](docs/README.md) for
the documentation index.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

Narwhal composes a large amount of third-party open source software, and the terms that apply
depend on how it reaches you. A normal install **references** upstream images and pulls them from
their own registries, which is not redistribution. The **air-gap bundle redistributes all of it** —
~110 images handed over as one artifact — and that is where the obligations attach.

[`NOTICE`](NOTICE) covers both cases and calls out the terms that are not plain Apache-2.0:
**AGPL-3.0** (Grafana, Loki, Tempo — network use triggers the source offer), **MPL-2.0**
(OpenBao) and **GPL-2.0** (BusyBox). Everything shipped is OSI open source: Argo CD's
upstream manifest pins Redis 8, whose RSALv2/SSPLv1 halves are source-available rather than
open source, so `13-argocd.sh` repoints `argocd-redis` at **Valkey** (BSD-3-Clause) instead. Build tooling has its own answer: Vagrant and Packer are
**BUSL-1.1**, which no license scanner classifies.

Per-image licenses live in
[`scripts/airgap/lib/component-licenses.tsv`](scripts/airgap/lib/component-licenses.tsv). Every row
was resolved from the upstream project's own license rather than inferred, and
`08-generate-sbom.sh` emits them into the bundle's CycloneDX SBOM. Re-resolve them with:

```bash
scripts/airgap/lib/refresh-component-licenses.sh --check   # exits 1 if upstream relicensed
```

That check exists because projects do relicense — Grafana went AGPL, Redis went tri-license — and
a stale SPDX id in an SBOM is repeated downstream as fact.
