# Version manifest (D-VERSION-MANIFEST, P0)

`versions/<name>.yaml` is the authoritative version of one component. Its `sinks` list every place in the repo that repeats the value, so an upgrade has one checklist and a forgotten copy fails a check instead of surviving until a later upgrade. P0 only **reads**: nothing is generated from the manifests yet.

Covered now: `helm`, `cilium-cli`, `hubble-cli` (binaries), `csi-driver-nfs` (chart), `valkey` (image), `kubernetes` (packages and kubeadm image tags) and `platform` (release tag, default Kubernetes minor set). Every other component keeps being upgraded by hand with `narwhal-version-upgrade`.

## Upgrading a covered component

1. `python3 scripts/versions/manifest.py sinks <name>` prints the checklist as `file:line`. A line that says `no line carries the authoritative value` is a sink that was already stale or was edited.
2. Edit `versions/<name>.yaml` (`version`, and for binaries and images the `sha256` / `digest` you measured with `crane digest` or the release checksum file).
3. Edit every sink location listed. Run `python3 scripts/versions/manifest.py check` until it passes. It fails when a sink still carries the old value, **and** when a line that matches a sink pattern carries any other value (a leftover old pin next to the new one).
4. Run the R488 check (`python3 scripts/test/lib/check-version-manifest.py --mutation-verify`). The rest of the upgrade (release notes, `helm template` diff, digests in `images.txt`, the compatibility matrix policy rows, the portal fixtures) is still the `narwhal-version-upgrade` skill.

## Adding a component

Create `versions/<name>.yaml` (the file name equals `name`; the first key is `schema: narwhal.versions/v1`; unknown keys are errors):

| Key | Meaning |
|---|---|
| `kind` | `binary`, `helm-chart`, `image` or `os-package`; the matching section (`files`, `chart`, `images`, `packages`) is required |
| `version` | the authoritative value, a quoted string (`1.36` unquoted is a YAML float and is rejected) |
| `files` | binaries: `name`, `arches`, `url` template (`{version}`, `{arch}`), `sha256` per arch (a `pending-` placeholder is rejected) |
| `chart` | `name`, `repo`; `version` defaults to the manifest version |
| `images` | `ref` template with `{version}`, `digest` (index digest), `pin` (same vocabulary as `image-digests.tsv`) |
| `minors` | Kubernetes only: quoted minor keys with `patch` and `images` |
| `sinks` | one or more of the two forms below |

Sink forms:

- Text: `{path, match, count}`. `match` is a line regex (multi-line allowed, `re.M`), must start with `^` (a comment line cannot satisfy it) and must contain a placeholder. `count` defaults to 1 (minimum number of matching lines).
- JSON: `{path, key, value}`. `key` is a dotted path, `value` a template; the JSON value must equal it.

Placeholders are replaced by the escaped authoritative value: `{version}`, `{version_nov}` (no leading `v`), `{minor}`, `{chart.name}`, `{chart.repo}`, `{chart.version}`, `{sha256.<file>.<arch>}`, `{images.<i>.digest}`; `platform.yaml` has `{release}`, `{release_nov}`, `{kubernetes.default}`. The same pattern is then re-run with each version-like placeholder widened to "any value" and every hit must equal the authoritative one. Write the pattern so it matches one line family only (anchor on the key or the row name), otherwise historical lines such as other Kubernetes minors or changelog headings are reported as stale.

Add the manifest name to `REQUIRED_MANIFESTS` in `scripts/versions/manifest.py` (deleting a manifest then fails) and one anchored mutation to `scripts/test/lib/check-version-manifest.py`.

## What is NOT generated yet

No tsv, `VERSIONS.md`, compatibility matrix, `images.txt`, portal JSON or script default is generated from the manifests; they are still edited by hand and only checked. `scripts/versions/manifest.py gen` is an empty hook. The generators (R489, R492) are planned for P2; the manifests are not read by node-side scripts and are not part of the Vagrant synced folders or the Gitea copy.
