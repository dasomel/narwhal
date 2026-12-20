# Version manifest (D-VERSION-MANIFEST, P0 + P2-1)

`versions/<name>.yaml` is the authoritative version of one component. Its `sinks` list every place in the repo that repeats the value, so an upgrade has one checklist and a forgotten copy fails a check instead of surviving until a later upgrade. The component tables of `VERSIONS.md` are **generated** from the manifests (P2-1); everything else is still only checked.

Every `VERSIONS.md` table row has a manifest (`status: imported` unless it was upgraded under the P0 rules). Fully wired with sinks: `helm`, `cilium-cli`, `hubble-cli` (binaries), `csi-driver-nfs` (chart), `valkey` (image), `kubernetes` (packages and kubeadm image tags) and `platform` (release tag, default Kubernetes minor set). The imported manifests carry only the table row (`doc`) and `sinks: []`; their other repeats are still upgraded by hand with `narwhal-version-upgrade`, and promoting one means adding its sinks and dropping `status: imported`.

## Upgrading a covered component

1. `python3 scripts/versions/manifest.py sinks <name>` prints the checklist as `file:line`. A line that says `no line carries the authoritative value` is a sink that was already stale or was edited.
2. Edit `versions/<name>.yaml` (`version`, and for binaries and images the `sha256` / `digest` you measured with `crane digest` or the release checksum file).
3. Run `make versions`: it rewrites the generated `VERSIONS.md` tables (rows between the `versions:begin`/`versions:end` markers are never edited by hand; R489 rejects it) and the portal `oss-versions.generated.json`. Change the row prose in `doc.rows[].description` of the same manifest.
4. Edit every other sink location listed. Run `python3 scripts/versions/manifest.py check` until it passes. It fails when a sink still carries the old value, **and** when a line that matches a sink pattern carries any other value (a leftover old pin next to the new one).
5. Run the R488, R489, R498 and R499 checks (`python3 scripts/test/lib/check-version-manifest.py --mutation-verify`, `python3 scripts/test/lib/check-version-manifest-gen.py --mutation-verify`, `python3 scripts/test/lib/check-accept-reason-pins.py --mutation-verify`, `python3 scripts/test/lib/check-target-revision-pins.py --mutation-verify`). R498 fails after a Kubernetes patch/minor or kubeadm etcd/coredns tag change until the portal accept-reason texts (`portal/src/lib/i18n.ts` ko and en, `portal/src/data/compliance-acceptance-rules.json` owners, `docs/common/compliance-hardening.md` tables) are re-measured on the cluster and carry the new version and date. R499 fails when a chart `targetRevision` is anything but an exact version (`*`, a range, `latest`, `HEAD`, a branch, missing), when a git source floats outside its reasoned in-cluster-Gitea allowlist, or when a source count changes (bump `SOURCE_COUNTS` in the script with the Application you add or remove). The rest of the upgrade (release notes, `helm template` diff, digests in `images.txt`, the compatibility matrix policy rows, the portal fixtures) is still the `narwhal-version-upgrade` skill.

## Adding a component

Create `versions/<name>.yaml` (the file name equals `name`; the first key is `schema: narwhal.versions/v1`; unknown keys are errors):

| Key | Meaning |
|---|---|
| `kind` | `binary`, `helm-chart`, `image` or `os-package`; the matching section (`files`, `chart`, `images`, `packages`) is required. `component` and `doc-only` are only for `status: imported` manifests (below) |
| `version` | the authoritative value, a quoted string (`1.36` unquoted is a YAML float and is rejected) |
| `files` | binaries: `name`, `arches`, `url` template (`{version}`, `{arch}`), `sha256` per arch (a `pending-` placeholder is rejected) |
| `chart` | `name`, `repo`; `version` defaults to the manifest version |
| `images` | `ref` template with `{version}`, `digest` (index digest), `pin` (same vocabulary as `image-digests.tsv`) |
| `minors` | Kubernetes only: quoted minor keys with `patch` and `images` |
| `sinks` | one or more of the two forms below (`[]` only with `status: imported`) |
| `status` | `imported`: the manifest only carries its `VERSIONS.md` row; R489 ratchets the count down |
| `freeze` | `{heldAt, since, reason}`: the row in the Frozen table; `heldAt` must equal `version` |
| `doc` | `{section, order, rows:[{label, version, description}]}`: the table row(s). `section` names a `versions:begin table=<section>` marker; rows sort by `order` (a row may carry its own `order`), then manifest name. A `{version}` / `{version_nov}` template in a row `version` binds the cell to the manifest version (`v{version}` and `chart {version}` are fine); any other text is literal. `description` is rendered verbatim (YAML `>-` folding is fine) |
| `kind: component` | an imported component whose pin is not (yet) modelled as binary, chart, image or package: it carries a `version` and its `VERSIONS.md` row, and no matching section |
| `kind: doc-only` | a row with no version (apt packages, `-`, `13.x`, `2.4+`); no `version` key |

Sink forms:

- Text: `{path, match, count}`. `match` is a line regex (multi-line allowed, `re.M`), must start with `^` (a comment line cannot satisfy it) and must contain a placeholder. `count` defaults to 1 (minimum number of matching lines).
- JSON: `{path, key, value}`. `key` is a dotted path, `value` a template; the JSON value must equal it.

Placeholders are replaced by the escaped authoritative value: `{version}`, `{version_nov}` (no leading `v`), `{minor}`, `{chart.name}`, `{chart.repo}`, `{chart.version}`, `{sha256.<file>.<arch>}`, `{images.<i>.digest}`; `platform.yaml` has `{release}`, `{release_nov}`, `{kubernetes.default}`. The same pattern is then re-run with each version-like placeholder widened to "any value" and every hit must equal the authoritative one. Write the pattern so it matches one line family only (anchor on the key or the row name), otherwise historical lines such as other Kubernetes minors or changelog headings are reported as stale.

Add the manifest name to `REQUIRED_MANIFESTS` in `scripts/versions/manifest.py` (deleting a manifest then fails) and one anchored mutation to `scripts/test/lib/check-version-manifest.py`.

## Generated: VERSIONS.md tables

`python3 scripts/versions/manifest.py gen --write` (`make versions`, which then also runs `node portal/scripts/gen-oss-versions.mjs`) renders only the regions between `<!-- versions:begin table=<id> ... -->` and `<!-- versions:end -->` in `VERSIONS.md`; headings, prose and the hand-written Kubernetes compatibility table are never touched. `gen --check` fails when a region differs from the render, when a `doc.section` has no marker, when a marker has no rows, and on duplicate labels. R489 (`scripts/test/lib/check-version-manifest-gen.py --mutation-verify`) runs it on every `make test`.

- `manifest.py import` rebuilds the `status: imported` manifests from the `VERSIONS.md` rows with `scripts/versions/import-map.yaml` (label to manifest name) and adds `doc`/`freeze` to the hand-written ones. It overwrites only `status: imported` files; once a manifest is hand-edited (its `status` removed) import keeps it and only re-inserts its `doc`/`freeze`.
- `manifest.py resolve` runs after a conflicted merge: a conflict in `versions/*.yaml` is merged by hand (rc 1); a `VERSIONS.md` conflict inside the markers is regenerated and staged; one outside the markers is printed (rc 1); then the portal JSON generator runs. Never resolve a generated region in the GitHub web editor.

## What is NOT generated yet

No tsv, compatibility matrix, `images.txt`, portal JSON (it is still derived from `VERSIONS.md` by `gen-oss-versions.mjs`, parser quirks included) or script default is generated from the manifests; they are edited by hand and only checked. The next generators (R492 for the digests) are planned for P2-3; the manifests are not read by node-side scripts and are not part of the Vagrant synced folders or the Gitea copy.
