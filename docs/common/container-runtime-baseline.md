# Container runtime (containerd) security baseline (#70, R469)

`D-70-RUNTIME-BASELINE`: `scripts/common/02-containerd.sh` is the only place containerd is installed and configured. `scripts/test/lib/check-containerd-runtime-baseline.py` (R469) enforces the rules below statically. It never touches a node, so no containerd restart is involved.

| Rule | What R469 checks |
|---|---|
| Cgroup driver agrees with kubelet | The script's own `sed` is run against 1.x and 2.x config fixtures and must leave `SystemdCgroup = true` on the `runc.options` table; `cgroupDriver: systemd` in the KubeletConfiguration of `02-init-cluster.sh`; join scripts set no cgroup driver (they inherit `kubelet-config` from init) |
| Registry config | The script's python patch is run against fixtures (a synthetic empty value, and the upstream 2.x default colon list `certs.d:/etc/docker/certs.d`, in both `cri.v1.images.registry` and `transfer.v1.local`); every `config_path` must end as the single `/etc/containerd/certs.d`, NRI `plugin_config_path` untouched in 1.x and 2.x. The resolver path of containerd v2.2.1 accepts a colon list, but the transfer path (`WithHostDir`) takes one directory, so the single path is the safe form (the 2026-08-05 lessons-log claim that containerd takes a single directory is only half true) |
| Pause image | `D-976-PAUSE-SOURCE`: `PAUSE_IMAGE` in the script is assigned once and must equal the `registry.k8s.io/pause` pin in `scripts/airgap/images.txt` as a full tag (kubeadm 1.35 `PauseVersion` is `3.10.1`); `images.txt`, `scripts/airgap/lib/image-digests.tsv` and the `01-generate-image-list.sh` literal must carry the same tag. `D-976-SANDBOX-PATCH`: the script's python patch is run on the 2.x fixtures (`pinned_images.sandbox`) and the 1.x fixture (`sandbox_image`) with a sentinel value and must write the pin; the argument the script passes must be exactly `"${PAUSE_IMAGE}"` and the patch must sit after `containerd config default` and before the restart; a config with neither key must make the patch exit 1 |
| Version default | `CONTAINERD_VERSION` is assigned exactly once on non-comment lines (no reassignment, no `:=` default) and that default stays empty. A 1.7 pin returns the 2026-07-26 AppArmor failure (containerd 1.7 profile vs runc 1.3: containers cannot be killed) |
| Docs match the script | The containerd rows of `VERSIONS.md` and `compatibility-matrix.md` say repo default `2.x` and must not describe a 1.7 pin |

## Known gaps and the ratchet

`D-70-SECCOMP-RATCHET`: `KNOWN_GAPS` in the check lists open gaps. Fixing one makes R469 fail with "resolved; delete it from KNOWN_GAPS", so the list only shrinks. Changing the gap itself is out of scope for this slice.

- `kubelet-seccompDefault-unset`: the KubeletConfiguration has no `seccompDefault: true`. Only the admission layer (Kyverno `add-default-seccomp`, PSA) applies RuntimeDefault, so static pods and anything exempt from admission run unconfined. Enabling it changes pod behaviour and restarts kubelets on live nodes. The gap is surfaced live as a WARN (`seccompDefault!=true(R469)`) by `scripts/test/verify-cluster.sh` (#144, `D-144-SECCOMP-DETECT-ONLY`).
- Closed in #976: `sandbox-image-sed-1x-only` (the old `sandbox_image` sed was a no-op on containerd 2.x, so the effective pause image was containerd's own default and the sed said `3.10` against `3.10.1`). It is no longer in `KNOWN_GAPS`; the rule above replaces it. Existing nodes keep their current `config.toml` until `02-containerd.sh` is re-run (re-provision); the value they already run is inferred to be containerd's default `3.10.1`, equal to the pin (inferred: the live node image list was truncated at 50 and the distro default was not read).

## Limits

- The 2.x fixtures follow the layout in containerd `docs/cri/config.md` (main, read 2026-12-09) and were cross-checked by the independent review against the v2.2.1 and v1.7.36 sources, but are not captured `containerd config default` output. Upstream 2.x emits the colon list; the empty `config_path = ''` fixture is synthetic and only exercises the patch's empty-value branch.
- `apply_sed` replays the script's sed lines in file order. It does not model shell control flow (`if false; then sed ...; fi` still counts as applied) or a later regeneration of `config.toml`, and a later `yq` overwrite of `cgroupDriver` in the init script is not detected.
- The stale-wording regex for `VERSIONS.md` and the matrix recognises `1.7` next to a pin/install verb or "on 24.04"; other phrasings can slip through, and a legitimate sentence that matches must be reworded.
- `PAUSE_IMAGE` is compared to `images.txt` statically (the script does not read `images.txt` at run time); a hardcoded `containerd=1.7*` apt install is guarded by regression R01, not R469. Real-binary and live-node drift (`crictl info`, `/etc/containerd/config.toml` on nodes) is not checked.
- The PYSANDBOX checks look at the first invocation and the first `containerd config default`, and count `PAUSE_IMAGE=` assignments only in that form: a second invocation with a literal tag, a later `sed`/regeneration of `sandbox`, `PAUSE_IMAGE+=`/`declare` reassignment or an `if false` wrapper still pass and are left to review.
- Context7 was unavailable (quota); the containerd documentation was read through WebFetch.

## Policy decisions needed (not enforced)

- runc has no pin; it arrives as an apt dependency. There is no CVE floor rule for runc or containerd.
- containerd 2.x hardening keys (for example unprivileged ports/ICMP), sandboxed runtimes (gVisor, Kata) and CRA mapping are out of scope for this slice.
