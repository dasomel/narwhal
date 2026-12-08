# Container runtime (containerd) security baseline (#70, R469)

`D-70-RUNTIME-BASELINE`: `scripts/common/02-containerd.sh` is the only place containerd is installed and configured. `scripts/test/lib/check-containerd-runtime-baseline.py` (R469) enforces the rules below statically. It never touches a node, so no containerd restart is involved.

| Rule | What R469 checks |
|---|---|
| Cgroup driver agrees with kubelet | The script's own `sed` is run against 1.x and 2.x config fixtures and must leave `SystemdCgroup = true` on the `runc.options` table; `cgroupDriver: systemd` in the KubeletConfiguration of `02-init-cluster.sh`; join scripts set no cgroup driver (they inherit `kubelet-config` from init) |
| Registry config | The script's python patch is run against fixtures (a synthetic empty value, and the upstream 2.x default colon list `certs.d:/etc/docker/certs.d`, in both `cri.v1.images.registry` and `transfer.v1.local`); every `config_path` must end as the single `/etc/containerd/certs.d`, NRI `plugin_config_path` untouched in 1.x and 2.x. The resolver path of containerd v2.2.1 accepts a colon list, but the transfer path (`WithHostDir`) takes one directory, so the single path is the safe form (the 2026-08-05 lessons-log claim that containerd takes a single directory is only half true) |
| Pause image | The tag in the `sandbox_image` sed must match the `registry.k8s.io/pause` pin in `scripts/airgap/images.txt` at major.minor, and `images.txt` and `scripts/airgap/lib/image-digests.tsv` must carry the same pause tag |
| Version default | `CONTAINERD_VERSION` is assigned exactly once on non-comment lines (no reassignment, no `:=` default) and that default stays empty. A 1.7 pin returns the 2026-07-26 AppArmor failure (containerd 1.7 profile vs runc 1.3: containers cannot be killed) |
| Docs match the script | The containerd rows of `VERSIONS.md` and `compatibility-matrix.md` say repo default `2.x` and must not describe a 1.7 pin |

## Known gaps and the ratchet

`D-70-SECCOMP-RATCHET`: `KNOWN_GAPS` in the check lists open gaps. Fixing one makes R469 fail with "resolved; delete it from KNOWN_GAPS", so the list only shrinks. Changing the gap itself is out of scope for this slice.

- `kubelet-seccompDefault-unset`: the KubeletConfiguration has no `seccompDefault: true`. Only the admission layer (Kyverno `add-default-seccomp`, PSA) applies RuntimeDefault, so static pods and anything exempt from admission run unconfined. Enabling it changes pod behaviour and restarts kubelets on live nodes.
- `sandbox-image-sed-1x-only`: containerd 2.x has no `sandbox_image`; the pause image is `pinned_images.sandbox` under `plugins.'io.containerd.cri.v1.images'`. The `sandbox_image` sed is a no-op there, so on 24.04 (2.2.1) and 26.04 the effective pause image is containerd's own default, not the repo pin. Today that default (`DefaultSandboxImage` `3.10.1` in v2.2.1 and v2.2.2) equals the `images.txt` pin, so nothing is broken now; the real risk is that a change of containerd's default would go undetected. `images.txt` carries `pause:3.10.1` (live ground truth) while the sed says `3.10`, which is why the comparison is major.minor only. The gap counts as closed only when the script's own patches, run on a 2.x fixture with a sentinel pause, write the `images.txt` pin into `pinned_images.sandbox`; a mere mention of `pinned_images` does not close it.

## Limits

- The 2.x fixtures follow the layout in containerd `docs/cri/config.md` (main, read 2026-12-09) and were cross-checked by the independent review against the v2.2.1 and v1.7.36 sources, but are not captured `containerd config default` output. Upstream 2.x emits the colon list; the empty `config_path = ''` fixture is synthetic and only exercises the patch's empty-value branch.
- `apply_sed` replays the script's sed lines in file order. It does not model shell control flow (`if false; then sed ...; fi` still counts as applied) or a later regeneration of `config.toml`, and a later `yq` overwrite of `cgroupDriver` in the init script is not detected.
- The stale-wording regex for `VERSIONS.md` and the matrix recognises `1.7` next to a pin/install verb or "on 24.04"; other phrasings can slip through, and a legitimate sentence that matches must be reworded.
- The `sandbox_image` pause tag is compared to `images.txt` at major.minor only, and a hardcoded `containerd=1.7*` apt install is guarded by regression R01, not R469. Real-binary and live-node drift (`crictl info`, `/etc/containerd/config.toml` on nodes) is not checked.
- Context7 was unavailable (quota); the containerd documentation was read through WebFetch.

## Policy decisions needed (not enforced)

- runc has no pin; it arrives as an apt dependency. There is no CVE floor rule for runc or containerd.
- containerd 2.x hardening keys (for example unprivileged ports/ICMP), sandboxed runtimes (gVisor, Kata) and CRA mapping are out of scope for this slice.
