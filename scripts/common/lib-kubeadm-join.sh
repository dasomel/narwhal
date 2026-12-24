#!/bin/bash
# D-1142-JOIN-CONFIG (#1142): join without the bootstrap token and certificate key on any command line.
# Sourced by 02-join-worker.sh and 02-join-control-plane.sh.
#
# kubeadm_join_from_command <join-command-file> <node-name|""> [advertise-address patches-directory]
# Reads the `kubeadm join ...` line 02-init-cluster.sh wrote, puts its values in a JoinConfiguration (mode 600,
# removed on success, failure and signal) and runs `kubeadm join --config <file>`. An address means a control
# plane join and requires `--control-plane` in the line; without one the line must not have it.
# --control-plane, --apiserver-advertise-address and --patches cannot be mixed with --config (kubeadm
# ValidateMixedArguments), so all of them are fields of the file.
# Cost: the line is parsed, not executed, so a new flag from kubeadm stops the join until it is mapped here.
# Error messages name a flag, never a value. Escape hatch: run the join command file by hand.
# Retry: with --config kubeadm does not use an existing admin.conf to skip discovery (cmd/join.go), so a
# retry after a control plane join that failed halfway needs a still valid token (24h) and certificate key
# (2h). docs/vagrant/operations.md section 6 tells the cases apart: without /etc/kubernetes/kubelet.conf a
# new join file is enough. With it, 02-join-control-plane.sh repeats the later steps if `kubeadm join` had
# succeeded, and otherwise stops (D-HALF-JOIN): the etcd member is removed first, then the node is reset.
# 02-join-worker.sh takes kubelet.conf as joined.
kubeadm_join_from_command() (
  set +x
  set -euo pipefail
  file="$1" node="$2" address="${3-}" patches="${4-}"
  refuse() { echo "ERROR: ${file}: $1; not joining" >&2; exit 1; }

  text="$(sudo cat "${file}")" || refuse "cannot be read"
  text="${text//\\$'\n'/ }"
  [[ "${text}" != *$'\n'* ]] || refuse "holds more than one command"
  set -f
  # shellcheck disable=SC2206 # split on blanks only; pathname expansion is off
  words=(${text})
  [[ "${words[0]-}" == kubeadm && "${words[1]-}" == join ]] || refuse "is not a kubeadm join command"

  endpoint="${words[2]-}" token="" key="" ignore="" control_plane=0 hashes=""
  i=3
  while (( i < ${#words[@]} )); do
    flag="${words[i]}" value=""
    i=$((i + 1))
    case "${flag}" in
      --control-plane) control_plane=1; continue ;;
      --*=*) value="${flag#*=}" flag="${flag%%=*}" ;;
      --*) value="${words[i]-}"; i=$((i + 1)) ;;
      *) refuse "has an argument that is not a flag" ;;
    esac
    case "${flag}" in
      --token) token="${value}" ;;
      --certificate-key) key="${value}" ;;
      --ignore-preflight-errors) ignore="${value}" ;;
      --discovery-token-ca-cert-hash)
        [[ "${value}" =~ ^sha256:[0-9a-f]{64}$ ]] || refuse "--discovery-token-ca-cert-hash is not a sha256 hash"
        hashes="${hashes}      - \"${value}\""$'\n' ;;
      *) refuse "has a flag this script does not map (${flag%%[!a-z-]*})" ;;
    esac
  done

  # These checks also keep every value safe inside the double quotes below.
  [[ "${endpoint}" =~ ^[][A-Za-z0-9.:-]+:[0-9]+$ ]] || refuse "the API server endpoint is not host:port"
  [[ "${token}" =~ ^[a-z0-9]{6}\.[a-z0-9]{16}$ ]] || refuse "--token is missing or not a bootstrap token"
  [[ -n "${hashes}" ]] || refuse "--discovery-token-ca-cert-hash is missing"
  [[ -z "${node}" || "${node}" =~ ^[A-Za-z0-9.-]+$ ]] || refuse "the node name is not a host name"
  [[ -z "${ignore}" || "${ignore}" =~ ^[A-Za-z0-9,._-]+$ ]] || refuse "--ignore-preflight-errors has unexpected characters"
  if [[ -n "${address}" ]]; then
    (( control_plane )) || refuse "is not a control plane join command"
    [[ "${key}" =~ ^[0-9a-f]{64}$ ]] || refuse "--certificate-key is missing or not a key"
  elif (( control_plane )) || [[ -n "${key}" ]]; then
    refuse "is a control plane join command"
  fi

  config="$(mktemp)"
  trap 'rm -f "${config}"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  chmod 600 "${config}"
  {
    printf 'apiVersion: kubeadm.k8s.io/v1beta4\nkind: JoinConfiguration\n'
    printf 'discovery:\n  bootstrapToken:\n    apiServerEndpoint: "%s"\n    token: "%s"\n    caCertHashes:\n%s' \
      "${endpoint}" "${token}" "${hashes}"
    if [[ -n "${node}${ignore}" ]]; then
      printf 'nodeRegistration:\n'
      [[ -z "${node}" ]] || printf '  name: "%s"\n' "${node}"
      if [[ -n "${ignore}" ]]; then
        printf '  ignorePreflightErrors:\n'
        # shellcheck disable=SC2086 # one item per comma; validated above, pathname expansion is off
        printf '    - "%s"\n' ${ignore//,/ }
      fi
    fi
    if [[ -n "${address}" ]]; then
      printf 'controlPlane:\n  localAPIEndpoint:\n    advertiseAddress: "%s"\n    bindPort: 6443\n' "${address}"
      printf '  certificateKey: "%s"\npatches:\n  directory: "%s"\n' "${key}" "${patches}"
    fi
  } > "${config}"

  sudo kubeadm join --config "${config}"
)
