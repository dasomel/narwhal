#!/bin/bash
set -euo pipefail

# Charts come from the airgap bundle, never a public repository.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh
source /home/vagrant/scripts/common/lib.sh

echo "=== Installing Monitoring Apps (Prometheus, Loki, Alloy, Tempo) ==="

export KUBECONFIG=/home/vagrant/.kube/config-local

#=========================================
# Prometheus Stack (Prometheus, Grafana, Alertmanager)
#=========================================
echo "=== Installing Prometheus Stack ==="

# Grafana admin credentials — create namespace first, then build Secret
kubectl create namespace monitoring --dry-run=client -o yaml | kubectl apply -f -

# grafana-secrets: admin credentials (used by GitOps YAML via grafana.admin.existingSecret)
# Keys: admin-user, admin-password
GRAFANA_ADMIN_PASS=$(generate_password)
if ! kubectl get secret grafana-secrets -n monitoring &>/dev/null; then
  # D-1006-SECRET-STDIN (#1006): manifest over stdin (lib.sh secret_create), no value on the kubectl argv.
  secret_create monitoring grafana-secrets \
    admin-user=admin \
    admin-password="${GRAFANA_ADMIN_PASS}"
  echo "Grafana admin secret created (grafana-secrets)"
else
  GRAFANA_ADMIN_PASS=$(kubectl get secret grafana-secrets -n monitoring \
    -o jsonpath='{.data.admin-password}' | base64 -d)
  echo "Grafana admin secret already exists, reusing"
fi

# D-NO-SA-TOKEN-SECRET (review MEDIUM, chart 90+): same decision as gitops prometheus-stack.yaml. No
# non-expiring SA-token Secret; the control-plane class reads the Prometheus pod's projected token, the
# operator excludes token Secrets again, and plain-HTTP etcd :2381 / coredns :9153 use the no-token class
# `narwhal-no-auth` (D-ETCD-NOAUTH). Cost: a new control-plane ServiceMonitor must pick a class explicitly.
# Escape hatch: createTokenSecret=true and drop the class/secretFieldSelector settings.
PROMETHEUS_STACK_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install prometheus-stack "$(chart kube-prometheus-stack)" \
    --force-conflicts \
    --namespace monitoring \
    --create-namespace \
    --version 96.4.0 \
    --set kubeProxy.enabled=false \
    --set kubeEtcd.enabled=true \
    --set kubeEtcd.service.port=2381 \
    --set kubeEtcd.service.targetPort=2381 \
    --set kubeEtcd.service.selector.component=etcd \
    --set kubeEtcd.serviceMonitor.scheme=http \
    --set kubeEtcd.serviceMonitor.authorization=null \
    --set kubeEtcd.serviceMonitor.scrapeClass=narwhal-no-auth \
    --set coreDns.serviceMonitor.authorization=null \
    --set coreDns.serviceMonitor.scrapeClass=narwhal-no-auth \
    --set prometheus.serviceAccount.createTokenSecret=false \
    --set prometheus.controlPlaneScrapeClass.enabled=true \
    --set-json 'prometheus.prometheusSpec.scrapeClasses=[{"name":"narwhal-no-auth"}]' \
    --set 'prometheusOperator.secretFieldSelector=type!=kubernetes.io/dockercfg\,type!=helm.sh/release.v1\,type!=kubernetes.io/service-account-token' \
    --set grafana.testFramework.enabled=false \
    --set-json 'alertmanager.alertmanagerSpec.alertmanagerConfigSelector={"matchLabels":{"narwhal.io/notification-channels":"true"}}' \
    --set-json 'alertmanager.alertmanagerSpec.alertmanagerConfigNamespaceSelector={"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}' \
    --set alertmanager.alertmanagerSpec.alertmanagerConfigMatcherStrategy.type=None \
    --set grafana.assertNoLeakedSecrets=false \
    --set 'grafana.grafana\.ini.tracing\.opentelemetry\.otlp.address=k8s-monitoring-alloy-logs.monitoring.svc.cluster.local:4317' \
    --set grafana.admin.existingSecret=grafana-secrets \
    --set grafana.admin.userKey=admin-user \
    --set grafana.admin.passwordKey=admin-password \
    --set grafana.initChownData.enabled=false \
    --set grafana.persistence.enabled=true \
    --set grafana.persistence.storageClassName=nfs-csi \
    --set grafana.persistence.size=5Gi \
    --set prometheus.prometheusSpec.retention=7d \
    --set prometheus.prometheusSpec.podMonitorSelectorNilUsesHelmValues=false \
    --set-json 'prometheus.prometheusSpec.securityContext={"runAsNonRoot":true,"runAsUser":10100,"runAsGroup":10100,"fsGroup":10100,"seccompProfile":{"type":"RuntimeDefault"}}' \
    --set prometheus.prometheusSpec.storageSpec.volumeClaimTemplate.spec.storageClassName=nfs-csi \
    --set prometheus.prometheusSpec.storageSpec.volumeClaimTemplate.spec.resources.requests.storage=10Gi \
    --set-json 'alertmanager.alertmanagerSpec.securityContext={"runAsNonRoot":true,"runAsUser":10100,"runAsGroup":10100,"fsGroup":10100,"seccompProfile":{"type":"RuntimeDefault"}}' \
    --set alertmanager.alertmanagerSpec.storage.volumeClaimTemplate.spec.storageClassName=nfs-csi \
    --set alertmanager.alertmanagerSpec.storage.volumeClaimTemplate.spec.resources.requests.storage=5Gi \
    --set-json 'alertmanager.alertmanagerSpec.resources={"requests":{"cpu":"25m","memory":"64Mi"},"limits":{"cpu":"200m","memory":"256Mi"}}' \
    --set-json 'prometheus-node-exporter.resources={"requests":{"cpu":"50m","memory":"64Mi"},"limits":{"cpu":"200m","memory":"128Mi"}}' \
    --set-json 'prometheus-node-exporter.containerSecurityContext={"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}' \
    --set-json 'kube-state-metrics.resources={"requests":{"cpu":"25m","memory":"64Mi"},"limits":{"cpu":"200m","memory":"256Mi"}}' \
    --set-json 'prometheusOperator.resources={"requests":{"cpu":"50m","memory":"128Mi"},"limits":{"cpu":"250m","memory":"256Mi"}}' \
    --set-json 'prometheusOperator.prometheusConfigReloader.resources={"requests":{"cpu":"10m","memory":"32Mi"},"limits":{"cpu":"100m","memory":"64Mi"}}' \
    --set-json 'grafana.securityContext={"runAsNonRoot":true,"runAsUser":472,"runAsGroup":10100,"fsGroup":472}' \
    --set-json 'grafana.resources={"requests":{"cpu":"50m","memory":"128Mi"},"limits":{"cpu":"250m","memory":"512Mi"}}' \
    --set-json 'grafana.containerSecurityContext={"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}' \
    --set-json 'grafana.sidecar.resources={"requests":{"cpu":"25m","memory":"64Mi"},"limits":{"cpu":"100m","memory":"128Mi"}}' \
    --set-json 'grafana.sidecar.securityContext={"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}' \
    --set grafana.sidecar.dashboards.resource=configmap \
    --set grafana.sidecar.datasources.resource=configmap \
    --set grafana.rbac.useExistingClusterRole=prometheus-stack-grafana-clusterrole \
    --set-json 'grafana.extraObjects=[{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"prometheus-stack-grafana-clusterrole","labels":{"app.kubernetes.io/name":"grafana","app.kubernetes.io/instance":"prometheus-stack"}},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["get","watch","list"]}]}]' \
    --set-json 'kube-state-metrics.collectors=["certificatesigningrequests","configmaps","cronjobs","daemonsets","deployments","endpointslices","horizontalpodautoscalers","ingresses","jobs","leases","limitranges","mutatingwebhookconfigurations","namespaces","networkpolicies","nodes","persistentvolumeclaims","persistentvolumes","poddisruptionbudgets","pods","replicasets","replicationcontrollers","resourcequotas","services","statefulsets","storageclasses","validatingwebhookconfigurations","volumeattachments"]' \
    --set prometheus-node-exporter.tolerations[0].key=node-role.kubernetes.io/control-plane \
    --set prometheus-node-exporter.tolerations[0].operator=Exists \
    --set prometheus-node-exporter.tolerations[0].effect=NoSchedule; then
    PROMETHEUS_STACK_OK=true; break
  fi
  echo "Prometheus Stack install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${PROMETHEUS_STACK_OK}" != true ]; then
  echo "ERROR: Prometheus Stack install failed after 5 attempts." >&2
  exit 1
fi

# Opt Grafana out of Istio ambient mesh (SSO cookie handling)
kubectl patch deployment prometheus-stack-grafana -n monitoring --type='json' \
  -p='[{"op": "add", "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"}]' 2>/dev/null || true

echo "Prometheus Stack installed"

#=========================================
# Loki (Log Aggregation) - Simple deployment
#=========================================
echo "=== Installing Loki ==="

# D-grafana-community: grafana/loki and grafana/tempo went GEL-only; the OSS
# community fork moved to this separate repo (see VERSIONS.md "Resolved this
# cycle" note). Kept as a distinct repo alias, not a rename of `grafana`,
# since other grafana/* charts (promtail's old home, if ever reused) still
# live at the original repo.

cat <<'LOKIVALUES' > /tmp/loki-values.yaml
deploymentMode: Monolithic
loki:
  # D-1152-TENANTS (#1152): same tenants as gitops/charts/narwhal-apps/templates/loki.yaml (`audit` for the
  # apiserver audit log, `fake` for everything else); pinned by R516.
  auth_enabled: true
  commonConfig:
    replication_factor: 1
  # D-357-LOKI-RETENTION: same periods as gitops/charts/narwhal-apps/templates/loki.yaml (30d global,
  # 90d for {job="kube-apiserver-audit"}); this bootstrap release uses filesystem storage (10Gi PVC),
  # so delete_request_store is filesystem here and s3 in GitOps. D-357-LOKI-MARKERS: no
  # deletion_marker_object_store_prefix here on purpose: the compactor working directory
  # (/var/loki/compactor) sits on the same persistent 10Gi PVC as the data, so delete markers
  # survive a restart; the key only matters for the emptyDir/S3 GitOps release. Pinned by R458.
  limits_config:
    deletion_mode: filter-only
    retention_period: 720h
    retention_stream:
      - selector: '{job="kube-apiserver-audit"}'
        priority: 1
        period: 2160h
  compactor:
    retention_enabled: true
    delete_request_store: filesystem
  schemaConfig:
    configs:
      - from: "2024-01-01"
        store: tsdb
        object_store: filesystem
        schema: v13
        index:
          prefix: index_
          period: 24h
  storage:
    type: filesystem
    bucketNames:
      chunks: chunks
      ruler: ruler
      admin: admin
singleBinary:
  replicas: 1
  persistence:
    enabled: true
    storageClass: nfs-csi
    size: 10Gi
  resources:
    requests:
      cpu: 100m
      memory: 256Mi
    limits:
      memory: 768Mi
# D-LOKI-RBAC (KSV041): see gitops/charts/narwhal-apps/templates/loki.yaml; pinned by R418.
sidecar:
  resources:
    requests:
      cpu: 10m
      memory: 64Mi
    limits:
      cpu: 100m
      memory: 192Mi
  rules:
    resource: configmap
rbac:
  useExistingRole: loki-clusterrole
extraObjects:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata:
      name: loki-clusterrole
      labels:
        app.kubernetes.io/name: loki
        app.kubernetes.io/instance: loki
    rules:
      - apiGroups: [""]
        resources: ["configmaps"]
        verbs: ["get", "watch", "list"]
read:
  replicas: 0
write:
  replicas: 0
backend:
  replicas: 0
gateway:
  enabled: false
chunksCache:
  enabled: false
resultsCache:
  enabled: false
# D-LOKI-CANARY-DISABLE: top-level key in chart 22.2.0 (not under monitoring)
lokiCanary:
  enabled: false
test:
  enabled: false
LOKIVALUES

LOKI_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install loki "$(chart loki)" \
    --force-conflicts \
    --namespace monitoring \
    --version 22.2.0 \
    -f /tmp/loki-values.yaml; then
    LOKI_OK=true; break
  fi
  echo "Loki install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${LOKI_OK}" != true ]; then
  echo "ERROR: Loki install failed after 5 attempts." >&2
  exit 1
fi

rm /tmp/loki-values.yaml
echo "Loki installed"

#=========================================
# Grafana Alloy via k8s-monitoring (Log Collector)
# Replaces Promtail (EOL 2026-03-02, no functional fixes upstream since).
# k8s-monitoring is a meta-chart that deploys alloy-operator + an Alloy
# DaemonSet scoped to pod-log collection only (podLogsViaLoki) — every
# other feature (clusterMetrics, hostMetrics, clusterEvents, kube-state-
# metrics, node-exporter) defaults to false, so this does not duplicate
# anything already provided by the prometheus-stack installed above.
#=========================================
echo "=== Installing Grafana Alloy (k8s-monitoring) ==="
cat <<'K8SMONVALUES' > /tmp/k8s-monitoring-values.yaml
cluster:
  name: "narwhal"
destinations:
  loki:
    type: loki
    url: http://loki:3100/loki/api/v1/push
    # D-1152-TENANTS (#1152): platform tenant; the audit pipeline below overrides it with stage.tenant.
    # embed: the chart otherwise puts the name in a Secret that this collector may not read (D-ALLOY-RBAC).
    tenantId: fake
    secret:
      embed: true
  tempo:
    type: otlp
    url: tempo.monitoring.svc.cluster.local:4317
    protocol: grpc
    tls:
      insecure: true
    metrics:
      enabled: false
    logs:
      enabled: false
    traces:
      enabled: true
collectors:
  alloy-logs:
    presets: [small, daemonset, filesystem-log-reader]
    includeDestinations:
      - tempo
    # D-ALLOY-IMAGE-PIN: pin the Alloy image (operator 0.10.0 would otherwise deploy its bundled v1.22.0, 0.11.0 v1.23.0);
    # same block as gitops/charts/narwhal-apps/templates/k8s-monitoring.yaml.
    image:
      tag: v1.23.0
    service:
      internalTrafficPolicy: Local
      labels:
        istio.io/use-waypoint: "none"
    # D-ALLOY-RBAC (KSV041): Secret read removed. The k8s-monitoring 4.6.4 upstream default (same 9 rules as 4.2.0)
    # (collectors/upstream/alloy-values.yaml) grants core [configmaps, secrets] get/list/watch cluster-wide
    # "for remote.kubernetes.*". This collector has no remote.kubernetes.*, remoteConfig or Secret-backed
    # destination auth (rendered and live config.alloy contain none; loki.secretfilter only redacts log
    # lines), so only configmaps stay. A Helm list replaces the whole default, hence all 9 upstream rules
    # are listed; clusterRules (nodes, /metrics) keep their chart default. Same block in
    # gitops/charts/narwhal-apps/templates/k8s-monitoring.yaml and scripts/cluster/08-2-monitoring.sh; pinned by R408.
    # Escape hatch: add "secrets" back to the configmaps rule if a remote.kubernetes.* component is added.
    rbac:
      rules:
        - apiGroups: ["", "discovery.k8s.io", "networking.k8s.io"]
          resources: ["endpoints", "endpointslices", "ingresses", "pods", "services"]
          verbs: ["get", "list", "watch"]
        - apiGroups: [""]
          resources: ["pods", "pods/log", "namespaces"]
          verbs: ["get", "list", "watch"]
        - apiGroups: ["monitoring.grafana.com"]
          resources: ["podlogs"]
          verbs: ["get", "list", "watch"]
        - apiGroups: ["monitoring.coreos.com"]
          resources: ["prometheusrules"]
          verbs: ["get", "list", "watch"]
        - apiGroups: ["monitoring.coreos.com"]
          resources: ["alertmanagerconfigs"]
          verbs: ["get", "list", "watch"]
        - apiGroups: ["monitoring.coreos.com"]
          resources: ["podmonitors", "servicemonitors", "probes", "scrapeconfigs"]
          verbs: ["get", "list", "watch"]
        - apiGroups: [""]
          resources: ["events"]
          verbs: ["get", "list", "watch"]
        - apiGroups: [""]
          resources: ["configmaps"]
          verbs: ["get", "list", "watch"]
        - apiGroups: ["apps", "extensions"]
          resources: ["replicasets"]
          verbs: ["get", "list", "watch"]
    extraConfig: |
      otelcol.receiver.otlp "otlp_traces" {
        grpc {
          endpoint = "0.0.0.0:4317"
          include_metadata = false
          max_recv_msg_size = "4MiB"
          read_buffer_size = "512KiB"
          write_buffer_size = "32KiB"
        }
        http {
          endpoint = "0.0.0.0:4318"
          include_metadata = false
          max_request_body_size = "20MiB"
        }
        debug_metrics {
          disable_high_cardinality_metrics = true
        }
        output {
          traces = [otelcol.processor.memory_limiter.otlp_traces.input]
        }
      }

      otelcol.processor.memory_limiter "otlp_traces" {
        check_interval = "1s"
        limit = "256MiB"
        spike_limit = "64MiB"
        output {
          traces = [otelcol.processor.transform.strip_client_k8s.input]
        }
      }

      otelcol.processor.transform "strip_client_k8s" {
        error_mode = "propagate"
        trace_statements {
          context = "resource"
          statements = [
            `delete_matching_keys(attributes, "^k8s[.]")`,
            `delete_key(attributes, "service.namespace")`,
          ]
        }
        output {
          traces = [otelcol.processor.k8sattributes.otlp_traces.input]
        }
      }

      otelcol.processor.k8sattributes "otlp_traces" {
        passthrough = false
        filter {
          node = sys.env("HOSTNAME")
        }
        extract {
          metadata = ["k8s.namespace.name","k8s.pod.name","k8s.deployment.name","k8s.statefulset.name","k8s.daemonset.name","k8s.job.name","k8s.node.name"]
        }
        pod_association {
          source {
            from = "connection"
          }
        }
        output {
          traces = [otelcol.processor.attributes.tempo.input]
        }
      }

      // D-357-AUDIT-INGEST (#357): ship the kube-apiserver audit log to Loki as {job="kube-apiserver-audit"}.
      // Path = apiserver --audit-log-path (scripts/cluster/02-init-cluster.sh); /var/log is the already
      // read-only hostPath of this DaemonSet (filesystem-log-reader). The file exists on control-plane
      // nodes only, so worker pods match nothing and ship nothing. Labels stay fixed and low-cardinality:
      // job + filename + node (sys.env("HOSTNAME") = the node name; the chart's own pod-log discovery uses it as
      // spec.nodeName, one value per control-plane node) + the constant
      // cluster external labels; user, verb and object are never labels. The audit policy is Metadata-only; the
      // body drops key off the TOP-LEVEL requestObject/responseObject JSON keys (stage.json + stage.drop on the
      // extracted value), so a nested key such as an impersonation user-extra named requestObject cannot hide a
      // line; a body-carrying line is dropped whole, fail closed, never partially rewritten. A non-JSON line is dropped
      // too (stage.json drop_malformed, Alloy v1.23.0), so it cannot skip the body drops. A lease line is dropped
      // (audit_lease_noise) ONLY when verb = update AND resource = leases AND the exact (namespace, username) pair is an
      // allowlisted heartbeat writer (joined source verb;resource;namespace;username, anchored RE2, every service
      // account named in full, no wildcard); kube-vip's plndr-cp-lock (kubernetes-admin) is a second stage that also pins
      // the lease name. Everything else stays recorded: create/delete/patch, humans, unknown or wildcard-matching
      // service accounts, and a known account writing in another namespace. Cost: a new controller's lease updates stay in
      // Loki until its pair is added here (and in the bootstrap copy); kube-vip's kubernetes-admin is dropped only on that
      // one lease, so an admin.conf update of plndr-cp-lock by a human is indistinguishable and is dropped too.
      // Known gaps: lines written while an alloy-logs pod is recreated are lost (positions live in an emptyDir
      // and the file source tails from the end); Loki retention for audit evidence is set (D-357-LOKI-RETENTION, R458); the
      // audit_body drop counter and file-read stall are alerted (D-357-AUDIT-ALERTS, R458). Pinned by R457.
      // Escape hatch: delete these three components to stop shipping; Loki retention bounds stored evidence.
      local.file_match "kube_apiserver_audit" {
        path_targets = [{ "__path__" = "/var/log/kubernetes/audit/audit.log", "job" = "kube-apiserver-audit" }]
        sync_period  = "30s"
      }

      loki.source.file "kube_apiserver_audit" {
        targets       = local.file_match.kube_apiserver_audit.targets
        tail_from_end = true
        forward_to    = [loki.process.kube_apiserver_audit.receiver]
      }

      loki.process "kube_apiserver_audit" {
        stage.json {
          drop_malformed = true
          expressions = {
            audit_request_object  = "requestObject",
            audit_response_object = "responseObject",
            audit_verb            = "verb",
            audit_resource        = "objectRef.resource",
            audit_ns              = "objectRef.namespace",
            audit_name            = "objectRef.name",
            audit_user            = "user.username",
          }
        }
        stage.drop {
          source              = "audit_request_object"
          expression          = ".+"
          drop_counter_reason = "audit_body"
        }
        stage.drop {
          source              = "audit_response_object"
          expression          = ".+"
          drop_counter_reason = "audit_body"
        }
        stage.drop {
          source              = "audit_verb,audit_resource,audit_ns,audit_user"
          expression          = "^update;leases;(?:kube-node-lease;system:node:[a-z0-9.-]+|kube-system;system:(?:kube-controller-manager|kube-scheduler|apiserver)|kube-system;system:serviceaccount:kube-system:(?:csi-nfs-controller-sa|cilium-operator)|kube-system;system:serviceaccount:platform-system:(?:cert-manager|cert-manager-cainjector)|platform-system;system:serviceaccount:platform-system:(?:kyverno-admission-controller|kyverno-reports-controller|kyverno-cleanup-controller|kyverno-background-controller|cnpg-cloudnative-pg|kubelet-csr-approver|apisix-ingress-controller)|monitoring;system:serviceaccount:monitoring:k8s-monitoring-alloy-operator|chaos-testing;system:serviceaccount:chaos-testing:chaos-controller-manager|istio-system;system:serviceaccount:istio-system:istiod)$"
          drop_counter_reason = "audit_lease_noise"
        }
        stage.drop {
          source              = "audit_verb,audit_resource,audit_ns,audit_name,audit_user"
          expression          = "^update;leases;kube-system;plndr-cp-lock;kubernetes-admin$"
          drop_counter_reason = "audit_lease_noise"
        }
        // D-1155-CUT (#1155): Loki discards a line over max_line_size (262144 bytes) and any caller can make one
        // (long URL, X-Forwarded-For, Audit-ID header, exec command). Only a line over 131072 bytes is rebuilt from
        // its parsed JSON with capped values and marked by the top-level key narwhalTruncated; shorter lines are
        // not touched. The apiserver writes only the fields of its Event struct, so no caller can set that key.
        // Other fields, other user.extra keys and annotations are left out and named in the mark; the complete
        // line is in audit.log on the node. Values are cut in bytes and the portal counts characters, so a cut
        // value can be under the portal's cap: the portal reads cutFields, droppedFrom and groupCounts (R457).
        // << >> stand for the Go template braces: the k8s-monitoring chart runs Helm tpl over extraConfig.
        // Escape hatch: delete stage.template and stage.output (long lines are then discarded and alerted).
        stage.template {
          source   = "audit_cut"
          template = string.replace(string.replace(`
            <<- define "cut" ->>
              <<- $v := get (index . 0) (index . 1) ->>
              <<- if kindIs "string" $v ->>
                <<- if gt (len $v) (index . 2) ->>
                  <<- /* trunc counts bytes and can leave at most three broken ones at the end. Removing no more keeps a value */ ->>
                  <<- /* of invalid bytes only (each is U+FFFD by now) from being emptied. */ ->>
                  <<- $_ := set (index . 0) (index . 1) (regexReplaceAllLiteral "\\x{FFFD}{1,3}$" (trunc (index . 2) $v) "") ->>
                  <<- $_ := set (get (index . 3) "cut") (index . 4) true ->>
                <<- end ->>
              <<- end ->>
            <<- end ->>
            <<- define "keep" ->>
              <<- range $k := keys (index . 0) ->>
                <<- if not (has $k (index $ 1)) ->>
                  <<- $_ := unset (index $ 0) $k ->>
                  <<- $_ := set (get (index $ 2) "from") (index $ 3) true ->>
                  <<- if lt (len (get (index $ 2) "keys")) 32 ->>
                    <<- $_ := set (get (index $ 2) "keys") (regexReplaceAllLiteral "\\x{FFFD}{1,3}$" (trunc 128 (print (index $ 3) ":" $k)) "") true ->>
                  <<- end ->>
                <<- end ->>
              <<- end ->>
            <<- end ->>
            <<- define "user" ->>
              <<- $u := index . 0 ->><<- $name := index . 1 ->><<- $mark := index . 2 ->>
              <<- template "keep" (list $u (list "username" "uid" "groups" "extra") $mark $name) ->>
              <<- template "cut" (list $u "username" 600 $mark (print $name ".username")) ->>
              <<- template "cut" (list $u "uid" 600 $mark (print $name ".uid")) ->>
              <<- $x := get $u "extra" ->>
              <<- if kindIs "map" $x ->>
                <<- /* D-1155-MANY: keep and drop one key at a time costs about a CPU second per line of 60000 keys, so a map */ ->>
                <<- /* of more than 64 keys is replaced by its known keys. Cost: droppedKeys does not name what was left out. */ ->>
                <<- if gt (len $x) 64 ->>
                  <<- $x = pick $x "authentication.kubernetes.io/credential-id" "authentication.kubernetes.io/pod-name" "authentication.kubernetes.io/pod-uid" "authentication.kubernetes.io/node-name" "authentication.kubernetes.io/node-uid" ->>
                  <<- $_ := set $u "extra" $x ->>
                  <<- $_ := set (get $mark "from") (print $name ".extra") true ->>
                <<- end ->>
                <<- template "keep" (list $x (list "authentication.kubernetes.io/credential-id" "authentication.kubernetes.io/pod-name" "authentication.kubernetes.io/pod-uid" "authentication.kubernetes.io/node-name" "authentication.kubernetes.io/node-uid") $mark (print $name ".extra")) ->>
                <<- range $k := keys $x ->>
                  <<- $values := get $x $k ->>
                  <<- if kindIs "slice" $values ->>
                    <<- if gt (len $values) 2 ->>
                      <<- $values = slice $values 0 2 ->>
                      <<- $_ := set (get $mark "cut") (print $name ".extra") true ->>
                    <<- end ->>
                    <<- $short := list ->>
                    <<- range $value := $values ->>
                      <<- $s := toString $value ->>
                      <<- if gt (len $s) 256 ->>
                        <<- $s = regexReplaceAllLiteral "\\x{FFFD}{1,3}$" (trunc 256 $s) "" ->>
                        <<- $_ := set (get $mark "cut") (print $name ".extra") true ->>
                      <<- end ->>
                      <<- $short = append $short $s ->>
                    <<- end ->>
                    <<- $_ := set $x $k $short ->>
                  <<- end ->>
                <<- end ->>
              <<- end ->>
              <<- $g := get $u "groups" ->>
              <<- if kindIs "slice" $g ->>
                <<- $total := len $g ->>
                <<- $changed := gt $total 65 ->>
                <<- $admins := list "system:masters" "kubeadm:cluster-admins" "oidc:cluster-admin" ->>
                <<- $admin := list ->><<- $system := list ->><<- $other := list ->>
                <<- /* the administrator groups are searched in the whole list; the loop below is bounded for CPU */ ->>
                <<- range $a := $admins ->><<- if has $a $g ->><<- $admin = append $admin $a ->><<- end ->><<- end ->>
                <<- if gt $total 2000 ->><<- $g = slice $g 0 2000 ->><<- end ->>
                <<- range $item := $g ->>
                  <<- $s := toString $item ->>
                  <<- if gt (len $s) 300 ->>
                    <<- $s = regexReplaceAllLiteral "\\x{FFFD}{1,3}$" (trunc 300 $s) "" ->>
                    <<- $changed = true ->>
                  <<- end ->>
                  <<- if not (has $s $admins) ->>
                    <<- if and (hasPrefix "system:" $s) (lt (len $system) 65) ->>
                      <<- $system = append $system $s ->>
                    <<- else if lt (len $other) 65 ->>
                      <<- $other = append $other $s ->>
                    <<- end ->>
                  <<- end ->>
                <<- end ->>
                <<- if $changed ->>
                  <<- $all := concat $admin $system $other ->>
                  <<- if gt (len $all) 65 ->><<- $all = slice $all 0 65 ->><<- end ->>
                  <<- $_ := set $u "groups" $all ->>
                  <<- $_ := set (get $mark "cut") (print $name ".groups") true ->>
                  <<- $_ := set (get $mark "counts") $name $total ->>
                <<- end ->>
              <<- end ->>
            <<- end ->>
            <<- if gt (len .Entry) 131072 ->>
              <<- $e := fromJson .Entry ->>
              <<- if hasKey $e "auditID" ->>
                <<- $mark := dict "cut" (dict) "from" (dict) "keys" (dict) "counts" (dict) ->>
                <<- template "keep" (list $e (list "kind" "apiVersion" "level" "auditID" "stage" "requestURI" "verb" "user" "impersonatedUser" "authenticationMetadata" "sourceIPs" "userAgent" "objectRef" "responseStatus" "requestReceivedTimestamp" "stageTimestamp" "annotations") $mark "event") ->>
                <<- template "cut" (list $e "auditID" 300 $mark "auditID") ->>
                <<- template "cut" (list $e "requestURI" 8192 $mark "requestURI") ->>
                <<- template "cut" (list $e "verb" 300 $mark "verb") ->>
                <<- template "cut" (list $e "userAgent" 600 $mark "userAgent") ->>
                <<- range $name := list "user" "impersonatedUser" ->>
                  <<- if kindIs "map" (get $e $name) ->><<- template "user" (list (get $e $name) $name $mark) ->><<- end ->>
                <<- end ->>
                <<- $am := get $e "authenticationMetadata" ->>
                <<- if kindIs "map" $am ->>
                  <<- template "keep" (list $am (list "impersonationConstraint") $mark "authenticationMetadata") ->>
                  <<- template "cut" (list $am "impersonationConstraint" 512 $mark "authenticationMetadata") ->>
                <<- end ->>
                <<- $ips := get $e "sourceIPs" ->>
                <<- if kindIs "slice" $ips ->>
                  <<- if gt (len $ips) 17 ->>
                    <<- $_ := set $e "sourceIPs" (append (slice $ips 0 16) (last $ips)) ->>
                    <<- $_ := set (get $mark "cut") "sourceIPs" true ->>
                  <<- end ->>
                <<- end ->>
                <<- $ref := get $e "objectRef" ->>
                <<- if kindIs "map" $ref ->>
                  <<- range $k := keys $ref ->><<- template "cut" (list $ref $k 300 $mark (print "objectRef." $k)) ->><<- end ->>
                <<- end ->>
                <<- $st := get $e "responseStatus" ->>
                <<- if kindIs "map" $st ->>
                  <<- template "keep" (list $st (list "metadata" "status" "reason" "code" "message") $mark "responseStatus") ->>
                  <<- template "cut" (list $st "status" 1024 $mark "responseStatus.status") ->>
                  <<- template "cut" (list $st "reason" 1024 $mark "responseStatus.reason") ->>
                  <<- template "cut" (list $st "message" 2048 $mark "responseStatus.message") ->>
                <<- end ->>
                <<- $ann := get $e "annotations" ->>
                <<- if kindIs "map" $ann ->>
                  <<- $known := list "authorization.k8s.io/decision" "authorization.k8s.io/reason" "authentication.kubernetes.io/issued-credential-id" ->>
                  <<- range $k := sortAlpha (keys $ann) ->>
                    <<- if and (hasPrefix "authentication.k8s.io/" $k) (lt (len $known) 7) ->><<- $known = append $known $k ->><<- end ->>
                  <<- end ->>
                  <<- if gt (len $ann) 64 ->>
                    <<- /* D-1155-MANY */ ->>
                    <<- $few := dict ->>
                    <<- range $k := $known ->><<- if hasKey $ann $k ->><<- $_ := set $few $k (get $ann $k) ->><<- end ->><<- end ->>
                    <<- $ann = $few ->>
                    <<- $_ := set $e "annotations" $ann ->>
                    <<- $_ := set (get $mark "from") "annotations" true ->>
                  <<- end ->>
                  <<- template "keep" (list $ann $known $mark "annotations") ->>
                  <<- template "cut" (list $ann "authorization.k8s.io/decision" 1100 $mark "annotations.authorization.k8s.io/decision") ->>
                  <<- template "cut" (list $ann "authorization.k8s.io/reason" 1100 $mark "annotations.authorization.k8s.io/reason") ->>
                  <<- template "cut" (list $ann "authentication.kubernetes.io/issued-credential-id" 512 $mark "annotations") ->>
                  <<- range $k := keys $ann ->>
                    <<- if hasPrefix "authentication.k8s.io/" $k ->><<- template "cut" (list $ann $k 512 $mark "annotations") ->><<- end ->>
                  <<- end ->>
                <<- end ->>
                <<- /* hard bound: 6-byte escapes in every group name could still pass Loki's 262144 */ ->>
                <<- if gt (len (toRawJson $e)) 190000 ->>
                  <<- range $name := list "user" "impersonatedUser" ->>
                    <<- $u := get $e $name ->>
                    <<- if kindIs "map" $u ->>
                      <<- $g := get $u "groups" ->>
                      <<- if kindIs "slice" $g ->>
                        <<- if gt (len $g) 8 ->>
                          <<- if not (hasKey (get $mark "counts") $name) ->><<- $_ := set (get $mark "counts") $name (len $g) ->><<- end ->>
                          <<- $_ := set $u "groups" (slice $g 0 8) ->>
                          <<- $_ := set (get $mark "cut") (print $name ".groups") true ->>
                        <<- end ->>
                      <<- end ->>
                    <<- end ->>
                  <<- end ->>
                <<- end ->>
                <<- /* The apiserver writes only the fields of its Event struct, which has no narwhalTruncated, so a line */ ->>
                <<- /* that is not rebuilt cannot carry this key, and a rebuilt one has it replaced here. */ ->>
                <<- $_ := set $e "narwhalTruncated" (dict "originalBytes" (len .Entry) "cutFields" (sortAlpha (keys (get $mark "cut"))) "droppedFrom" (sortAlpha (keys (get $mark "from"))) "droppedKeys" (sortAlpha (keys (get $mark "keys"))) "groupCounts" (get $mark "counts")) ->>
                <<- toRawJson $e ->>
              <<- end ->>
            <<- end ->>
          `, "<<", "\u007b\u007b"), ">>", "\u007d\u007d")
        }
        stage.output {
          source = "audit_cut"
        }
        stage.static_labels {
          values = { node = sys.env("HOSTNAME") }
        }
        // D-1152-TENANTS (#1152): the audit log goes to its own Loki tenant, which no Grafana data source asks for.
        // Without this stage it would land in the platform tenant and be readable in Grafana. Pinned by R516.
        stage.tenant {
          value = "audit"
        }
        forward_to = [loki.write.loki.receiver]
      }
    alloy:
      extraPorts:
        - name: otlp-grpc
          port: 4317
          targetPort: 4317
          protocol: TCP
          appProtocol: grpc
        - name: otlp-http
          port: 4318
          targetPort: 4318
          protocol: TCP
          appProtocol: http
      mounts:
        extra:
          - name: tmp
            mountPath: /tmp
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
          # D-alloy-caps (KSV022): keep the key present and empty (see k8s-monitoring.yaml).
          add: []
        seccompProfile:
          type: RuntimeDefault
      configReloader:
        resources:
          requests:
            cpu: 10m
            memory: 32Mi
          limits:
            cpu: 100m
            memory: 64Mi
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          runAsNonRoot: true
          runAsUser: 65534
          capabilities:
            drop:
              - ALL
          seccompProfile:
            type: RuntimeDefault
    controller:
      volumes:
        extra:
          - name: tmp
            emptyDir: {}
    configReloader:
      resources:
        requests:
          cpu: 10m
          memory: 32Mi
        limits:
          cpu: 100m
          memory: 64Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
        runAsUser: 65534
        capabilities:
          drop:
            - ALL
        seccompProfile:
          type: RuntimeDefault
podLogsViaLoki:
  enabled: true
  collector: alloy-logs
  destinations: []
applicationObservability:
  enabled: false
alloy-operator:
  podSecurityContext:
    runAsNonRoot: true
    runAsUser: 4242
    runAsGroup: 4242
    fsGroup: 4242
    seccompProfile:
      type: RuntimeDefault
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop:
        - ALL
    seccompProfile:
      type: RuntimeDefault
  resources:
    requests:
      cpu: 25m
      memory: 64Mi
    limits:
      cpu: 200m
      memory: 256Mi
extraObjects:
  # D-357-AUDIT-ALERTS: Prometheus did not scrape alloy-logs, so the audit pipeline counters
  # (loki_process_dropped_lines_total, loki_source_file_read_lines_total) were invisible.
  # alloy-logs-ingress-policy already allows Prometheus -> :12345 (+ HBONE 15008). Same object in
  # gitops/charts/narwhal-apps/templates/k8s-monitoring.yaml and scripts/cluster/08-2-monitoring.sh;
  # pinned by R458. metricRelabelings keep only the two audit-component series (the per-file pod-log
  # series would add hundreds of per-path series for no alert). Cost: a 30s scrape of one pod per node.
  # Escape hatch: remove this object (the audit-evidence alerts then report absent).
  - apiVersion: monitoring.coreos.com/v1
    kind: PodMonitor
    metadata:
      name: alloy-logs
      namespace: monitoring
      labels:
        release: prometheus-stack
    spec:
      selector:
        matchLabels:
          app.kubernetes.io/name: alloy-logs
          app.kubernetes.io/instance: k8s-monitoring-alloy-logs
      namespaceSelector:
        matchNames:
          - monitoring
      podMetricsEndpoints:
        - port: http-metrics
          path: /metrics
          interval: 30s
          metricRelabelings:
            - action: keep
              sourceLabels: [__name__, component_id]
              regex: "loki_source_file_read_lines_total;loki\\.source\\.file\\.kube_apiserver_audit|loki_process_dropped_lines_total;loki\\.process\\.kube_apiserver_audit|loki_write_dropped_entries_total;loki\\.write\\.loki"
  # D-1155-DISCARD-ALERT: see gitops/charts/narwhal-apps/templates/k8s-monitoring.yaml; pinned by R458.
  - apiVersion: monitoring.coreos.com/v1
    kind: PodMonitor
    metadata:
      name: loki
      namespace: monitoring
      labels:
        release: prometheus-stack
    spec:
      selector:
        matchLabels:
          app.kubernetes.io/name: loki
          app.kubernetes.io/instance: loki
          app.kubernetes.io/component: single-binary
      namespaceSelector:
        matchNames:
          - monitoring
      podMetricsEndpoints:
        - port: http-metrics
          path: /metrics
          interval: 30s
          metricRelabelings:
            - action: keep
              sourceLabels: [__name__]
              regex: loki_discarded_samples_total
K8SMONVALUES

# D-ALLOY-OTLP-INGRESS (#735): enforce alloy-logs-ingress-policy before k8s-monitoring
# opens OTLP receivers (4317/4318), closing the fresh-install window before 14-gitops-bootstrap.sh.
if [ ! -f "/home/vagrant/configs/gitops/resources/alloy-logs-ingress-policy.yaml" ]; then
  echo "ERROR: alloy-logs-ingress-policy.yaml is missing from the staged configs." >&2
  exit 1
fi
echo "Applying Alloy OTLP ingress NetworkPolicy..."
kubectl apply -f /home/vagrant/configs/gitops/resources/alloy-logs-ingress-policy.yaml

K8S_MONITORING_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install k8s-monitoring "$(chart k8s-monitoring)" \
    --force-conflicts \
    --namespace monitoring \
    --version 4.6.4 \
    -f /tmp/k8s-monitoring-values.yaml; then
    K8S_MONITORING_OK=true; break
  fi
  echo "k8s-monitoring install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${K8S_MONITORING_OK}" != true ]; then
  echo "ERROR: k8s-monitoring install failed after 5 attempts." >&2
  exit 1
fi

rm /tmp/k8s-monitoring-values.yaml
echo "Grafana Alloy (k8s-monitoring) installed"

#=========================================
# Tempo (Distributed Tracing)
#=========================================
echo "=== Installing Tempo ==="
TEMPO_OK=false
for attempt in 1 2 3 4 5; do
  # D-vparquet2 (lifted): Tempo 2.10+ cannot read vParquet2 blocks and 3.x has no migration; this
  # bootstrap installs onto an empty `local` backend, so there is nothing to audit here. An existing
  # cluster's S3 bucket is audited by scripts/verify/tempo-block-version-audit.py before the GitOps pin
  # moves (docs/runbooks/tempo-3-upgrade.md). tag mirrors gitops/charts/narwhal-apps/templates/tempo.yaml.
  if helm upgrade --install tempo "$(chart tempo)" \
    --force-conflicts \
    --namespace monitoring \
    --version 3.2.2 \
    --set tempo.tag=3.1.2 \
    --set tempo.receivers.otlp.protocols.http=null \
    --set 'service.labels.istio\.io/use-waypoint=none' \
    --set tempo.storage.trace.backend=local \
    --set persistence.enabled=true \
    --set persistence.storageClassName=nfs-csi \
    --set persistence.size=10Gi \
    --set tempo.securityContext.allowPrivilegeEscalation=false \
    --set tempo.securityContext.readOnlyRootFilesystem=true \
    --set 'tempo.securityContext.capabilities.drop[0]=ALL' \
    --set securityContext.seccompProfile.type=RuntimeDefault \
    --set extraVolumes[0].name=tmp \
    --set-json 'extraVolumes[0].emptyDir={}' \
    --set tempo.extraVolumeMounts[0].name=tmp \
    --set tempo.extraVolumeMounts[0].mountPath=/tmp; then
    TEMPO_OK=true; break
  fi
  echo "Tempo install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${TEMPO_OK}" != true ]; then
  echo "ERROR: Tempo install failed after 5 attempts." >&2
  exit 1
fi

echo "Tempo installed"

# D-GRAFANA-DATASOURCES-OWNER / D-GRAFANA-TEMPO-DS: apply the single-source Grafana
# extra datasources ConfigMap (Loki uid=loki :3100, Tempo uid=tempo :3200) during
# Phase 2 bootstrap so Grafana has both datasources before 14-gitops-bootstrap.sh;
# ArgoCD Application grafana-datasources (ServerSideApply=true) takes over afterward.
if [ ! -f "/home/vagrant/configs/gitops/resources/grafana-datasources.yaml" ]; then
  echo "ERROR: grafana-datasources.yaml is missing from the staged configs." >&2
  exit 1
fi
echo "Applying Grafana extra datasources ConfigMap (Loki, Tempo)..."
kubectl apply -f /home/vagrant/configs/gitops/resources/grafana-datasources.yaml

echo "=== Monitoring Apps Installation Complete ==="
