# 클러스터 PKI 인증서 만료 대응 (#107)

`prometheus-alerts.yaml`의 `certificates`(cert-manager)와 `control-plane-certs`(kubelet, API server 클라이언트 인증서) 그룹이 가리키는 런북이다. 알림 이름과 단계는 R472가 고정한다.

## 알림과 단계

| 단계 | cert-manager 인증서 | 컨트롤 플레인 인증서 | 심각도 |
| --- | --- | --- | --- |
| 30일 | `CertificateExpiry30d` | `ControlPlaneCertExpiry30d` | info |
| 14일 | `CertificateExpiry14d` | `ControlPlaneCertExpiry14d` | warning |
| 7일 | `CertificateExpiry7d` | kube-prometheus-stack `KubeletClientCertificateExpiration`, `KubeletServerCertificateExpiration`, `KubeClientCertificateExpiration` | warning |
| 1일 | `CertificateExpiry1d` | 위 세 알림의 critical | critical |

한 인증서는 현재 단계 한 개만 발화한다(`>=`와 `<`로 범위가 나뉜다). 만료 후에는 1일 단계에 남는다.

Narwhal cert-manager leaf 인증서는 `duration: 8760h`, `renewBefore: 720h`이다(측정: `narwhal-wildcard-tls`, `openbao-tls`, `apisix-etcd-tls`, `apisix-etcd-client-tls`, `narwhal-portal-valkey-tls`). 정상 leaf는 남은 시간이 30일 아래로 내려가지 않으므로 **30일 단계는 일상 알림이 아니라 갱신 실패 신호**다. 루트 CA `narwhal-root-ca`(`isCA: true`)만 `duration: 87600h`, `renewBefore: 8760h`이므로 이 인증서에 30일 단계가 뜨면 갱신이 오래전에 실패한 것이다(아래 CA 제외 참고). kubelet 인증서도 수명의 70~90%에서 자동 갱신되므로 같다.

## cert-manager 인증서 만료 대응

대상: `CertificateExpiry30d/14d/7d/1d`, `CertificateNotReady`. 모두 읽기 전용 확인부터 한다.

```bash
# 어떤 인증서인지, 언제 만료되는지, 마지막 갱신 시도가 무엇이었는지
kubectl get certificate -A
kubectl -n <namespace> describe certificate <name>
kubectl -n <namespace> get certificaterequest,order,challenge 2>/dev/null
# 컨트롤러 로그에서 발급 실패 원인 확인
kubectl -n platform-system logs deploy/cert-manager --since=1h | grep -i -E "<name>|error"
```

**CA 인증서는 이 절차에서 제외한다.** `isCA: true`인 인증서(예: `narwhal-root-ca`)에 `cmctl renew`나 `kubectl delete secret`을 실행하면 CA 키가 교체되어 그 CA가 서명한 모든 leaf의 신뢰가 깨진다(`rotationPolicy` 미설정이면 갱신 때 키가 새로 만들어진다). CA 교체는 old/new CA 신뢰 중첩이 필요한 별도 계획 절차이며 #107의 다음 슬라이스다([`apisix-etcd-tls.md`](./apisix-etcd-tls.md)의 Root CA rotation 참고). 먼저 알림 대상이 CA인지 확인한다.

```bash
kubectl get certificate -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,DUR:.spec.duration,RB:.spec.renewBefore,CA:.spec.isCA
```

`CA`가 `true`인 행은 아래 7일/1일 재발급 절차를 적용하지 말고 소유자에게 에스컬레이션한다.

`cmctl`이 설치돼 있으면 `cmctl status certificate <name> -n <namespace>`가 같은 정보를 한 번에 보여준다(설치돼 있지 않아도 위 `kubectl` 명령으로 충분하다).

| 단계 | 대응 |
| --- | --- |
| 30일 (info) | 갱신이 실패하고 있다. `describe certificate`의 Issuing/Ready 조건과 CertificateRequest 오류를 읽고 원인(Issuer 미준비, CA Secret 부재, webhook 장애)을 고친다. 다음 근무일 안에 확인한다. |
| 14일 (warning) | 원인이 아직 남아 있다. 같은 순서로 확인하고 Issuer/ClusterIssuer가 Ready인지 본다(`kubectl get clusterissuer,issuer -A`). |
| 7일 (warning) | 만료 전 수동 재발급이 필요하다(CA 제외). 원인을 고친 뒤 `cmctl renew <name> -n <namespace>`를 실행한다. `cmctl`이 없으면 소유자 승인 후 `kubectl -n <namespace> delete secret <secretName>`으로 cert-manager가 Secret을 다시 발급하게 하고(소비자가 잠시 Secret을 잃으므로 영향 범위를 먼저 본다), 소비자가 새 Secret을 다시 읽는지 확인한다. |
| 1일 (critical) | 즉시 같은 절차로(CA 제외) 재발급하고, 만료된 인증서를 쓰는 소비자(APISIX, OpenBao, portal valkey 등)의 TLS 연결을 확인한다. OpenBao는 재시작이 아니라 listener reload가 필요하다: [`openbao-tls.md`](./openbao-tls.md). |

`CertificateNotReady`는 15분 이상 Ready=False일 때 발화하며 위 읽기 전용 확인과 같은 절차다.

## 컨트롤 플레인 인증서 만료 대응

대상: `ControlPlaneCertExpiry30d/14d`와 kube-prometheus-stack의 7일/1일 알림. 알림의 `source` 라벨이 `kubelet-client`, `kubelet-server` 중 어느 것인지 먼저 본다.

```bash
# 읽기 전용: master 노드에서 모든 kubeadm 인증서와 CA의 만료 확인
sudo kubeadm certs check-expiration
# 노드 kubelet 인증서(자동 갱신 대상)가 갱신되고 있는지
kubectl get csr --sort-by=.metadata.creationTimestamp | tail
```

`kubeadm certs check-expiration`은 API server 서빙 인증서, etcd, front-proxy, `admin.conf`, `controller-manager.conf`, `scheduler.conf`를 모두 보여준다. **30일/14일 알림은 그중 kubelet 클라이언트/서버 인증서만 본다**(7일/1일은 kube-prometheus-stack이 API server에 제시된 클라이언트 인증서도 본다). API server 서빙 인증서, etcd, front-proxy, CA, 미사용 `admin.conf`는 메트릭이 없어 알림이 없다(알려진 공백, #107 후속 후보). `apiserver_client_certificate_expiration_seconds` 히스토그램은 버킷이 7일/30일/90일 단위라 30일/14일 조기 알림에는 쓰지 않았다(D-107-CP-GAP). 기본 kubeadm 인증서는 1년이므로 정기적으로 위 명령을 실행해 기록한다.

| 단계 | 대응 |
| --- | --- |
| 30일/14일 | `check-expiration`으로 어떤 인증서인지 확인한다. kubelet이면 `kubectl get csr`에 Pending이 쌓였는지(승인 필요)와 kubelet 로그의 `certificate_manager` 오류를 본다. |
| 7일/1일 | kubeadm 관리 인증서는 `sudo kubeadm certs renew all`(또는 개별 이름)로 갱신한다. 이는 변경 작업이므로 소유자 승인 후 **control-plane 노드 한 대씩** 실행한다. multi-master에서는 한 노드의 static pod가 다시 Ready가 되고 etcd 멤버가 healthy(정족수 유지)인 것을 확인한 뒤 다음 노드로 넘어간다. 아래 재시작 절차를 따른다. |

static pod 재시작(kubeadm 문서 [Certificate Management with kubeadm](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-certs/)는 갱신 후 control plane Pod 재시작을 요구한다): kubelet은 매니페스트를 감시하므로 파일을 잠시 치웠다가 되돌리면 Pod가 다시 만들어진다. 한 번에 한 컴포넌트씩 한다.

```bash
for c in etcd kube-apiserver kube-controller-manager kube-scheduler; do
  sudo mv /etc/kubernetes/manifests/$c.yaml /etc/kubernetes/$c.yaml.bak
  sleep 30   # kubelet이 Pod를 내릴 때까지
  sudo mv /etc/kubernetes/$c.yaml.bak /etc/kubernetes/manifests/$c.yaml
  sleep 60   # 다시 Ready가 될 때까지 기다린 뒤 확인하고 다음으로 넘어간다
  kubectl -n kube-system get pod -l component=$c --field-selector spec.nodeName=$(hostname)
done
# 갱신된 admin.conf를 사용자 kubeconfig에 반영한다
sudo cp /etc/kubernetes/admin.conf ~/.kube/config && sudo chown "$(id -u):$(id -g)" ~/.kube/config
```

apiserver가 내려가 있는 동안 `kubectl`이 실패할 수 있으므로 위 확인은 재시도한다. 단일 master(Narwhal local single 토폴로지)는 control plane이 잠시 중단되므로 작업 시간을 정해 둔다.

갱신 직후 **반드시** 재하드닝한다: `sudo /usr/local/sbin/narwhal-harden-node-files.sh`(일일 타이머를 기다리지 않는다). 근거와 노드 파일 권한은 [`../common/compliance-hardening.md`](../common/compliance-hardening.md)의 re-hardening 단계에 있다. `admin.conf`를 갱신했다면 `~/.kube/config` 사본도 새 값으로 바꾼다.

CA 교체는 이 런북 범위 밖이다(old/new CA 신뢰 중첩 절차가 필요하며 #107의 다음 슬라이스).

## 인증서 메트릭 수집 중단 대응

대상: `CertManagerMetricsAbsent`. 이 알림이 떠 있는 동안 cert-manager 만료 알림은 발화할 수 없다.

```bash
# ServiceMonitor가 있는지, Prometheus target이 UP인지
kubectl -n platform-system get servicemonitor | grep cert-manager
kubectl -n monitoring get --raw "/api/v1/namespaces/monitoring/services/prometheus-stack-kube-prom-prometheus:9090/proxy/api/v1/query?query=up%7Bjob%3D~%22cert-manager%7Ccainjector%7Cwebhook%22%2Cnamespace%3D%22platform-system%22%7D"
```

`jobLabel`이 `app.kubernetes.io/name`이라 job은 서비스 라벨 값 `cert-manager`(controller), `cainjector`, `webhook` 세 개다(`up{job=~"cert-manager|cainjector|webhook"}`; 컨트롤러만 보려면 `.*cert-manager.*`로 충분하지만 나머지 둘은 빠진다). 인증서 시계열에는 job/instance 라벨이 없고 ServiceMonitor는 `honorLabels: true`이므로 `namespace` 라벨이 인증서의 실제 네임스페이스다(false이면 `platform-system`으로 덮이고 원래 값은 `exported_namespace`로 간다).

ServiceMonitor가 없으면 `gitops/charts/narwhal-apps/templates/cert-manager.yaml`의 `prometheus.servicemonitor.enabled: true`와 `labels.release: prometheus-stack`이 sync됐는지 ArgoCD에서 확인한다(D-107-SCRAPE). 라벨이 `release=prometheus-stack`이 아니면 Prometheus가 ServiceMonitor를 고르지 않는다.
