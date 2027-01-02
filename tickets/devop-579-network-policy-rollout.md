# DEVOP-579 — NetworkPolicy egress rollout plan

**Status:** plan only. Execution is staged across 3 engineer-weeks. Do NOT deploy any NetworkPolicies based on this plan without the rollout owner signing off on the scope of each phase.

## Goal

Add `default-deny-egress` NetworkPolicies to every Kubernetes namespace across our 13 clusters, then layer explicit egress allowlists per workload. Closes the "compromised pod can call out to attacker-controlled C2" Shai-Hulud propagation path.

## Why this is hard (the 3-engineer-week estimate)

NetworkPolicies are stateful (return traffic for an allowed connection is implicitly permitted via connection tracking) and additive — meaning a `default-deny` policy will silently break every workload that has a legitimate outbound dependency that isn't yet enumerated. Production-impacting blast radius if rushed. The bulk of the work is **discovery**, not deployment.

## Phase 0 — Pre-flight (week 1, days 1–2)

- [ ] Confirm CNI on every cluster supports NetworkPolicy (Calico with Felix as the enforcer — yes; Cilium — yes, native; Antrea — yes; flannel without the `--network-policy` flag — no).
- [ ] For any cluster still on flannel-without-NetworkPolicy, plan a CNI migration to Calico or Cilium before proceeding. NetworkPolicy enforcement is unavailable otherwise; this rollout cannot land on those clusters until the CNI migration is done.
- [ ] Enable flow logs on staging first to validate the collection pipeline, then enable them on every target cluster before authoring that cluster's allowlists. Each cluster needs a 7-day baseline of its own traffic before any allowlist is authored or enforced on that cluster (staging telemetry validates tooling, not production dependencies). Note: these are L3/L4 logs — they give source/destination IP, port, and protocol only, **not** FQDNs. CNI-specific enablement:
  - Cilium: `cilium hubble enable` (and ensure flow retention covers 7 days; `hubble-relay` persists in-memory by default, so for the baseline window export to a sink the team can query later — Loki, S3, or BigQuery).
  - Calico OSS: verify the installed Calico version's `FelixConfiguration` schema before patching (for example `spec.flowLogsFileEnabled: true` and `flowLogsFileIncludeLabels: true` where supported). Felix writes per-node JSON flow logs under `/var/log/calico/flowlogs/`; ship those to the same sink as above. OSS file-based flow logs cover allow/deny actions only — for richer flow context, Calico Enterprise / Calico Cloud is required, otherwise prefer Cilium for baseline capture.
  - Antrea: enable the `FlowExporter` feature gate on the agent and run `flow-aggregator` to export to the sink.
- [ ] Inventory `hostNetwork: true` pods across all 13 clusters by iterating every cluster context with `set -euo pipefail` (fail closed if any context is unreachable or unauthorized) and recording the cluster name with each pod:
  ```bash
  set -euo pipefail
  contexts="$(kubectl config get-contexts -o name)"
  [ -n "$contexts" ] || { echo "no kubectl contexts found" >&2; exit 1; }
  while IFS= read -r ctx; do
    [ -n "$ctx" ] || continue
    pods_json="$(kubectl --context "$ctx" get pods -A -o json)"
    printf '%s\n' "$pods_json" \
      | jq -r --arg ctx "$ctx" '.items[] | select(.spec.hostNetwork == true) | "\($ctx)\t\(.metadata.namespace)/\(.metadata.name)"'
  done <<< "$contexts"
  ```
  NetworkPolicy does not select host-network pods, so they keep unrestricted egress, including to cloud metadata. Migrate them to normal pod networking where possible; for the remainder, apply host-level egress controls (iptables/eBPF) or record each one as accepted residual risk with a compensating control. Carry the per-cluster inventory into Phase 1.
- [ ] Record DNS tunneling as a residual risk. `egress-baseline-allow` permits 53/udp+tcp to kube-dns, so a compromised pod can encode data in queries for an attacker-controlled domain. The resolver sees only the cluster DNS service, so the suspect-destination review cannot catch this from destination IPs alone. Before enforcing beyond staging, either enable Cilium DNS-proxy inspection of query patterns or CoreDNS query-rate/response-size anomaly detection, or explicitly defer detection to DEVOP-570 (Falco) with the gap stated in the goal. The baseline DNS allow does not by itself close the C2 path.
- [ ] Enable DNS message capture on each cluster during its 7-day baseline window so Phase 1 can map destination IPs back to FQDNs. The capture mechanism must include the DNS *response* (specifically the A / AAAA answer-section IPs), not just the query — without those resolved IPs there is nothing to join the flow-log `dstIP` against. Concretely:
  - CoreDNS: enable the `dnstap` plugin with the `full` flag (e.g., `dnstap /var/run/dnstap.sock full` or `dnstap tcp://<collector>:6000 full`) and run a dnstap collector (such as `golang-dnstap` or `dnstap-receiver`) that decodes the wire-format messages and ships `(timestamp, client_pod_ip, query_name, response_ips[])` records to the same sink as the flow logs. The query-only `log` plugin is insufficient — it emits client IP, query name, and response code but not the answer-section IPs, so the `dstIP` join cannot be made from `log` output alone. The DNS messages are then joined to the flow logs on `(srcPodIP == client_pod_ip, dstIP ∈ response_ips, timestamp ± window)`.
  - On Cilium clusters where we plan to author DNS-aware policies anyway, enable Cilium L7 DNS visibility (`hubble observe --type=dns` works once the DNS proxy is in path) — Hubble records per-pod resolved FQDNs *and* the answer IPs together, which removes the cross-source join entirely.
  - Confirm dnstap / Hubble retention covers the full 7-day baseline window before Phase 1 starts.

## Phase 1 — Discovery (week 1, days 3–5; week 2, days 1–2)

For each cluster, and for each namespace in that cluster (including every production namespace across the fleet), in priority order (highest-value first):
1. `allora-chain-validators`
2. `allora-chain-rpc`
3. `harbor`
4. `flux-system`
5. ingress-nginx / traefik
6. cert-manager
7. application namespaces (`robonet`, `eliza-allora`, etc.)
8. system namespaces last (`kube-system`, `gke-system`)

For each `<cluster>/<namespace>` (gate: a full 7-day flow + DNS baseline must exist for that cluster before authoring or rolling out its allowlists):
- [ ] Capture 7 days of egress flow logs from that cluster's baseline.
- [ ] Enumerate destination CIDRs and ports directly from the flow logs (these are the only fields L3/L4 actually carries).
- [ ] Resolve those destinations to FQDNs by joining the flow logs against the CoreDNS dnstap stream (or Cilium L7 DNS events) enabled in Phase 0, on `(srcPodIP == DNS client IP, dstIP ∈ DNS response answer IPs, timestamp ± window)`. Destinations that have no matching DNS lookup (e.g., hard-coded IP literals, `169.254.169.254`, raw cloud-metadata IPs) get carried through as IP-only entries and are scrutinized in the suspect-destination step below.
- [ ] Group by category: `internal` (explicit source/destination pod pairs within or across Allora namespaces), `infra` (DNS, GKE/cloud control endpoints, explicit metadata exceptions), `vendor-saas` (Datadog, Slack, etc.), `runtime-package-downloads` (in-pod npm/pypi/cargo fetches — these route through Harbor proxy-cache after DEVOP-589; node-level kubelet/containerd image pulls are outside pod NetworkPolicy and tracked separately under node egress controls), `customer-traffic` (per-namespace).
- [ ] **Explicitly flag suspect egress destinations** for incident review before they get added to any allowlist. Treat the following as suspect by default:
  - Generic webhook receivers (`*.webhook.site`, `discord.com/api/webhooks/*`, `hooks.slack.com/services/*` that aren't ours, `*.pipedream.net`, `*.requestbin.com`, etc.).
  - Pastebin-family services (`pastebin.com`, `paste.ee`, `hastebin.com`, `gist.githubusercontent.com` raw fetches from non-org accounts, `transfer.sh`, `0x0.st`).
  - Tunnel / reverse-proxy services (`*.ngrok.io`, `*.ngrok-free.app`, `*.loca.lt`, `*.trycloudflare.com`, `*.serveo.net`).
  - Cloud-instance metadata endpoints from inside a pod (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`) — block outright by default. IRSA and GKE Workload Identity are credential controls, not NetworkPolicy selectors: when a workload genuinely needs GKE Workload Identity (GKE Metadata Server at `169.254.169.254:988` / `:80`) or AWS IRSA (STS endpoint), author a narrow policy selecting only the explicitly labeled pods/namespaces to that exact provider endpoint and port, while enforcing IAM/Workload Identity bindings separately.
  - Anything resolving to a residential/dynamic-DNS provider (`*.duckdns.org`, `*.no-ip.com`, `*.dyndns.org`).
  Each flagged destination needs an incident-response review: confirm a legitimate owner, document the use case, and either allowlist via a supported enforcement mechanism (see Phase 2 — standard `NetworkPolicy` cannot match FQDNs directly) or open a remediation ticket. Do NOT roll suspect destinations into the allowlist by default just because they appear in the 7-day baseline.
- [ ] Document in this repo as `network-policies/discovery/<cluster>/<namespace>.md` for future audit, including the suspect-destination review notes.

## Phase 2 — Allowlist authoring (week 2, days 3–5)

### NetworkPolicy naming and labeling convention (pinned — runbook depends on it)

Every policy this rollout creates uses these exact `metadata.name` patterns and ownership labels (`app.kubernetes.io/part-of: devop-579-netpol` and `netpol.allora.network/direction: egress|ingress`) in the namespace it targets. Because a Kubernetes `NetworkPolicy` has one `spec.podSelector` per object, per-workload allowlists are separate uniquely named objects (`egress-allow-<workload>`, `ingress-allow-<workload>`), never one shared policy with a namespace-wide selector. The rollback runbook (Phase 3) and Kyverno policies (Phase 4) depend on these names, labels, and policy specs.

| Direction | File name | `metadata.name` | Purpose |
|---|---|---|---|
| Egress | `default-deny-egress.yaml` | `default-deny-egress` | Deny all egress (`podSelector: {}`, `policyTypes: [Egress]`, no `egress` rules) except the baseline allows in `egress-baseline-allow.yaml` and per-workload allows. |
| Egress | `egress-baseline-allow.yaml` | `egress-baseline-allow` | Cluster-wide always-on allows: DNS to kube-dns / CoreDNS (53/udp, 53/tcp) scoped to the `kube-system` DNS pods. Pods inherit node clock sync, so NTP (123/udp) is omitted from baseline allows. |
| Egress | `egress-allowlist.yaml` | `egress-allow-<workload>` (one object per workload or identical-egress group) | Per-workload egress allows derived from Phase 1. Each `NetworkPolicy` (or `CiliumNetworkPolicy`) object has its own specific `spec.podSelector` / `endpointSelector` and the rollout ownership + direction labels (never a namespace-wide `podSelector: {}` blanket allow). |
| Ingress | `default-deny-ingress.yaml` | `default-deny-ingress` | Deny all ingress (`podSelector: {}`, `policyTypes: [Ingress]`, no `ingress` rules) except the per-workload allows in `ingress-allowlist.yaml`. |
| Ingress | `ingress-allowlist.yaml` | `ingress-allow-<workload>` (one object per workload or identical-ingress group) | Per-workload ingress allows (ingress controller, documented same-namespace peers, explicit upstreams), each with its own specific `spec.podSelector` and rollout ownership + direction labels. |

Per namespace, write the egress files (`default-deny-egress.yaml` plus `egress-allowlist.yaml` containing one uniquely named policy object per workload) under `network-policies/<cluster>/<namespace>/`. The baseline-allow policy is generated from a single template applied to every namespace; do not hand-author it per-namespace. Any cluster-scoped CNI policy created by this rollout (if used) must carry the same `app.kubernetes.io/part-of: devop-579-netpol` and `netpol.allora.network/direction` labels.

### Patterns derived from Phase 1

- DNS to kube-dns / CoreDNS (53/udp, 53/tcp, restricted to `kube-system` DNS pods): lives in `egress-baseline-allow`, never in per-workload allowlists.
- NTP (123/udp): omitted by default because pods inherit the host node's clock. If a workload demonstrably runs its own NTP client, add a workload-scoped allow rule with explicit `to` CIDRs for approved node or cloud NTP endpoints only — never an unrestricted `0.0.0.0/0` UDP/123 allow.
- Cluster-internal pod-to-pod within same namespace: deny by default; allow only the documented `(source pod selector, destination pod selector, port/protocol)` tuples verified in Phase 1 (prevents lateral movement from a compromised pod to same-namespace databases or admin services).
- Outbound to other Allora namespaces: explicit per-namespace and per-workload allow tuples (no blanket).
- Outbound to public internet and FQDNs: standard Kubernetes `networking.k8s.io/v1` `NetworkPolicy` supports L3/L4 selectors and CIDRs only — it **cannot** express FQDN rules. Before converting Phase 1 FQDN entries into allowlists, pick and standardize one enforcement path per cluster:
  1. **Cilium clusters:** `CiliumNetworkPolicy` (`cilium.io/v2`) `toFQDNs` backed by the Cilium DNS proxy, pinned to the cluster's supported Cilium version and owned by the platform team.
  2. **Non-Cilium clusters (Calico OSS / Antrea):** route outbound internet egress through a designated L7 egress proxy (preferred) or maintain continuously refreshed CIDR lists with automated drift checks; do not commit static hand-copied cloud/SaaS IP lists as permanent FQDN substitutes.

## Phase 3 — Staged rollout (week 3+)

DEVOP-579 specifies **48-hour soak windows** between rollout stages
(not 24h) so a full business-day cycle plus a quieter overnight cycle
both elapse before the next stage advances. This catches workloads
whose egress only fires on cron/batch schedules. The ~3 engineer-week
effort covers Phases 0–2 plus the initial staging and first production
cohorts; remaining production namespaces across all 13 clusters continue
soaking sequentially at one namespace per 48-hour cohort.

- [ ] Stage 1 (Days 1–2): apply policies to **1 staging namespace** in **1 staging cluster**. Soak 48h.
- [ ] Stage 2 (Days 3–4): apply to remaining staging namespaces in that cluster (1 namespace per 48h cohort where shared dependencies exist, or grouped only after owner sign-off). Soak 48h.
- [ ] Stage 3 (Days 5–6): apply to **1 production namespace** (lowest-risk: docs site) after that cluster's 7-day baseline completes. Soak 48h.
- [ ] Stage 4 (Days 7+): roll forward through remaining production namespaces across all 13 clusters in priority-inverse order (lowest-blast-radius first), keeping a 48h soak between each cohort — one cohort is one namespace.

A stage may only advance if the prior soak completed with zero
NetworkPolicy-attributable incidents. If anything broke, hold the
window open until the root cause is fixed (or the policy is amended)
and restart the 48-hour clock for that stage.

**Rollback procedure** (must be documented before Day 1):

Before listing the commands, the on-call must understand the Kubernetes NetworkPolicy isolation rule that governs which rollback actually works: as soon as **any** NetworkPolicy with `policyTypes` including a given direction (Egress or Ingress) selects a pod, that pod becomes isolated for that direction, and the **union** of explicit allow rules across **all** selecting policies forms the entire allow set. Deleting only the `default-deny-egress` policy therefore does **not** fully restore egress for a pod that is also selected by `egress-allowlist` or `egress-baseline-allow` — the pod stays isolated and remains constrained to whatever those remaining policies happen to allow. On Cilium clusters where `CiliumNetworkPolicy` is also deployed, both standard `NetworkPolicy` and `CiliumNetworkPolicy` objects isolate selected pods and must be accounted for in rollback.

There are two emergency-rollback shapes; pick the one that matches the failure mode.

- **Workload missing a legitimate allow rule (most common — the allowlist authoring missed something):** apply an explicit allow-all override scoped to the affected namespace. This is additive, leaves the deny / allowlist / baseline policies in place for audit, and works regardless of how many other standard `NetworkPolicy` egress policies select the pod (note: if a `CiliumNetworkPolicy` also isolates the pod on a Cilium cluster, apply the equivalent Cilium allow-all override or suspend/remove the blocking `CiliumNetworkPolicy`):
  ```bash
  kubectl apply -n <ns> -f - <<'EOF'
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata:
    name: emergency-allow-all-egress
  spec:
    podSelector: {}
    policyTypes: [Egress]
    egress:
    - {}
  EOF
  ```
  Roll the override back with `kubectl delete networkpolicy emergency-allow-all-egress -n <ns>` once the underlying allowlist is fixed (post-rollback re-apply SLA: within 24 hours of incident close, tracked by an incident follow-up ticket).
- **Policy framework itself is broken (Calico/Cilium misbehaving, garbage allowlist deployed cluster-wide, etc.):** before deleting policies, stop **both** GitOps and Kyverno reconciliation so neither Flux nor the Phase 4 Kyverno `generate` (`synchronize: true`) rule recreates the deleted deny policies:
  1. Suspend the owning Flux `Kustomization`.
  2. Exempt the affected namespace from the Kyverno `generate-default-deny` `ClusterPolicy` (label the namespace with the policy's documented break-glass exclusion label, e.g., `netpol.allora.network/rollback-exempt=true`, or pause the Kyverno generate policy if cluster-wide).
  3. Delete **only** the rollout-owned egress policies selecting the affected namespace/workload across standard Kubernetes `NetworkPolicy` and every enabled CNI policy CRD (both namespace-scoped and cluster-scoped), filtered by the rollout ownership and direction labels (`app.kubernetes.io/part-of=devop-579-netpol,netpol.allora.network/direction=egress`) so unrelated ingress or third-party security policies stay intact. Then inspect any remaining cluster-scoped CNI policies selecting the namespace before closing the mitigation:
  ```bash
  # 1. Stop Flux and Kyverno from immediately recreating deleted deny policies
  flux suspend kustomization <network-policies-kustomization> -n flux-system
  kubectl label namespace <ns> netpol.allora.network/rollback-exempt=true --overwrite

  # 2. Remove rollout-owned egress NetworkPolicies in <ns>
  kubectl delete networkpolicy -n <ns> \
    -l app.kubernetes.io/part-of=devop-579-netpol,netpol.allora.network/direction=egress

  # 3. On Cilium clusters: remove rollout-owned egress CiliumNetworkPolicies in <ns>
  #    and check/scope any cluster-wide CiliumClusterwideNetworkPolicy selecting <ns>
  kubectl delete ciliumnetworkpolicy -n <ns> \
    -l app.kubernetes.io/part-of=devop-579-netpol,netpol.allora.network/direction=egress
  kubectl get ciliumclusterwidenetworkpolicy -l app.kubernetes.io/part-of=devop-579-netpol,netpol.allora.network/direction=egress -o name

  # 4. On Calico clusters (if Calico CRDs are used): remove rollout-owned egress
  #    Calico NetworkPolicies in <ns> and inspect any matching GlobalNetworkPolicies
  # kubectl delete networkpolicies.crd.projectcalico.org -n <ns> \
  #   -l app.kubernetes.io/part-of=devop-579-netpol,netpol.allora.network/direction=egress
  # kubectl get globalnetworkpolicies.crd.projectcalico.org \
  #   -l app.kubernetes.io/part-of=devop-579-netpol,netpol.allora.network/direction=egress -o name
  ```
  If a cluster-scoped policy (`CiliumClusterwideNetworkPolicy` or Calico `GlobalNetworkPolicy`) selects pods in `<ns>`, patch its selector to exclude `<ns>` (or remove that policy only if it is broken cluster-wide) rather than blindly deleting unrelated cluster security controls. Also check `kubectl get networkpolicy -n <ns>` for any unlabeled legacy egress policy selecting the affected pods.
  Use this only when the additive allow-all override above isn't restoring egress — it deletes the audit-relevant allowlists too. Once the incident is closed and Git source-of-truth is fixed, remove the break-glass namespace label (`kubectl label namespace <ns> netpol.allora.network/rollback-exempt-`) and run `flux resume kustomization <network-policies-kustomization> -n flux-system` within the 24-hour re-apply SLA.

Do **not** rely on `kubectl delete networkpolicy default-deny-egress -n <ns>` alone as the primary emergency action: per the isolation rule above, it does not restore egress for any pod that an `egress-allowlist` or `egress-baseline-allow` policy also selects, which is by design in this rollout's per-namespace layout.

The same logic applies to ingress (once Phase 3 has rolled the ingress cohort). Use the analogous `emergency-allow-all-ingress` policy (`policyTypes: [Ingress]`, `ingress: [{}]`) as the primary rollback; fall back to suspending Flux and deleting every ingress policy in the namespace only when the additive override isn't sufficient. Deleting `default-deny-ingress` alone has the same partial-restore caveat as the egress case.

- Both deny-policy names match the pinned naming convention in Phase 2. If you find a workload whose `default-deny-egress` or `default-deny-ingress` policy has a different name, treat it as a policy-drift incident and fix the name before relying on any rollback procedure that targets the deny policy by name.
- Have all four runbook fragments (allow-all-egress override, delete-all-egress fallback, allow-all-ingress override, delete-all-ingress fallback) ready as copy-paste snippets in the on-call channel, with the isolation-rule note above so the on-call understands which to reach for first.

## Phase 4 — Steady state

- [ ] Add Kyverno policies (after DEVOP-588 lands) covering three layers (name-only admission matching on `Namespace` creation does not work because namespaces are admitted before their NetworkPolicies exist, and a policy named `default-deny-egress` could still contain allow-all rules):
  1. **Generate** `default-deny-egress` and `default-deny-ingress` automatically whenever a new non-system namespace is created (`synchronize: true`), carrying the `app.kubernetes.io/part-of: devop-579-netpol` and direction labels and excluding namespaces with the break-glass label `netpol.allora.network/rollback-exempt=true` so emergency rollback is not fought by Kyverno.
  2. **Validate** any `default-deny-egress` or `default-deny-ingress` NetworkPolicy spec (`podSelector: {}`, expected `policyTypes`, and empty `egress`/`ingress` rule lists) so neither policy can be weakened in place.
  3. **Background audit** all existing non-system namespaces periodically for presence and valid spec of both deny policies (and for any lingering `netpol.allora.network/rollback-exempt=true` label), alerting security/on-call if an emergency rollback leaves a namespace unprotected past the 24-hour re-apply SLA.
- [ ] Monthly review of `network-policies/discovery/<cluster>/<namespace>.md` for changes in legitimate egress (new vendor SaaS, etc.).
- [ ] **Document the rollout and steady-state policies in `SECURITY-RUNBOOK.md`** (DEVOP-571): add a NetworkPolicy section covering (a) the default-deny model and the Kubernetes per-pod isolation rule that governs which rollback actually works (any policy with `policyTypes` including a given direction isolates the pod for that direction, and the union of allow rules across all selecting policies forms the entire allow set), (b) where the per-namespace allowlists live in this repo, (c) the rollback procedures from Phase 3 verbatim — the additive `emergency-allow-all-egress` / `emergency-allow-all-ingress` override as the primary action and the Flux-suspend + delete-all-egress / delete-all-ingress fallback (including CNI-specific policies) for framework-level failures, with explicit warning that `kubectl delete networkpolicy default-deny-egress` (or `-ingress`) alone does NOT fully restore traffic for pods also selected by `egress-allowlist` / `ingress-allowlist` / `egress-baseline-allow`, plus the 24-hour re-apply SLA, and (d) the on-call escalation path when a workload reports egress or ingress failures. Without this hook into the runbook, on-call has no reference for diagnosing "my pod can't reach X" pages once default-deny is org-wide.

## Dependencies

- Harbor proxy-cache projects (DEVOP-589): required before Phase 2 **for workloads whose pods download packages at runtime** (npm/pypi/cargo inside containers), so pod allowlists point at `harbor.allora-network.io` instead of direct public package registries. Note that kubelet/container-runtime container image pulls occur at the node level outside pod NetworkPolicy enforcement; track node-level registry egress controls separately from pod allowlists.
- Kyverno on all clusters (DEVOP-588) is a soft dependency: Phase 4 needs it but Phases 0–3 can proceed.

## Ingress default-deny — same model, separate rollout cohort

DEVOP-579 requires default-deny for both egress **and** ingress. The
two share a rollout shape but have different blast-radius and
different discovery inputs, so they run as parallel cohorts rather
than as one combined sweep.

For ingress, mirror Phases 0–4 above with these substitutions:

- **Phase 1 (discovery)**: capture the *inbound* flow logs per
  `<cluster>/<namespace>` for 7 days. Categorize sources by `internal`
  (explicit peer pod selectors within or across Allora namespaces),
  `infra` (ingress controllers, load balancers, health-check probes),
  `vendor-saas` (webhook callbacks, etc.), and `public-traffic`
  (customer-facing routes). Apply the same suspect-destination flagging
  in reverse: any inbound source that resolves to a residential-DNS /
  tunnel service / cloud-metadata range is reviewed before allowlisting.
- **Phase 2 (allowlist authoring)**: per `<cluster>/<namespace>`, write
  `network-policies/<cluster>/<namespace>/default-deny-ingress.yaml`
  (`metadata.name: default-deny-ingress`) plus
  `ingress-allowlist.yaml` containing one uniquely named policy object
  per workload (`metadata.name: ingress-allow-<workload>`), labeled with
  `app.kubernetes.io/part-of: devop-579-netpol` and
  `netpol.allora.network/direction: ingress`. Both match the pinned
  convention in the egress Phase 2 table.
  Pattern: deny all inbound by default, allow from the ingress
  controller's pod selector, then explicit `(source, destination, port)`
  allow rules for documented same-namespace peers and legitimate
  upstreams (no blanket same-namespace allow).
- **Phase 3 (staged rollout)**: same 48-hour soak windows. Ingress
  blast radius is generally *higher* than egress (a misconfigured
  ingress policy can take a service offline for real users, not just
  internal callouts), so the production cohort starts later and
  proceeds slower than egress.
- **Phase 4 (steady state)**: same Kyverno generate + spec-validate +
  background-audit coverage ensuring every non-system namespace has valid
  `default-deny-egress` and `default-deny-ingress` policies. Runbook
  section covers both rollback commands.

Run egress first (it's lower-risk because the failure mode is
"workload can't reach Datadog" rather than "customers can't reach our
API"). Start ingress discovery in parallel during Phase 0–1 of the
egress rollout so the two cohorts can converge on Phase 4 around the
same time.

## Out of scope for this ticket

- IDS/anomaly detection on egress flow logs — separate ticket (Falco rules, DEVOP-570).

## Who runs this

- Owner: cluster-admin / platform team.
- Reviewer: security team (sign-off on each phase before proceeding to the next).
- Estimated total engineer-time: ~3 engineer-weeks calendar, ~50% utilization (lots of waiting for flow-log baselines to accumulate).

## Links

- Linear: https://linear.app/alloralabs/issue/DEVOP-579
- Related tickets: DEVOP-571 (https://linear.app/alloralabs/issue/DEVOP-571), DEVOP-588 (https://linear.app/alloralabs/issue/DEVOP-588), DEVOP-589 (https://linear.app/alloralabs/issue/DEVOP-589)
- Cilium NetworkPolicy reference: https://docs.cilium.io/en/stable/security/policy/
- Calico NetworkPolicy reference: https://docs.tigera.io/calico/latest/network-policy/
