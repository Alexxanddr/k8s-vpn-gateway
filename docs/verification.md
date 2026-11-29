# Verification record

Status: experimental. This is an evidence log, not a claim that every acceptance
criterion has passed. Never include private provider configuration, actual egress
addresses or personal cluster identifiers in public results.

## Automated checks

Unit tests cover annotation precedence, synchronous Deployment template mutation,
idempotence with Kubernetes defaulting, Pod update rejection, root/capability/
namespace restrictions, forged guard fields, ephemeral containers, and DNS suffix
classification. CI runs race detection, vet, formatting, Helm lint/render, image
builds and an allow-list check for secret-like tracked files.

## Real integration testing

`tests/local.sh` builds a mutually authenticated overlay with a real provider
profile mounted read-only into disposable Docker containers. It compares ordinary
and protected egress, checks DNS and direct-interface blocking, stops Gluetun and
the gateway, and continuously captures the ordinary client interface. Generated
TLS material is ephemeral and deleted on exit. This script does not exercise
Kubernetes admission or prove multi-node networking.

The first integration run found that Gluetun WireGuard policy routing intercepted
return traffic to overlay clients. An overlay-only main-table rule at priority 50
fixed it. A subsequent capture run also identified a Docker test harness ordering
issue: application exec had to wait for the startup marker, just as Kubernetes
native-sidecar startup probes do. The harness now waits explicitly.

The corrected local real-provider run passed: protected and ordinary egress IPs
differed, public DNS worked, direct-interface requests failed, Gluetun stop blocked
egress, gateway stop retained protection, and the continuous ordinary-interface
egress capture contained **zero bypass packets**. This is Docker evidence, not
a claim that all Kubernetes failure cases have passed. Go tests and vet passed;
vulnerability analysis reported no reachable vulnerabilities after updating the
HTTP/2 dependency. Two non-reachable module advisories remain reported by the tool.

## Cluster suite

Install the chart in `vpn-gateway-test`, list `vpn-client-test` as its client
namespace, and provision the provider Secret separately. Neither namespace should
contain production workloads. To cover a pre-existing ReplicaSet, apply
[`tests/legacy-owner.yaml`](../tests/legacy-owner.yaml) in the client namespace
before installing the chart; it creates no running application containers. Then run:

```sh
export KUBECONFIG=/absolute/private/path/to/test-kubeconfig
TEST_IMAGE=ghcr.io/alexxanddr/k8s-vpn-gateway:test-sha-COMMIT \
  tests/cluster.sh
RUN_FAULTS=1 TEST_IMAGE=ghcr.io/alexxanddr/k8s-vpn-gateway:test-sha-COMMIT \
  tests/cluster.sh
```

The suite exercises actual Deployment -> ReplicaSet -> Pod inheritance, user init
ordering, public UDP/TCP DNS, internal DNS, direct DNS/IPv6/interface blocking,
controller outage and gateway replacement. It observes the ordinary postrouting
path with nftables counters throughout faults and starts a persistent HTTP client
that reuses connections across requests. Local evidence is ignored under
`artifacts/`; inspect it, including connection-reuse markers, before interpreting
a result. A public diagnostic endpoint is used by default. For controlled TCP
and UDP attribution, run `python3 tests/receiver.py --bind LISTEN_IPV4 --port 8080`
on a separate public lab host you control. Set `TEST_URL=http://LAB_IPV4:8080/`,
`UDP_ECHO_HOST=LAB_IPV4`, and optionally `UDP_ECHO_PORT=8080`. The HTTP endpoint
reports `ip=SOURCE_ADDRESS`; the UDP receiver returns its observed source and a
nonce. Inspect its logs alongside the ordinary-path counters.

For a multi-node test, schedule the gateway with `gatewayNodeSelector` and set
`CLIENT_NODE` to the hostname label of a different node. Set
`REQUIRE_CROSS_NODE=1` to fail the test if the actual placements share a node.
The cross-node check requires successful VPN egress and a different ordinary
egress address.

## Executed on Talos

The single-node Flannel run passed on 2026-11-05 with the published Linux amd64
runtime image `sha256:76e81e1d5af0a71b228f783b58ad9ee7f6b438523586fbba793c0af02dd43070`
and the chart's namespace-scoped admission and fixed gateway DNS configuration.
The [image build](https://github.com/Alexxanddr/k8s-vpn-gateway/actions/runs/42121203592)
published both amd64 and arm64. Only amd64 was deployed in the cluster.

| Verified on the cluster | Result |
| --- | --- |
| Non-privileged TUN and namespace forwarding preflight | Pass; no node routing or sysctl changes |
| Protected versus ordinary egress | Distinct observed IPv4 addresses |
| Deployment metadata, direct Pods, legacy ReplicaSets and dry-run | Pass; unrelated namespaces unchanged |
| User init ordering and incompatible capabilities | Guard was first; user init exercised an actual ordinary-path drop; NET_ADMIN rejected |
| TCP, public DNS over UDP/TCP, split DNS and internal Service access | TCP and DNS passed; direct CoreDNS, ordinary-interface and internal Service connections blocked |
| IPv6 | A test route exercised the IPv6 drop counter with zero ordinary bypass |
| Controller unavailable | Existing client egress continued; new selected admission failed closed; unselected direct Pod dry-run succeeded |
| Provider UDP blocked, VPN interface down, Gluetun terminated | No ordinary bypass; same-Pod VPN recovery after fault removal |
| Client network process terminated | Native sidecar restarted; the independent observer recorded no bypass |
| Gateway deleted and recreated | Egress recovered automatically with a changed gateway Pod IP |
| Helm uninstall | Both admission registrations stayed fail-closed; existing client had zero bypass and retained only the cluster DNS exception |

Client and gateway postrouting observers recorded zero bypass packets, including
no ordinary DNS to the configured public resolver from the gateway during the
observed restart. The continuous HTTP trace included successful responses over
reused connections, so the observations covered existing connections as well as
new attempts. These are observations under the tested conditions, not a universal
claim about every CNI/runtime or protocol. The dedicated test namespaces, their
provider Secret and the retained test webhooks were removed after verification.

On 2026-11-29, a targeted two-node Flannel run reproduced the UDP handshake
timeout. The gateway received requests on `eth0` and selected the provider
tunnel interface and source address for replies. With OpenVPN `multihome`,
replies used the gateway Pod IPv4 address and exited `eth0`. Both node
placements completed the handshake and showed the same VPN egress address,
distinct from ordinary egress. The client guard dropped traffic when a
temporary route forced it toward `eth0`, and VPN egress recovered after the
route was removed.

## Acceptance matrix

| Criterion | Evidence required |
| --- | --- |
| Selected VPN IP; ordinary IP unchanged | Different observed IPs and provider confirmation |
| TCP and UDP | HTTP plus UDP DNS and TCP DNS through the overlay |
| IPv4/IPv6/DNS leak resistance | Ordinary-path counters/capture, IPv6 drop increments, direct CoreDNS blocked |
| User init ordering | Guard first; init direct-interface attempt fails |
| Tunnel/Gluetun down | Independent forward guard retained while tunnel/process is stopped |
| Gateway removed and recreated | No bypass during outage; connection recovers; actual Pod IP change recorded |
| Provider endpoint unreachable | Drop the endpoint only inside gateway netns, continuously monitor, then remove the test drop |
| Controller offline | Existing connections continue; selected creates fail; unrelated creates succeed |
| Multi-node | Distinct actual gateway/client node names and successful traffic |
| Admission conflicts | Dry-run incompatible root/caps/guard tampering rejected; final state validates |

The controlled public receiver, pathological MTUs,
certificate/root rotation and an independently controlled external DNS observer
need separate lab runs. The controlled TCP/UDP fixture passed its localhost
self-check; no controlled public receiver was available for this run. A failed curl alone is never recorded as proof of no bypass.
