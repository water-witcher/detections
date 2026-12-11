# Fixtures: k8s_privileged_pod_created

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line), as the k3s API server
writes them at `RequestResponse` level.

| File | Expect | What it is |
|---|---|---|
| `fires/privileged_container.jsonl` | fire | The 2026-10-23 research pod `trainer-gpu0`, scrubbed: `privileged: true` and a `hostPath` volume |
| `fires/host_pid.jsonl` | fire | A pod sharing the node's process namespace, no privileged flag |
| `fires/privileged_init_container.jsonl` | fire | Privilege hidden in an init container, ordinary main container |
| `quiet/ordinary_pod.jsonl` | quiet | A plain pod with no host access |
| `quiet/scheduler_binding.jsonl` | quiet | The scheduler's `pods/binding` call for a privileged pod: not a creation |
| `quiet/local_path_helper.jsonl` | quiet | k3s local-path-provisioner helper pod with a `hostPath` volume |

`fires/privileged_container.jsonl` started as a real event. Scrubbed: audit ID, pod UID and
client-certificate fingerprint replaced with synthetic values; the server's response object
dropped. The original stays on the lab host, outside every repository.
