# kube-guestpass

Run an AI agent with a temporary, read-only login to one Kubernetes cluster, instead of your kubeconfig.

```bash
uvx kube-guestpass --context staging -- claude
```

![A session where reading pods works, deleting a deployment and reading secrets are refused, and the login is gone after exit](https://raw.githubusercontent.com/remusk2/kube-guestpass/main/demo/demo.gif)

Start Claude Code, Codex, Cursor's CLI or an MCP server from your terminal and it gets everything your
kubeconfig has: every cluster, including production, with your own permissions. One wrong context and it is
working in the wrong place as you.

With kube-guestpass the agent gets a login that:

- works on **one cluster**, the one you named
- can **read but not change** anything
- **cannot read Secrets**, open a shell in a pod or port-forward
- **is revoked when the agent exits**

Inside it, `kubectl` and other tools that read `KUBECONFIG` use the new login without any changes. There is no
server to run, and nothing to install in the cluster beyond a service account and its read access.

## Set up a cluster once

You need `kubectl` and rights to create RBAC objects. It shows what it will do and asks first.

```bash
uvx kube-guestpass setup --context staging

# or allow only some namespaces
uvx kube-guestpass setup --context staging --namespace shop --namespace web

# or print the manifests for review or GitOps
uvx kube-guestpass setup --print
```

This creates a `kube-guestpass` namespace and a service account bound to the built-in `view` role. Without
`--namespace` it can also read nodes, persistent volumes, storage classes and metrics. Undo it all with
`kube-guestpass remove --context staging`.

## See what the agent did

Add `--report` to get a summary when the command exits:

```
$ kube-guestpass --context staging --report -- claude
...
kube-guestpass: session report for staging, 14m 8s
  read     42 requests: pods 18, pods/log 12, events 8, deployments 4
  refused  delete deployments shop/web
           list secrets in shop
  changed  nothing
```

The requests are counted at the connection, not taken from the agent's own logs, so scripts and direct API calls
made with this login show up too. To do this, kube-guestpass runs a small proxy on your machine for the length of
the session. The proxy adds the token itself, so the agent never sees it. Nothing is saved to disk.

## What happens when you run it

1. It creates an empty Secret and a one-hour token tied to that Secret.
2. It writes a private temporary kubeconfig with only that cluster and that token.
3. It asks the cluster what the new login can do, in every namespace. If the answer includes any write, Secrets,
   `exec`, `attach`, `port-forward` or `proxy`, **it refuses to start** and tells you what it found.
4. It checks that your shell profile does not set `KUBECONFIG` back to your own file. Agents run commands
   through your shell, so this would quietly undo everything.
5. It starts your command, and renews the token for as long as the command runs.
6. When the command exits, it deletes the Secret, which revokes the token. In testing the cluster rejected a
   copied token 9 to 10 seconds later. If the tool itself is killed, the token expires within the hour.

## Limits

This prevents accidents. It is not a sandbox.

- **The agent can still open `~/.kube/config`** if it goes looking, because it runs as you. The same goes for
  cloud credentials: with your AWS login it could run `aws eks update-kubeconfig`. To stop a hostile agent, run
  it in a container or as another user.
- **Read-only is not the same as harmless.** Logs, ConfigMaps and environment variables written into pod specs
  are readable and often contain credentials.
  [mcp-k8s-safe-triage](https://github.com/remusk2/mcp-k8s-safe-triage) redacts many of those before a model
  sees them.
- **The report covers this login only.** If the agent uses another login it finds on your machine, that is not in
  the report.
- **Permissions are checked at the start.** Access added to the service account during a session is not noticed.
- **Helm** keeps its releases in Secrets, so `helm list` and `helm status` do not work.
- **Custom resources** are readable only if their operator adds them to the `view` role.
- **Access proxies** such as Teleport may not accept service account tokens. The start fails if so.
- **Audit logs** show the service account, not you.
- Tested on kind with Kubernetes 1.36, on macOS. It uses only standard Kubernetes features, but has not been
  tried on EKS, GKE, AKS or OpenShift yet. Windows is not supported.

To start a session you need, in the `kube-guestpass` namespace: `get` on service accounts, `create` on
`serviceaccounts/token`, and `create`, `get`, `list`, `patch` and `delete` on secrets. You also need `list` on
namespaces.

## Options

| Option | Meaning |
|---|---|
| `--context NAME` | Cluster to use. Required: your current context is never used by default. |
| `--ttl MINUTES` | Token lifetime, 60 by default. Kubernetes does not allow less than 10. |
| `--report` | Show what was read and refused when the command exits. Needs an `https` cluster address and no `proxy-url`. |
| `--skip-shell-check` | Start even if your shell profile sets `KUBECONFIG`. |

The command sees `KUBE_GUESTPASS` set to the context name. If your profile sets `KUBECONFIG`, use it like this:

```bash
[ -n "$KUBE_GUESTPASS" ] || export KUBECONFIG=...
```

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e . pytest ruff
.venv/bin/pytest

kind create cluster --name guestpass-test
GUESTPASS_LIVE=kind-guestpass-test .venv/bin/pytest tests/test_live.py
```

Apache-2.0
