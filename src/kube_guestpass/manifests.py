"""The objects that `setup` creates."""

NAMESPACE = "kube-guestpass"
ACCOUNT = "guest"
LABEL_KEY = "app.kubernetes.io/managed-by"
LABEL = f"{LABEL_KEY}=kube-guestpass"
SCOPE_KEY = "kube-guestpass/namespaces"
EXPIRES_KEY = "kube-guestpass/expires"
CLUSTER_BINDINGS = ("kube-guestpass-view", "kube-guestpass-extra")

_BASE = f"""\
apiVersion: v1
kind: Namespace
metadata:
  name: {NAMESPACE}
  labels:
    {LABEL_KEY}: kube-guestpass
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {ACCOUNT}
  namespace: {NAMESPACE}
  labels:
    {LABEL_KEY}: kube-guestpass
  annotations:
    {SCOPE_KEY}: "%s"
automountServiceAccountToken: false
"""

_EXTRA_ROLE = f"""\
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kube-guestpass-extra
  labels:
    {LABEL_KEY}: kube-guestpass
rules:
- apiGroups: [""]
  resources: [nodes, persistentvolumes]
  verbs: [get, list, watch]
- apiGroups: [storage.k8s.io]
  resources: [storageclasses]
  verbs: [get, list, watch]
- apiGroups: [metrics.k8s.io]
  resources: [nodes, pods]
  verbs: [get, list]
"""


def _binding(kind: str, name: str, role: str, namespace: str | None = None) -> str:
    where = f"  namespace: {namespace}\n" if namespace else ""
    return f"""\
---
apiVersion: rbac.authorization.k8s.io/v1
kind: {kind}
metadata:
  name: {name}
{where}  labels:
    {LABEL_KEY}: kube-guestpass
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: {role}
subjects:
- kind: ServiceAccount
  name: {ACCOUNT}
  namespace: {NAMESPACE}
"""


def render(namespaces: list[str]) -> str:
    """Manifests for the whole cluster, or for only the given namespaces."""
    out = _BASE % ",".join(namespaces)
    if namespaces:
        return out + "".join(_binding("RoleBinding", "kube-guestpass-view", "view", ns) for ns in namespaces)
    return (
        out
        + _EXTRA_ROLE
        + _binding("ClusterRoleBinding", "kube-guestpass-view", "view")
        + _binding("ClusterRoleBinding", "kube-guestpass-extra", "kube-guestpass-extra")
    )
