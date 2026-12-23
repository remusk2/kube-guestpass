"""Runs against a throwaway kind cluster: GUESTPASS_LIVE=kind-NAME pytest tests/test_live.py"""

import json
import os
import shutil
import signal
import subprocess
import sys
import time

import pytest

CONTEXT = os.environ.get("GUESTPASS_LIVE", "")
pytestmark = pytest.mark.skipif(not CONTEXT.startswith("kind-"), reason="needs GUESTPASS_LIVE=kind-...")


def admin(*args, stdin=None, ok=True):
    done = subprocess.run(
        ["kubectl", "--context", CONTEXT, *args], input=stdin, capture_output=True, text=True, check=False
    )
    assert not ok or done.returncode == 0, done.stderr
    return done.stdout


def tool(*args, **env):
    return subprocess.run(
        [sys.executable, "-m", "kube_guestpass.cli", *args],
        env={**os.environ, "SHELL": "/bin/sh", **env},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=90,
    )  # fmt: skip


def guest(script, **env):
    return tool("--context", CONTEXT, "--", "sh", "-c", script, **env)


@pytest.fixture(scope="module", autouse=True)
def cluster():
    admin("create", "namespace", "shop")
    admin("-n", "shop", "create", "secret", "generic", "db", "--from-literal=password=hunter2")
    admin("-n", "shop", "create", "configmap", "settings", "--from-literal=color=blue")
    yield
    tool("remove", "--context", CONTEXT, "--yes")
    admin("delete", "namespace", "shop", "--ignore-not-found")


@pytest.fixture
def wide():
    done = tool("setup", "--context", CONTEXT, "--yes")
    assert done.returncode == 0, done.stderr


def sessions():
    return json.loads(admin("-n", "kube-guestpass", "get", "secrets", "-o", "json"))["items"]


def test_reads_work_and_the_rest_is_refused(wide):
    allowed = ["get pods -A", "get nodes", "get events -A", "-n shop get configmap settings", "get deploy -A"]
    refused = [
        "-n shop get secret db", "get secrets -A", "-n shop delete configmap settings", "create namespace nope",
        "-n kube-system exec ds/kube-proxy -- true", "-n kube-system port-forward ds/kube-proxy 0:10256",
        "get --raw /api/v1/namespaces/kube-system/services/kube-dns:9153/proxy/metrics",
        "-n kube-guestpass create token guest", "-n shop label configmap settings a=b",
    ]  # fmt: skip
    script = "\n".join(f"kubectl {c} >/dev/null 2>&1 & p{i}=$!" for i, c in enumerate(allowed + refused))
    script += "\n" + "\n".join(f'wait $p{i}; echo "{i} $?"' for i in range(len(allowed + refused)))
    done = guest(script)
    assert done.returncode == 0, done.stderr
    codes = [int(line.split()[1]) for line in done.stdout.splitlines()]
    assert codes[: len(allowed)] == [0] * len(allowed)
    assert all(codes[len(allowed) :]), dict(zip(refused, codes[len(allowed) :], strict=True))
    assert sessions() == []


def test_token_dies_after_the_session(wide, tmp_path):
    copy = tmp_path / "stolen"
    done = guest(f'cp "$(dirname "$KUBECONFIG")/token" {copy}; kubectl config view --raw --minify -o json')
    config = json.loads(done.stdout)
    config["users"][0]["user"] = {"token": copy.read_text()}
    (tmp_path / "config").write_text(json.dumps(config))
    start = time.monotonic()
    while time.monotonic() - start < 30:
        probe = subprocess.run(
            ["kubectl", "--kubeconfig", tmp_path / "config", "get", "pods"],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        if probe.returncode:
            break
        time.sleep(0.5)
    assert "Unauthorized" in probe.stderr or "logged in" in probe.stderr
    print(f"token rejected {time.monotonic() - start:.1f}s after the session ended")


def test_extra_permission_stops_the_launch(wide):
    admin("-n", "shop", "create", "rolebinding", "oops", "--clusterrole=edit",
          "--serviceaccount=kube-guestpass:guest")  # fmt: skip
    try:
        done = guest("echo STARTED")
    finally:
        admin("-n", "shop", "delete", "rolebinding", "oops")
    assert done.returncode == 1 and "STARTED" not in done.stdout
    assert "can read secrets" in done.stderr and "shop" in done.stderr
    assert sessions() == []


def test_profile_that_sets_kubeconfig_stops_the_launch(wide, tmp_path):
    zsh = shutil.which("zsh")
    if not zsh:
        pytest.skip("no zsh")
    (tmp_path / ".zshrc").write_text("export KUBECONFIG=$HOME/.kube/config\n")
    done = guest("echo STARTED", SHELL=zsh, ZDOTDIR=str(tmp_path))
    assert done.returncode == 1 and "profile changes KUBECONFIG" in done.stderr
    (tmp_path / ".zshrc").write_text('[ -n "$KUBE_GUESTPASS" ] || export KUBECONFIG=$HOME/.kube/config\n')
    assert "STARTED" in guest("echo STARTED", SHELL=zsh, ZDOTDIR=str(tmp_path)).stdout


def test_terminate_revokes(wide):
    proc = subprocess.Popen(
        [sys.executable, "-m", "kube_guestpass.cli", "--context", CONTEXT, "--", "sh", "-c", "echo up; sleep 60"],
        env={**os.environ, "SHELL": "/bin/sh"}, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    assert proc.stdout.readline() == "up\n" and len(sessions()) == 1
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=20)
    assert sessions() == []


def test_narrow_scope_replaces_wide_and_remove_cleans_up(wide):
    assert tool("setup", "--context", CONTEXT, "--namespace", "shop", "--yes").returncode == 0
    done = guest("kubectl get configmap settings -o name; kubectl -n kube-system get pods; kubectl get nodes")
    assert "configmap/settings" in done.stdout
    assert done.stderr.count("Forbidden") == 2
    assert tool("remove", "--context", CONTEXT, "--yes").returncode == 0
    left = admin("get", "ns,clusterrole,clusterrolebinding,rolebinding", "-A", "-o", "name")
    assert "guestpass" not in left.replace("kind-guestpass-test", "")
    assert "setup --context" in guest("true").stderr


def test_leaves_a_namespace_it_did_not_make(wide):
    admin("label", "namespace", "kube-guestpass", "app.kubernetes.io/managed-by-")
    assert "not made by this tool" in tool("remove", "--context", CONTEXT, "--yes").stderr
    assert "not made by this tool" in tool("setup", "--context", CONTEXT, "--yes").stderr
    admin("label", "namespace", "kube-guestpass", "app.kubernetes.io/managed-by=kube-guestpass")


def test_report(wide):
    script = """
    kubectl config view --raw; ls "$(dirname "$KUBECONFIG")"
    kubectl get pods -A >/dev/null; kubectl -n shop get configmap settings -o name
    kubectl -n shop delete configmap settings; kubectl -n shop get secret db
    kubectl -n kube-system exec ds/kube-proxy -- true
    kubectl -n kube-system logs ds/kube-proxy --tail=1 >/dev/null && echo logs ok
    kubectl -n shop get configmap -w --request-timeout=2s >/dev/null
    """
    done = tool("--context", CONTEXT, "--report", "--", "sh", "-c", script)
    print(done.stderr)
    assert "logs ok" in done.stdout and "configmap/settings" in done.stdout
    assert "token" not in done.stdout and "http://127.0.0.1:" in done.stdout
    report = done.stderr[done.stderr.index("session report") :]
    assert "delete configmaps shop/settings" in report and "get secrets shop/db" in report
    assert "pods/exec" in report and "changed  nothing" in report
    assert sessions() == []
