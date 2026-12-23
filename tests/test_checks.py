import os
import stat

import pytest

from kube_guestpass.checks import rule_problems, shell_problem


def rule(verbs, resources, groups=("",)):
    return {
        "resourceRules": [{"verbs": list(verbs), "resources": list(resources), "apiGroups": list(groups)}]
    }


@pytest.mark.parametrize("status", [
    rule(["get", "list", "watch"], ["pods", "pods/log", "configmaps", "deployments/scale"]),
    rule(["create"], ["selfsubjectaccessreviews", "selfsubjectrulesreviews"], ["authorization.k8s.io"]),
    rule(["get"], ["secrets"], ["example.com"]),
    {"nonResourceRules": [{"verbs": ["get"], "nonResourceURLs": ["/healthz"]}]},
    {},
])  # fmt: skip
def test_reading_is_fine(status):
    assert rule_problems(status) == []


@pytest.mark.parametrize("status", [
    rule(["get", "delete"], ["pods"]),
    rule(["*"], ["pods"]),
    rule(["get"], ["*"], ["*"]),
    rule(["get"], ["secrets"]),
    rule(["get"], ["secrets"], ["*"]),
    rule(["get"], ["pods/exec"]),
    rule(["get"], ["pods/attach"]),
    rule(["get"], ["pods/portforward"]),
    rule(["get"], ["services/proxy"]),
    rule(["get"], ["nodes/proxy"]),
    rule(["get"], ["*/proxy"]),
    rule(["create"], ["serviceaccounts/token"]),
    rule(["impersonate"], ["users"]),
    rule(["create", "delete"], ["selfsubjectaccessreviews"], ["authorization.k8s.io"]),
    {"nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*"]}]},
])  # fmt: skip
def test_more_than_reading_is_reported(status):
    assert rule_problems(status)


def fake_shell(tmp_path, body):
    path = tmp_path / "fakesh"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return {"PATH": os.environ["PATH"], "SHELL": str(path), "KUBECONFIG": "/tmp/pass"}


def test_shell_that_keeps_kubeconfig(tmp_path):
    assert shell_problem(fake_shell(tmp_path, 'echo hello; eval "$2"')) is None


@pytest.mark.parametrize("flag", ["-ic", "-lc"])
def test_shell_that_replaces_kubeconfig(tmp_path, flag):
    env = fake_shell(tmp_path, f'[ "$1" = {flag} ] && KUBECONFIG=/home/me/.kube/config; eval "$2"')
    assert "/home/me/.kube/config" in shell_problem(env)


def test_shell_that_hangs_or_says_nothing(tmp_path):
    assert "took over" in shell_problem(fake_shell(tmp_path, "exec sleep 5"), timeout=0.3)
    assert "could not read" in shell_problem(fake_shell(tmp_path, "exit 1"))


def test_missing_shell():
    assert "could not start" in shell_problem({"SHELL": "/no/such/shell", "KUBECONFIG": "x"})
