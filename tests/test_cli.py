import json
import os
import signal
import stat
import subprocess
import sys
import time
from datetime import timedelta

import pytest

from kube_guestpass import cli
from kube_guestpass.manifests import render

FAKE_KUBECTL = """#!{python}
import json, os, sys
args = sys.argv[1:]
stdin = sys.stdin.read() if "-f" in args else ""
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps(args) + "\\n")
line = " ".join(args)
def out(x): print(json.dumps(x))
if "config view" in line:
    out({{"clusters": [{{"name": "c", "cluster": {{"server": "https://x"}}}}],
         "contexts": [{{"name": "staging", "context": {{"cluster": "c", "user": "me", "namespace": "shop"}}}}],
         "users": [{{"name": "me", "user": {{"token": "ADMIN-CREDENTIAL"}}}}]}})
elif "get serviceaccount" in line:
    if not os.environ.get("FAKE_NO_SETUP"):
        scope = os.environ.get("FAKE_SCOPE", "")
        out({{"metadata": {{"annotations": {{"kube-guestpass/namespaces": scope}}}}}})
elif "get namespaces" in line:
    out({{"items": [{{"metadata": {{"name": n}}}} for n in ("shop", "web")]}})
elif "create token" in line:
    print("GUEST-TOKEN")
elif "--validate=false" in line:
    verbs = os.environ.get("FAKE_VERBS", "get").split(",")
    for v in (["get"], verbs)[: int(os.environ.get("FAKE_REVIEWS", "2"))]:
        out({{"status": {{"resourceRules": [{{"verbs": v, "resources": ["pods"], "apiGroups": [""]}}]}}}})
elif "get secrets" in line:
    old = {{"kube-guestpass/expires": "2020-01-01T00:00:00+00:00"}}
    new = {{"kube-guestpass/expires": "2999-01-01T00:00:00+00:00"}}
    out({{"items": [{{"metadata": {{"name": "session-old", "annotations": old}}}},
                   {{"metadata": {{"name": "session-live", "annotations": new}}}}]}})
"""


@pytest.fixture(scope="session")
def bin_dir(tmp_path_factory):
    path = tmp_path_factory.mktemp("bin")
    kubectl = path / "kubectl"
    kubectl.write_text(FAKE_KUBECTL.format(python=sys.executable))
    kubectl.chmod(kubectl.stat().st_mode | stat.S_IXUSR)
    return path


@pytest.fixture
def world(tmp_path, bin_dir):
    temp = tmp_path / "tmp"
    temp.mkdir()
    log = tmp_path / "log"
    log.touch()
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(temp), "SHELL": "/bin/sh",
        "FAKE_LOG": str(log), "PYTHONPATH": os.pathsep.join(sys.path),
    }  # fmt: skip

    class World:
        def start(self, *args, **extra):
            return subprocess.Popen(
                [sys.executable, "-m", "kube_guestpass.cli", *args], env={**env, **extra},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )  # fmt: skip

        def run(self, *args, **extra):
            proc = self.start(*args, **extra)
            out, err = proc.communicate(timeout=30)
            return proc.returncode, out, err

        def calls(self):
            return [" ".join(json.loads(line)) for line in log.read_text().splitlines()]

        def assert_cleaned_up(self):
            assert list(temp.iterdir()) == []
            assert any("delete secret session-" in c for c in self.calls())

    return World()


def test_child_gets_only_the_guest_login(world):
    script = (
        'cat "$KUBECONFIG"; cat "$(dirname "$KUBECONFIG")/token"; ls -l "$KUBECONFIG"; echo "$KUBE_GUESTPASS"'
    )
    code, out, err = world.run("--context", "staging", "--", "sh", "-c", script)
    assert code == 0, err
    assert "ADMIN-CREDENTIAL" not in out
    assert "GUEST-TOKEN" in out and '"namespace": "shop"' in out and "-rw-------" in out
    assert out.strip().endswith("staging")
    world.assert_cleaned_up()


def test_every_call_names_the_context(world):
    world.run("--context", "staging", "--", "true")
    assert all(c.startswith("--context staging ") for c in world.calls())


def test_exit_code_is_passed_through(world):
    assert world.run("--context", "staging", "--", "sh", "-c", "exit 7")[0] == 7
    assert world.run("--context", "staging", "--", "sh", "-c", "kill -9 $$")[0] == 137


def test_arguments_after_the_dashes_are_untouched(world):
    _, out, _ = world.run("--context", "staging", "--", "echo", "--context", "prod", "--", "x")
    assert out == "--context prod -- x\n"


@pytest.mark.parametrize("extra, message", [
    ({"FAKE_VERBS": "get,delete"}, "can delete pods  (web)"),
        ({"FAKE_REVIEWS": "1"}, "checked 1 of 2 namespaces"),
    ({"FAKE_NO_SETUP": "1"}, "kube-guestpass setup --context staging"),
])  # fmt: skip
def test_refuses_to_start(world, extra, message):
    code, out, err = world.run("--context", "staging", "--", "echo", "STARTED", **extra)
    assert code == 1 and message in err and "STARTED" not in out


def test_login_is_revoked_after_a_refusal(world):
    world.run("--context", "staging", "--", "true", FAKE_VERBS="*")
    world.assert_cleaned_up()


def test_context_is_required(world):
    code, _, err = world.run("--", "true")
    assert code == 1 and "--context" in err and world.calls() == []


def test_unknown_command_touches_nothing(world):
    assert world.run("--context", "staging", "--", "no-such-agent")[0] == 1
    assert world.calls() == []


def test_scope_picks_an_allowed_namespace(world):
    _, out, err = world.run("--context", "staging", "--", "sh", "-c", 'cat "$KUBECONFIG"', FAKE_SCOPE="a,b")
    assert '"namespace": "a"' in out and "namespaces a, b" in err


def test_expired_leftovers_are_swept_and_live_ones_kept(world):
    world.run("--context", "staging", "--", "true")
    calls = "\n".join(world.calls())
    assert "delete secret session-old" in calls and "delete secret session-live" not in calls


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP])
def test_signals_reach_the_child_and_login_is_revoked(world, number):
    proc = world.start("--context", "staging", "--", "sh", "-c", "echo up; exec sleep 30")
    assert proc.stdout.readline() == "up\n"
    time.sleep(0.2)
    proc.send_signal(number)
    proc.communicate(timeout=10)
    assert proc.returncode == 128 + number
    world.assert_cleaned_up()


def test_token_is_renewed_by_the_clock(monkeypatch):
    monkeypatch.setattr(cli.Session, "poll", 0.01)
    session = cli.Session("staging", 60)
    calls = []
    session.admin = lambda *args, stdin=None: calls.append(args[0]) or f"token-{len(calls)}"
    session.expires = session._deadline()
    session._refresher.start()
    time.sleep(0.2)
    assert calls == []
    session.expires -= timedelta(minutes=31)
    time.sleep(0.2)
    assert calls == ["create", "annotate"] and session.token.read_text() == "token-1"
    session.close()
    assert not session.dir.exists()


def test_setup_needs_a_yes(world):
    code, _, err = world.run("setup", "--context", "staging")
    assert code == 1 and "--yes" in err
    assert not any(" apply " in c or " delete " in c for c in world.calls())


def test_print_changes_nothing(world):
    code, out, _ = world.run("setup", "--print")
    assert code == 0 and "ClusterRoleBinding" in out and world.calls() == []


def test_namespaced_manifests_grant_nothing_cluster_wide():
    text = render(["shop", "web"])
    assert "ClusterRoleBinding" not in text and text.count("kind: RoleBinding") == 2


@pytest.mark.parametrize("name", ["Bad", "a\nb", "-x", "a: b", "x" * 64])
def test_bad_namespace_names(world, name):
    assert world.run("setup", "--print", f"--namespace={name}")[0] == 1


@pytest.mark.parametrize(
    "argv", [["--context", "a", "--ttl", "5", "--", "x"], ["setup", "--context", "a", "--", "x"]]
)
def test_bad_arguments(argv):
    with pytest.raises(SystemExit):
        cli.parse(argv)
