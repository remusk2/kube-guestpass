"""Command line entry point."""

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import checks, report
from .manifests import ACCOUNT, CLUSTER_BINDINGS, EXPIRES_KEY, LABEL, LABEL_KEY, NAMESPACE, SCOPE_KEY, render

USAGE = """\
kube-guestpass --context NAME [--ttl MINUTES] [--report] [--skip-shell-check] -- COMMAND [ARGS...]
       kube-guestpass setup  --context NAME [--namespace NS]... [--print] [--yes]
       kube-guestpass remove --context NAME [--yes]"""

DNS_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")


class Failure(Exception):
    pass


def say(text: str) -> None:
    print(f"kube-guestpass: {text}", file=sys.stderr, flush=True)


class Kubectl:
    def __init__(self, context: str, kubeconfig: str | None = None):
        self.base = ["kubectl", "--context", context]
        if kubeconfig:
            self.base += ["--kubeconfig", kubeconfig]

    def __call__(self, *args: str, stdin: str | None = None) -> str:
        feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
        done = subprocess.run([*self.base, *args], capture_output=True, text=True, check=False, **feed)
        if done.returncode:
            raise Failure(done.stderr.strip() or f"kubectl {args[0]} failed")
        return done.stdout

    def json(self, *args: str, stdin: str | None = None) -> dict:
        return json.loads(self(*args, "-o", "json", stdin=stdin))

    def find(self, *args: str) -> dict | None:
        out = self("get", *args, "--ignore-not-found", "-o", "json")
        return json.loads(out) if out.strip() else None


def parse_stream(text: str) -> list[dict]:
    """kubectl prints several created objects as JSON documents back to back."""
    decoder, found, at = json.JSONDecoder(), [], 0
    while at < len(text.rstrip()):
        obj, end = decoder.raw_decode(text, at)
        found.append(obj)
        at = end + len(text[end:]) - len(text[end:].lstrip())
    return found


def confirm(question: str, yes: bool) -> None:
    if yes:
        return
    if not sys.stdin.isatty():
        raise Failure("no terminal to ask on; pass --yes to go ahead")
    if input(f"{question} [y/N] ").strip().lower() not in ("y", "yes"):
        raise Failure("nothing changed")


def is_ours(obj: dict) -> bool:
    return obj["metadata"].get("labels", {}).get(LABEL_KEY) == "kube-guestpass"


def our_role_bindings(kube: Kubectl) -> list[tuple[str, str]]:
    items = kube.json("get", "rolebindings", "-A", "-l", LABEL)["items"]
    return [(i["metadata"]["namespace"], i["metadata"]["name"]) for i in items]


# setup and remove


def setup(args: argparse.Namespace) -> int:
    namespaces = sorted(set(args.namespace))
    for ns in namespaces:
        if not DNS_LABEL.fullmatch(ns):
            raise Failure(f"not a namespace name: {ns!r}")
    manifests = render(namespaces)
    if args.print:
        print(manifests, end="")
        return 0
    if not args.context:
        raise Failure("setup needs --context")

    kube = Kubectl(args.context)
    existing = kube.find("namespace", NAMESPACE)
    if existing and not is_ours(existing):
        raise Failure(f"namespace {NAMESPACE} exists but was not made by this tool; leaving it alone")
    for ns in namespaces:
        if not kube.find("namespace", ns):
            raise Failure(f"namespace {ns} does not exist in {args.context}")

    scope = f"only in: {', '.join(namespaces)}" if namespaces else "in every namespace"
    print(f"In {args.context} this creates a namespace and service account called {NAMESPACE}/{ACCOUNT}")
    print(f"that can read {scope}. It cannot read Secrets or change anything.")
    confirm("Create it?", args.yes)

    # Old access goes first, so narrowing the scope never leaves the wider one behind.
    if namespaces:
        kube("delete", "clusterrolebinding", *CLUSTER_BINDINGS, "--ignore-not-found")
    for ns, name in our_role_bindings(kube):
        if ns not in namespaces:
            kube("delete", "rolebinding", name, "-n", ns)
    kube("apply", "-f", "-", stdin=manifests)
    print(f"Done. Try: kube-guestpass --context {args.context} -- kubectl get pods")
    return 0


def remove(args: argparse.Namespace) -> int:
    if not args.context:
        raise Failure("remove needs --context")
    kube = Kubectl(args.context)
    existing = kube.find("namespace", NAMESPACE)
    if existing and not is_ours(existing):
        raise Failure(f"namespace {NAMESPACE} was not made by this tool; leaving it alone")
    print(
        f"In {args.context} this deletes the {NAMESPACE} namespace and its access. Open sessions stop working."
    )
    confirm("Delete it?", args.yes)
    kube("delete", "clusterrolebinding,clusterrole", "-l", LABEL, "--ignore-not-found")
    for ns, name in our_role_bindings(kube):
        kube("delete", "rolebinding", name, "-n", ns)
    kube("delete", "namespace", NAMESPACE, "--ignore-not-found")
    print("Done.")
    return 0


# run


class Session:
    """One login. Its token is bound to a Secret, so deleting the Secret revokes it."""

    poll = 30.0

    def __init__(self, context: str, ttl: int, reporting: bool = False):
        self.context, self.ttl, self.reporting = context, ttl, reporting
        self.admin = Kubectl(context)
        self.name = f"session-{secrets.token_hex(6)}"
        self.dir = Path(tempfile.mkdtemp(prefix="kube-guestpass-"))
        self.kubeconfig = self.dir / "config"
        self.token = self.dir / "token"
        self.expires = datetime.now(UTC)
        self.bearer = ""
        self.proxy: report.Proxy | None = None
        self.secret_tried = False
        self.refresh_error: str | None = None
        self._stop = threading.Event()
        self._refresher = threading.Thread(target=self._keep_fresh, daemon=True)

    def open(self) -> str:
        """Log in and check the result. Returns a description of what the login can read."""
        with ThreadPoolExecutor() as pool:
            view = pool.submit(self.admin.json, "config", "view", "--raw", "--minify", "--flatten")
            account = pool.submit(self.admin.find, "serviceaccount", ACCOUNT, "-n", NAMESPACE)
            source, guest = view.result(), account.result()
        if not guest:
            raise Failure(
                f"not set up in this cluster yet. Run: kube-guestpass setup --context {self.context}"
            )
        scope = [n for n in guest["metadata"].get("annotations", {}).get(SCOPE_KEY, "").split(",") if n]

        self._write_kubeconfig(source, scope)
        self.secret_tried = True
        self.admin("create", "-f", "-", stdin=json.dumps({
            "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
            "metadata": {
                "name": self.name, "namespace": NAMESPACE,
                "labels": {LABEL_KEY: "kube-guestpass"},
                "annotations": {EXPIRES_KEY: self._deadline().isoformat()},
            },
        }))  # fmt: skip
        self._mint()
        self._verify(scope)
        if self.proxy:
            self.proxy.log = report.Log()
        self._refresher.start()
        return f"namespaces {', '.join(scope)}" if scope else "all namespaces"

    def _deadline(self) -> datetime:
        return datetime.now(UTC) + timedelta(minutes=self.ttl)

    def _write_kubeconfig(self, source: dict, scope: list[str]) -> None:
        # Only the cluster entry is copied. The user entry, with your credentials, is not.
        context = source["contexts"][0]
        namespace = context["context"].get("namespace")
        if scope and namespace not in scope:
            namespace = scope[0]
        cluster, user = source["clusters"][0], {"tokenFile": str(self.token)}
        if self.reporting:
            try:
                self.proxy = report.Proxy(cluster["cluster"], lambda: self.bearer)
            except ValueError as err:
                raise Failure(str(err)) from None
            cluster, user = {"name": cluster["name"], "cluster": {"server": self.proxy.address}}, {}
        config = {
            "apiVersion": "v1", "kind": "Config", "current-context": context["name"],
            "clusters": [cluster],
            "users": [{"name": "guest", "user": user}],
            "contexts": [{"name": context["name"], "context": {
                "cluster": cluster["name"], "user": "guest",
                **({"namespace": namespace} if namespace else {}),
            }}],
        }  # fmt: skip
        self._write(self.kubeconfig, json.dumps(config, indent=2))

    @staticmethod
    def _write(path: Path, text: str) -> None:
        fresh = path.with_suffix(".new")
        with open(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
            handle.write(text)
        fresh.replace(path)

    def _mint(self) -> None:
        deadline = self._deadline()
        token = self.admin(
            "create", "token", ACCOUNT, "-n", NAMESPACE, "--duration", f"{self.ttl}m",
            "--bound-object-kind", "Secret", "--bound-object-name", self.name,
        )  # fmt: skip
        self.bearer = token.strip()
        if not self.proxy:
            self._write(self.token, self.bearer)
        self.expires = deadline

    def _keep_fresh(self) -> None:
        # Clients re-read tokenFile, so replacing the file is enough.
        # Short waits against the wall clock, because timers stop while a laptop sleeps.
        while not self._stop.wait(self.poll):
            if self.expires - datetime.now(UTC) > timedelta(minutes=self.ttl / 2):
                continue
            try:
                self._mint()
                self.admin(
                    "annotate", "secret", self.name, "-n", NAMESPACE, "--overwrite",
                    f"{EXPIRES_KEY}={self.expires.isoformat()}",
                )  # fmt: skip
                self.refresh_error = None
            except Failure as err:
                self.refresh_error = str(err)

    def _verify(self, scope: list[str]) -> None:
        namespaces = [i["metadata"]["name"] for i in self.admin.json("get", "namespaces")["items"]]
        reviews = "\n---\n".join(
            json.dumps({
                "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview",
                "spec": {"namespace": ns},
            })
            for ns in namespaces
        )  # fmt: skip
        guest = Kubectl(self.context, str(self.kubeconfig))
        for attempt in range(5):
            try:
                items = parse_stream(
                    guest("create", "--validate=false", "-f", "-", "-o", "json", stdin=reviews)
                )
                break
            except Failure as err:
                if attempt == 4 or "Unauthorized" not in str(err):
                    raise Failure(f"the temporary login does not work on this cluster: {err}") from None
                time.sleep(1)
        if len(items) != len(namespaces):
            raise Failure(f"checked {len(items)} of {len(namespaces)} namespaces; not starting")
        problems: dict[str, list[str]] = {}
        for ns, item in zip(namespaces, items, strict=True):
            for problem in checks.rule_problems(item["status"]):
                problems.setdefault(problem, []).append(ns)
        if problems:
            lines = [
                f"  {what}  ({'every namespace' if len(where) == len(namespaces) else ', '.join(where[:3])})"
                for what, where in problems.items()
            ]
            raise Failure("this login can do more than read, so nothing was started:\n" + "\n".join(lines))
        if any(item["status"].get("incomplete") for item in items):
            say(
                "note: the cluster has a second authorizer whose rules cannot be listed, so only RBAC was checked"
            )

    def close(self) -> None:
        self._stop.set()
        if self._refresher.is_alive():
            self._refresher.join(timeout=20)
        if self.proxy:
            self.proxy.close()
        shutil.rmtree(self.dir, ignore_errors=True)
        if not self.secret_tried:
            return
        try:
            self.admin("delete", "secret", self.name, "-n", NAMESPACE, "--ignore-not-found")
        except Failure as err:
            say(f"could not revoke the login: {err}\nIt expires by itself at {self.expires:%H:%M} UTC.")
            return
        try:
            self._sweep()
        except (Failure, ValueError):
            pass

    def _sweep(self) -> None:
        """Delete Secrets left by sessions that were killed. Their tokens have already expired."""
        for item in self.admin.json("get", "secrets", "-n", NAMESPACE, "-l", LABEL)["items"]:
            expires = item["metadata"].get("annotations", {}).get(EXPIRES_KEY)
            if expires and datetime.fromisoformat(expires) < datetime.now(UTC) - timedelta(minutes=5):
                self.admin(
                    "delete", "secret", item["metadata"]["name"], "-n", NAMESPACE, "--ignore-not-found"
                )


def run(args: argparse.Namespace, command: list[str]) -> int:
    if not args.context:
        raise Failure("name the cluster with --context; the current context is never used")
    if not command:
        raise Failure("nothing to run; put a command after --")
    if not shutil.which(command[0]):
        raise Failure(f"command not found: {command[0]}")

    child: subprocess.Popen | None = None

    def on_signal(number, _frame):
        if child is None:
            raise KeyboardInterrupt
        # Ctrl-C already reaches the child through the terminal.
        if number != signal.SIGINT:
            child.send_signal(number)

    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, on_signal)

    session = Session(args.context, args.ttl, args.report)
    try:
        env = {**os.environ, "KUBECONFIG": str(session.kubeconfig), "KUBE_GUESTPASS": args.context}
        with ThreadPoolExecutor() as pool:
            shell = None if args.skip_shell_check else pool.submit(checks.shell_problem, env)
            scope = session.open()
            if shell and (problem := shell.result()):
                raise Failure(f"{problem}\n(--skip-shell-check starts anyway)")
        say(f"{args.context}, read-only, {scope}. The login ends when {command[0]} exits.")
        child = subprocess.Popen(command, env=env)
        code = child.wait()
    finally:
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(number, signal.SIG_IGN)
        session.close()
    if session.proxy:
        say(session.proxy.log.text(args.context))
    if session.refresh_error:
        say(f"the login could not be renewed during the session: {session.refresh_error}")
    return 128 - code if code < 0 else code


def parse(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    command: list[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, command = argv[:cut], argv[cut + 1 :]
    action = argv[0] if argv and argv[0] in ("setup", "remove") else "run"
    parser = argparse.ArgumentParser(prog="kube-guestpass", usage=USAGE, allow_abbrev=False)
    parser.add_argument("--context", metavar="NAME", help="kubeconfig context to use (required)")
    if action == "run":
        parser.add_argument("--ttl", type=int, default=60, metavar="MINUTES",
                            help="token lifetime, renewed while the command runs (default 60, minimum 10)")  # fmt: skip
        parser.add_argument("--report", action="store_true",
                            help="when the command exits, show what it read and what was refused")  # fmt: skip
        parser.add_argument("--skip-shell-check", action="store_true",
                            help="start even if your shell profile sets KUBECONFIG")  # fmt: skip
    else:
        argv = argv[1:]
        parser.add_argument("--yes", action="store_true", help="do not ask")
    if action == "setup":
        parser.add_argument("--namespace", action="append", default=[], metavar="NS",
                            help="allow only this namespace (repeatable)")  # fmt: skip
        parser.add_argument("--print", action="store_true", help="print the manifests and change nothing")
    args = parser.parse_args(argv)
    args.action = action
    if action == "run" and args.ttl < 10:
        parser.error("--ttl: Kubernetes does not issue tokens shorter than 10 minutes")
    if action != "run" and command:
        parser.error(f"{action} does not take a command")
    return args, command


def main(argv: list[str] | None = None) -> int:
    args, command = parse(sys.argv[1:] if argv is None else argv)
    try:
        if not shutil.which("kubectl"):
            raise Failure("kubectl is not installed")
        if args.action == "run":
            return run(args, command)
        return setup(args) if args.action == "setup" else remove(args)
    except Failure as err:
        say(str(err))
        return 1
    except KeyboardInterrupt:
        say("stopped")
        return 130


if __name__ == "__main__":
    sys.exit(main())
