"""Checks that run before the agent starts. Any problem stops the launch."""

import os
import subprocess
from concurrent.futures import ThreadPoolExecutor

READ = {"get", "list", "watch"}
# Everyone who can log in may ask "what am I allowed to do?".
SELF_REVIEWS = {"selfsubjectaccessreviews", "selfsubjectrulesreviews", "selfsubjectreviews"}
# `get` alone is enough to open these, so the verb check does not catch them.
TUNNELS = {"exec", "attach", "portforward", "proxy"}


def rule_problems(status: dict) -> list[str]:
    """Describe everything in a SelfSubjectRulesReview status that is more than reading."""
    problems = []
    for rule in status.get("resourceRules") or []:
        groups = rule.get("apiGroups") or [""]
        verbs = set(rule.get("verbs") or [])
        for resource in rule.get("resources") or []:
            extra = verbs - READ
            if resource in SELF_REVIEWS:
                extra -= {"create"}
            if extra:
                problems.append(f"can {', '.join(sorted(extra))} {resource}")
            base, _, sub = resource.partition("/")
            if base in ("secrets", "*") and {"", "*"} & set(groups) and not sub:
                problems.append(f"can read secrets (rule for {resource})")
            if sub in TUNNELS or sub == "*":
                problems.append(f"can open {resource}")
    for rule in status.get("nonResourceRules") or []:
        extra = set(rule.get("verbs") or []) - {"get", "head", "options"}
        if extra:
            problems.append(f"can {', '.join(sorted(extra))} {', '.join(rule.get('nonResourceURLs') or [])}")
    return sorted(set(problems))


_MARK = "@@guestpass@@"


def _shell_kubeconfig(shell: str, flags: str, env: dict, timeout: float) -> str | None:
    # A new session keeps an interactive shell from taking over the terminal.
    done = subprocess.run(
        [shell, flags, f'printf "%s" "{_MARK}$KUBECONFIG{_MARK}"'],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
        start_new_session=True,
        check=False,
    )
    parts = done.stdout.decode(errors="replace").split(_MARK)
    return parts[1] if len(parts) >= 3 else None


def shell_problem(env: dict, timeout: float = 15) -> str | None:
    """Agents run commands through your shell, and a profile that sets KUBECONFIG undoes the swap."""
    shell = env.get("SHELL") or "/bin/sh"
    name = os.path.basename(shell)
    with ThreadPoolExecutor() as pool:
        runs = [pool.submit(_shell_kubeconfig, shell, flags, env, timeout) for flags in ("-ic", "-lc")]
        for run in runs:
            try:
                seen = run.result()
            except subprocess.TimeoutExpired:
                return f"{name} took over {timeout:g}s to start, so its profile could not be checked"
            except OSError as err:
                return f"could not start {shell}: {err.strerror}"
            if seen is None:
                return f"could not read KUBECONFIG back from {name}"
            if seen != env["KUBECONFIG"]:
                return (
                    f"your {name} profile changes KUBECONFIG to {seen or '(empty)'}, which would hand the agent "
                    "your own login.\nMake that line conditional, for example:\n"
                    '  [ -n "$KUBE_GUESTPASS" ] || export KUBECONFIG=...'
                )
    return None
