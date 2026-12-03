"""Exercise the installed OpenCode ACP client with a scripted, loopback-only model."""

import json
import os
import shlex
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MARKER = "arma-opencode-test-ok"
COMPLETION = "arma-opencode-complete"
TEST = "/bin/bash ./fixture-test.sh"


class ScriptedModel(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        assert self.path == "/v1/chat/completions"
        assert self.headers.get("Authorization") == "Bearer synthetic"
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert request["model"] == "fixture-model" and request["stream"]
        tools = {item["function"]["name"] for item in request.get("tools", [])}
        if not tools:
            assert self.server.title_requests == 0, "unexpected auxiliary request"
            self.server.title_requests += 1
            self.respond({"content": "OpenCode fixture"}, "stop")
            return
        assert {"write", "shell"} <= tools, tools
        outputs = [item for item in request["messages"] if item["role"] == "tool"]
        step = self.server.requests
        self.server.requests += 1
        assert step == len(outputs) and step < 3, "unexpected inference request"
        if step == 0:
            delta = tool_call("edit", "write", {
                "path": str(self.server.worktree / "marker.txt"),
                "content": "expected\n",
            })
        elif step == 1:
            assert (self.server.worktree / "marker.txt").read_text() == "expected\n", outputs[-1]
            delta = tool_call("test", "shell", {
                "command": TEST,
                "description": "Test the edited fixture",
            })
        else:
            assert MARKER in json.dumps(outputs[-1]), outputs[-1]
            delta = {"content": COMPLETION}
        self.respond(delta, "stop" if step == 2 else "tool_calls")

    def respond(self, delta, finish):
        parts = [
            chunk({"role": "assistant", **delta}),
            chunk({}, finish),
            chunk(None, usage={"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}),
        ]
        body = ("".join(f"data: {json.dumps(part)}\n\n" for part in parts) + "data: [DONE]\n\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def tool_call(identifier, name, arguments):
    return {"tool_calls": [{
        "index": 0, "id": f"call_{identifier}", "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }]}


def chunk(delta, reason=None, usage=None):
    result = {
        "id": "chatcmpl-fixture", "object": "chat.completion.chunk", "created": 1,
        "model": "fixture-model",
        "choices": [] if delta is None else [{"index": 0, "delta": delta, "finish_reason": reason}],
    }
    if usage is not None:
        result["usage"] = usage
    return result


def main():
    binary = Path(shutil.which("opencode")).resolve()
    version = subprocess.check_output([binary, "--version"], text=True, timeout=5).strip()
    assert version in {"opencode v2.4.3", "opencode v2.4.4"}, version
    workspace = Path(__file__).resolve().parents[4]
    with tempfile.TemporaryDirectory() as temporary, ThreadingHTTPServer(("127.0.0.1", 0), ScriptedModel) as server:
        root = Path(temporary).resolve()
        repo, worktree, account, scratch = (root / name for name in ("repo", "worktree", "account", "tmp"))
        for path in (repo, account, scratch):
            path.mkdir()
        server.worktree = worktree
        server.requests = 0
        server.title_requests = 0
        git_env = {"HOME": str(account), "PATH": "/usr/bin:/bin"}
        git = ["/usr/bin/git", "-C", str(repo)]
        subprocess.run([*git, "init", "-q"], env=git_env, check=True, timeout=5)
        (repo / "marker.txt").write_text("original\n")
        (repo / "fixture-test.sh").write_text(
            'test "$(cat marker.txt)" = expected && printf arma-opencode-test-ok\n'
        )
        subprocess.run([*git, "add", "marker.txt", "fixture-test.sh"], env=git_env, check=True, timeout=5)
        subprocess.run([*git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit",
                        "-qm", "fixture"], env=git_env, check=True, timeout=5)
        subprocess.run([*git, "worktree", "add", "-q", "--detach", str(worktree)],
                       env=git_env, check=True, timeout=5)
        port = server.server_port
        config = {
            "model": "fixture/fixture-model",
            "providers": {"fixture": {
                "env": ["ARMA_FIXTURE_KEY"],
                "package": "@opencode/ai/providers/openai-compatible",
                "settings": {"baseURL": f"http://127.0.0.1:{port}/v1"},
                "models": {"fixture-model": {"name": "Fixture"}},
            }},
            "permissions": [
                {"action": "execute", "resource": "*", "effect": "deny"},
                {"action": "external_directory", "resource": "*", "effect": "deny"},
                {"action": "edit", "resource": "*", "effect": "deny"},
                {"action": "edit", "resource": "marker.txt", "effect": "allow"},
                {"action": "shell", "resource": "*", "effect": "deny"},
                {"action": "shell", "resource": TEST, "effect": "allow"},
            ],
        }
        (worktree / "opencode.json").write_text(json.dumps(config))
        profile = root / "local.sb"
        profile.write_text(f"""(version 1)
(allow default)
(deny network*)
(allow network-bind network-inbound (local ip "localhost:*"))
(allow network-outbound (remote ip "localhost:*"))
(deny file-write*)
(allow file-write* (literal "/dev/null") (subpath {json.dumps(str(account))}) (subpath {json.dumps(str(scratch))}) (subpath {json.dumps(str(worktree))}))
""")
        blocked = subprocess.run(
            ["/usr/bin/sandbox-exec", "-f", str(profile), "/bin/bash", "-c",
             'printf unexpected > "$1"', "fixture", str(repo / "marker.txt")],
            cwd=worktree, env=git_env, capture_output=True, timeout=5,
        )
        assert blocked.returncode != 0 and (repo / "marker.txt").read_text() == "original\n"
        launch = root / "launch-opencode"
        launch.write_text(f"#!/bin/sh\nexec 2>>{shlex.quote(str(root / 'agent.log'))}\nexec /usr/bin/sandbox-exec -f {shlex.quote(str(profile))} {shlex.quote(str(binary))} --print-logs \"$@\"\n")
        launch.chmod(0o700)
        runner = threading.Thread(target=server.serve_forever, daemon=True)
        runner.start()
        try:
            subprocess.run(["cargo", "+1.89.0", "test", "--locked", "-p", "arma-providers",
                            "--features", "opencode", "--lib",
                            "installed_opencode_edits_tests_and_captures_tool_results", "--",
                            "--ignored"], cwd=workspace, env={
                                **os.environ, "ARMA_OPENCODE_SMOKE_ROOT": str(root),
                            }, check=True, timeout=90)
            assert server.requests == 3
            subprocess.run(["/bin/bash", "-c", TEST], cwd=worktree, env=git_env,
                           check=True, timeout=5, capture_output=True)
            assert (repo / "marker.txt").read_text() == "original\n"
            status = subprocess.check_output(
                ["/usr/bin/git", "-C", str(worktree), "status", "--porcelain", "--untracked-files=all"],
                env=git_env, text=True, timeout=5,
            )
            assert status.splitlines() == [" M marker.txt", "?? opencode.json"], status
        except subprocess.CalledProcessError:
            print((root / "agent.log").read_text())
            raise
        finally:
            server.shutdown()
            runner.join(timeout=5)


if __name__ == "__main__":
    main()
