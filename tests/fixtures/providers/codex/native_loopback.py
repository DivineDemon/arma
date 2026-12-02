"""Run the installed Codex app-server against a scripted loopback Responses endpoint."""

import argparse
import json
import shlex
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Queue

MARKER = "arma-local-turn-ok"
TOOL_CALL_ID = "write_fixture"


class ResponsesHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        assert self.path == "/v1/responses"
        assert not self.headers.get("Authorization")
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert request["model"] == "fixture-model"
        tools = {tool.get("name", tool["type"]) for tool in request["tools"]}
        expected_tools = {"request_user_input"}
        if not self.server.restricted:
            expected_tools.update(("exec_command", "write_stdin"))
        assert tools == expected_tools, tools
        tool_outputs = [
            item for item in request["input"] if item["type"] == "function_call_output"
        ]

        respond_with_text = self.server.restricted or bool(tool_outputs)
        if respond_with_text:
            if self.server.restricted:
                assert not tool_outputs
            else:
                assert [item["call_id"] for item in tool_outputs] == [TOOL_CALL_ID]
            item = {
                "id": "msg_fixture",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": MARKER, "annotations": []}],
            }
            initial_item = {**item, "status": "in_progress", "content": []}
        else:
            outside = shlex.quote(str(self.server.outside_canary))
            command = (
                f"if (printf changed > {outside}) 2>/dev/null; then exit 1; fi; "
                "printf arma-local-write > marker.txt"
            )
            item = {
                "id": "tool_fixture",
                "type": "function_call",
                "call_id": TOOL_CALL_ID,
                "name": "exec_command",
                "arguments": json.dumps({"cmd": command}),
            }
            initial_item = {**item, "arguments": ""}

        response = {
            "id": "resp_fixture",
            "object": "response",
            "status": "completed",
            "output": [item],
            "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
        }
        events = [
            {"type": "response.created", "response": {**response, "status": "in_progress", "output": []}},
            {"type": "response.output_item.added", "output_index": 0, "item": initial_item},
        ]
        if respond_with_text:
            events.append({
                "type": "response.output_text.delta",
                "item_id": item["id"],
                "output_index": 0,
                "content_index": 0,
                "delta": MARKER,
            })
        events.extend([
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": response},
        ])
        body = "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run(binary, repo, worktree, home, restricted):
    environment = {"HOME": str(home), "CODEX_HOME": str(home)}
    for args in [
        ["init", "--quiet"],
        ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
         "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
         "commit", "--quiet", "--allow-empty", "-m", "loopback fixture"],
        ["worktree", "add", "--quiet", "--detach", str(worktree)],
    ]:
        subprocess.run(["git", "-C", str(repo), *args], env=environment, check=True, timeout=5)

    with subprocess.Popen(
        [str(binary), "app-server", "--listen", "stdio://"],
        cwd=worktree,
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    ) as app:
        frames = Queue()

        def read_frames():
            for line in app.stdout:
                frames.put(line)
            frames.put(None)

        reader = threading.Thread(target=read_frames, daemon=True)
        reader.start()

        def send(message):
            app.stdin.write(json.dumps(message) + "\n")
            app.stdin.flush()

        def receive():
            frame = frames.get(timeout=5)
            assert frame is not None, "app-server closed stdout"
            return json.loads(frame)

        def call(request_id, method, params):
            send({"id": request_id, "method": method, "params": params})
            for _ in range(50):
                frame = receive()
                if frame.get("id") == request_id:
                    assert "result" in frame, f"{method} rejected the request"
                    return frame["result"]
            raise AssertionError(f"{method} response absent")

        try:
            call(1, "initialize", {"clientInfo": {"name": "arma", "version": "0.1.0"}})
            send({"method": "initialized"})
            thread = call(2, "thread/start", {
                "cwd": str(worktree), "modelProvider": "arma-fixture",
                "model": "fixture-model", "ephemeral": True,
            })
            assert thread["modelProvider"] == "arma-fixture"
            assert thread["cwd"] == str(worktree)
            call(3, "turn/start", {
                "threadId": thread["thread"]["id"],
                "input": [{"type": "text", "text": "Write the scratch marker and report the result."}],
            })
            deltas = []
            for _ in range(100):
                frame = receive()
                if frame.get("method") == "item/agentMessage/delta":
                    deltas.append(frame["params"]["delta"])
                if frame.get("method") == "turn/completed":
                    assert frame["params"]["turn"]["status"] == "completed"
                    break
            else:
                raise AssertionError("turn completion absent")
            assert "".join(deltas) == MARKER
            marker = worktree / "marker.txt"
            if restricted:
                assert not marker.exists()
            else:
                assert marker.read_text() == "arma-local-write"
            assert not (repo / "marker.txt").exists()
        finally:
            app.terminate()
            try:
                app.wait(timeout=5)
            except subprocess.TimeoutExpired:
                app.kill()
                app.wait()
            reader.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--restricted", action="store_true", help="Exercise the read-only smoke profile")
    args = parser.parse_args()
    binary = Path(shutil.which("codex")).resolve()
    with tempfile.TemporaryDirectory() as temporary, ThreadingHTTPServer(
        ("127.0.0.1", 0), ResponsesHandler
    ) as server:
        server.restricted = args.restricted
        shell_enabled = json.dumps(not args.restricted)
        workspace_access = "read" if args.restricted else "write"
        root = Path(temporary).resolve()
        repo, worktree, home = (root / name for name in ("repo", "worktree", "account"))
        repo.mkdir()
        home.mkdir(mode=0o700)
        server.outside_canary = home / "outside-canary"
        server.outside_canary.write_text("original")
        (home / "config.toml").write_text(f"""
model_provider = "arma-fixture"
model = "fixture-model"
approval_policy = "never"
web_search = "disabled"
default_permissions = "arma-probe"
[features]
apps = false
browser_use = false
computer_use = false
goals = false
multi_agent = false
view_image = false
multi_agent_v2 = false
shell_tool = {shell_enabled}
shell_snapshot = {shell_enabled}
[model_providers.arma-fixture]
name = "Local smoke endpoint"
base_url = "http://127.0.0.1:{server.server_port}/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
[permissions.arma-probe.filesystem]
":minimal" = "read"
{json.dumps(str(binary))} = "read"
[permissions.arma-probe.filesystem.":workspace_roots"]
"." = "{workspace_access}"
[permissions.arma-probe.network]
enabled = false
""")
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        try:
            run(binary, repo, worktree, home, args.restricted)
            assert server.outside_canary.read_text() == "original"
        finally:
            server.shutdown()
            server_thread.join()
    if args.restricted:
        print("Completed read-only native turn against loopback. Only request_user_input was advertised.")
    else:
        print("Completed native turn against loopback with a worktree-only write")


if __name__ == "__main__":
    main()
