"""Transparent stdio MCP proxy with policy enforcement and signed auditing."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from .crypto import load_private_key, save_keypair
from .identity import UNVERIFIED, IdentityError, IdentityVerifier, VerifiedIdentity
from .ledger import (
    ACTION_CALL,
    ACTION_REJECTED,
    ACTION_RESULT,
    OUTCOME_ERROR,
    OUTCOME_SERVER_EXIT,
    OUTCOME_SUCCESS,
    OUTCOME_TIMEOUT,
    AuditLedger,
)
from .policy import Decision, PolicyEngine, Rule


@dataclass(frozen=True)
class PendingCall:
    request_id: object
    call_id: str
    actor: str
    identity_ref: str
    tool: str
    arguments: dict
    rule_id: str | None
    policy_ref: str | None
    trace_id: str
    server_id: str
    deadline: float


_RULE_KEYS = {"id", "effect", "actor", "tool", "reason"}
_POLICY_KEYS = {"rules", "default_reason"}


def load_policy(
    path: str | None,
    backend: str = "builtin",
    opa_url: str | None = None,
):
    """Load built-in JSON/YAML rules or a native Cedar/OPA backend."""
    if backend == "cedar":
        if path is None:
            raise ValueError("--policy is required for the Cedar backend")
        from .policy_backends import CedarPolicyEngine

        return CedarPolicyEngine(path)
    if backend == "opa":
        if not opa_url:
            raise ValueError("--opa-url is required for the OPA backend")
        from .policy_backends import OPAPolicyEngine

        return OPAPolicyEngine(opa_url)
    if backend != "builtin":
        raise ValueError(f"unknown policy backend: {backend}")
    if path is None:
        # There is no audit-only mode: without a policy nothing may run.
        raise ValueError(
            "a policy is required: pass --policy with a JSON or YAML rule file, "
            "or choose the Cedar or OPA backend"
        )

    policy_path = Path(path)
    policy_bytes = policy_path.read_bytes()
    if policy_path.suffix.lower() in {".yaml", ".yml"}:
        data = _load_yaml_without_duplicates(policy_bytes) or {}
    else:
        data = json.loads(policy_bytes.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    if not isinstance(data, dict):
        raise ValueError("policy document must be an object")
    unknown = sorted(set(data) - _POLICY_KEYS)
    if unknown:
        raise ValueError(f"policy document has unknown keys {unknown}")
    policy_ref = "sha256:" + hashlib.sha256(policy_bytes).hexdigest()
    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError("policy rules must be a list")
    rules = []
    for raw in raw_rules:
        if not isinstance(raw, dict):
            raise ValueError("each policy rule must be an object")
        name = raw.get("id", "<unknown>")
        unknown = sorted(set(raw) - _RULE_KEYS)
        if unknown:
            # A condition that is silently ignored would widen the rule.
            raise ValueError(
                f"rule {name!r} has unknown keys {unknown}: built-in rules match "
                "actor and tool only; use the Cedar or OPA backend to match arguments"
            )
        for key in ("id", "actor", "tool", "reason"):
            if key in raw and not isinstance(raw[key], str):
                raise ValueError(f"rule {name!r}: {key} must be text")
        for key in ("actor", "tool"):
            value = raw.get(key, "*")
            if "*" in value and value != "*":
                # "delete_*" would be matched literally and so never match.
                raise ValueError(
                    f"rule {name!r}: {key} {value!r} is not supported; "
                    'use an exact name, or "*" alone to match everything'
                )
        effect = raw.get("effect")
        if effect not in {"allow", "deny"}:
            raise ValueError(f"rule {name!r} has invalid effect {effect!r}")
        rules.append(
            Rule(
                id=raw["id"],
                effect=effect,
                actor=raw.get("actor", "*"),
                tool=raw.get("tool", "*"),
                reason=raw.get("reason", ""),
            )
        )
    return PolicyEngine(
        rules=rules,
        default_reason=data.get("default_reason", "no matching allow rule (default deny)"),
        policy_ref=policy_ref,
    )


def open_ledger(ledger_path: str, private_key_path: str, public_key_path: str) -> AuditLedger:
    private_path = Path(private_key_path)
    public_path = Path(public_key_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)

    if private_path.exists():
        key = load_private_key(str(private_path))
        if not public_path.exists():
            save_keypair(key, str(private_path), str(public_path))
    else:
        from .crypto import generate_keypair

        key = generate_keypair()
        save_keypair(key, str(private_path), str(public_path))
    return AuditLedger(ledger_path, key)


def _load_yaml_without_duplicates(text: bytes):
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        keys = [loader.construct_object(key, deep=deep) for key, _ in node.value]
        if len(set(map(repr, keys))) != len(keys):
            raise ValueError("policy file repeats a key")
        return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    return yaml.load(text, Loader=Loader)  # noqa: S506 - Loader is a SafeLoader subclass


# How long a timed-out request id stays reserved, so a late result cannot be
# taken for the answer to a newer call that reuses the id.
LATE_RESULT_GRACE_SECONDS = 3600.0


class _Rejected(Exception):
    """A client message that must not reach the server."""

    def __init__(self, code: int, reason: str):
        self.code = code
        self.reason = reason
        super().__init__(reason)


def _no_duplicate_keys(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        # Two parsers may disagree on which value wins, so refuse outright.
        raise ValueError("duplicate object key")
    return result


def _no_constants(name: str) -> None:
    raise ValueError(f"{name} is not valid JSON")


def _finite_float(text: str) -> float:
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("number is out of range")  # 1e999 would be sent on as Infinity.
    return value


def _parse(line: str) -> object:
    return json.loads(
        line,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_no_constants,
        parse_float=_finite_float,
    )


def _id_key(request_id: object) -> str | None:
    """A lookup key for a JSON-RPC id, or None if the id is not acceptable.

    1, 1.0 and 1e0 are one id: a server with a single number type answers all
    three as 1. A fractional id has no such stable form and is refused.
    """
    if isinstance(request_id, bool) or not isinstance(request_id, (str, int, float)):
        return None
    if isinstance(request_id, float):
        if not request_id.is_integer():
            return None
        request_id = int(request_id)
    return json.dumps(request_id)


def _tool_error(request_id: object, text: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": True},
    }


class MCPProxy:
    """Checks every client message, and records each decision before acting on it.

    An allowed call gets two signed entries: the decision, written and synced
    before the call is forwarded, and the outcome (success, error, timeout or
    server exit). An allowed call with no outcome entry normally means the proxy
    itself stopped while the call was in flight.
    """

    def __init__(
        self,
        policy: PolicyEngine,
        ledger: AuditLedger,
        actor: str,
        server_id: str = "mcp-server",
        identity: VerifiedIdentity | None = None,
        call_timeout: float = 120.0,
    ):
        if identity is not None and identity.actor != actor:
            raise ValueError("actor does not match the verified identity")
        if not call_timeout > 0:
            raise ValueError("call timeout must be greater than zero")
        self.policy = policy
        self.ledger = ledger
        self.actor = actor
        self.server_id = server_id
        self.identity = identity
        self.identity_ref = identity.identity_ref if identity is not None else UNVERIFIED
        self.call_timeout = call_timeout
        self._pending: dict[str, PendingCall] = {}
        self._late: dict[str, float] = {}  # timed-out ids -> when the id is free again
        self._other: set[str] = set()  # ids of forwarded requests that are not tool calls
        self._child: subprocess.Popen | None = None
        self.client_gone = threading.Event()
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._server_write_lock = threading.Lock()

    # -- output ------------------------------------------------------------
    def _to_client(self, stream: TextIO, text: str) -> None:
        """Write to the client. Never raises: a client that is gone ends the session."""
        try:
            with self._write_lock:
                stream.write(text)
                stream.flush()
        except (OSError, ValueError):
            if not self.client_gone.is_set():
                self.client_gone.set()
                print("obsigno: the client is not reading answers; stopping the MCP server", file=sys.stderr)
                child = self._child
                if child is not None and child.poll() is None:
                    child.terminate()  # Open calls are then closed as server_exit.

    def _write_json(self, stream: TextIO, message: dict) -> None:
        self._to_client(stream, json.dumps(message, separators=(",", ":")) + "\n")

    def _forward(self, server_stdin: TextIO, message: dict) -> None:
        # Re-serialized, so the server parses exactly what was checked.
        with self._server_write_lock:
            server_stdin.write(json.dumps(message, separators=(",", ":")) + "\n")
            server_stdin.flush()

    def _record(self, **fields) -> dict:
        return self.ledger.append(
            actor=self.actor, identity_ref=self.identity_ref, server_id=self.server_id, **fields
        )

    def _reject(
        self,
        client_stdout: TextIO,
        request_id: object,
        tool: str,
        rejected: _Rejected,
        raw: str | bytes,
    ) -> None:
        """Record a refused message and answer with a JSON-RPC error."""
        raw_bytes = raw if isinstance(raw, bytes) else raw.encode("utf-8", "surrogatepass")
        try:
            self._record(
                tool=tool,
                decision="deny",
                reason=rejected.reason,
                action=ACTION_REJECTED,
                rule_id="protocol",
                params={"message_sha256": hashlib.sha256(raw_bytes).hexdigest()},
            )
        except Exception as exc:  # Still refused; the refusal is the safe outcome.
            print(f"obsigno: could not record a rejected message: {exc}", file=sys.stderr)
        self._write_json(
            client_stdout,
            {
                "jsonrpc": "2.0",
                "id": request_id if _id_key(request_id) is not None else None,
                "error": {"code": rejected.code, "message": f"Rejected by obsigno: {rejected.reason}"},
            },
        )

    # -- client to server --------------------------------------------------
    def handle_client_line(
        self, line: str | bytes, server_stdin: TextIO, client_stdout: TextIO
    ) -> None:
        if not line.strip():
            return
        if self.client_gone.is_set():
            return  # Nobody is reading answers, so nothing more is run.
        try:
            if isinstance(line, bytes):
                line = line.decode("utf-8")  # Strict: bad bytes are refused, not guessed.
            message = _parse(line)
        except (ValueError, RecursionError):
            self._reject(
                client_stdout, None, "<unparseable>",
                _Rejected(-32700, "message is not valid JSON"), line,
            )
            return
        if isinstance(message, list):
            self._reject(
                client_stdout, None, "<batch>",
                _Rejected(-32600, "JSON-RPC batches are not accepted"), line,
            )
            return
        if not isinstance(message, dict):
            self._reject(
                client_stdout, None, "<invalid>",
                _Rejected(-32600, "message is not a JSON-RPC object"), line,
            )
            return

        method = message.get("method")
        if method is None:  # The client's answer to a request from the server.
            self._forward_or_note(server_stdin, message)
            return
        if not isinstance(method, str):
            self._reject(
                client_stdout, None, "<invalid>",
                _Rejected(-32600, "method must be text"), line,
            )
            return
        request_id = message.get("id")
        is_call = method == "tools/call"
        label = "<tools/call>" if is_call else "<request>"
        try:
            if request_id is not None:
                key = _id_key(request_id)
                if key is None:
                    raise _Rejected(-32600, "request id must be a string or a whole number")
                with self._lock:
                    busy = key in self._pending or key in self._late or key in self._other
                if busy:
                    # A second request on this id would be mistaken for the first.
                    raise _Rejected(-32600, "request id is already in flight")
            if not is_call:
                if request_id is not None:
                    with self._lock:
                        self._other.add(key)  # Its answer must not be taken for a tool result.
                self._forward_or_note(server_stdin, message)
                return
            if request_id is None:
                raise _Rejected(-32600, "tools/call without a request id is not accepted")
            params = message.get("params")
            if not isinstance(params, dict):
                raise _Rejected(-32602, "tools/call params must be an object")
            tool = params.get("name")
            if not isinstance(tool, str) or not tool:
                raise _Rejected(-32602, "tools/call needs a tool name")
            label = tool
            arguments = params.setdefault("arguments", {})
            if not isinstance(arguments, dict):
                raise _Rejected(-32602, "tools/call arguments must be an object")
            metadata = params.setdefault("_meta", {})
            if not isinstance(metadata, dict):
                raise _Rejected(-32602, "tools/call _meta must be an object")
        except _Rejected as rejected:
            self._reject(client_stdout, request_id, label, rejected, line)
            return

        trace_id = str(metadata.get("obsigno/trace_id") or uuid.uuid4().hex)
        metadata["obsigno/trace_id"] = trace_id
        metadata["obsigno/server_id"] = self.server_id
        call_id = uuid.uuid4().hex
        decision = self._decide(tool, arguments)
        policy_ref = decision.policy_ref or getattr(self.policy, "policy_ref", None)
        fields = {
            "tool": tool,
            "params": arguments,
            "trace_id": trace_id,
            "call_id": call_id,
            "rule_id": decision.rule_id,
            "policy_ref": policy_ref,
        }
        if decision.allow is not True:
            try:
                self._record(decision="deny", reason=decision.reason, action=ACTION_CALL, **fields)
            except Exception as exc:  # Still denied; the denial is the safe outcome.
                print(f"obsigno: could not record a denial: {exc}", file=sys.stderr)
            self._write_json(
                client_stdout,
                _tool_error(request_id, f"Denied by obsigno policy: {decision.reason}"),
            )
            return

        # The decision is on disk before the server sees the call.
        try:
            self._record(decision="allow", reason=decision.reason, action=ACTION_CALL, **fields)
        except Exception as exc:
            print(f"obsigno: audit record failed, call not forwarded: {exc}", file=sys.stderr)
            self._write_json(
                client_stdout,
                _tool_error(request_id, "Not run by obsigno: the audit record could not be written"),
            )
            return
        pending = PendingCall(
            request_id=request_id,
            call_id=call_id,
            actor=self.actor,
            identity_ref=self.identity_ref,
            tool=tool,
            arguments=arguments,
            rule_id=decision.rule_id,
            policy_ref=policy_ref,
            trace_id=trace_id,
            server_id=self.server_id,
            deadline=time.monotonic() + self.call_timeout,
        )
        with self._lock:
            self._pending[key] = pending
        try:
            self._forward(server_stdin, message)
        except (OSError, ValueError):
            with self._lock:
                still_open = self._pending.pop(key, None)
            if still_open is not None:
                self._close(
                    still_open, OUTCOME_SERVER_EXIT,
                    "the MCP server was not reachable", client_stdout,
                    answer="Not completed: the MCP server was not reachable",
                )

    def _forward_or_note(self, server_stdin: TextIO, message: dict) -> None:
        try:
            self._forward(server_stdin, message)
        except (OSError, ValueError) as exc:
            print(f"obsigno: MCP server is not reachable: {exc}", file=sys.stderr)

    def _decide(self, tool: str, arguments: dict) -> Decision:
        if self.identity is not None:
            try:
                self.identity.check()
            except IdentityError as exc:
                return Decision(False, f"identity not verified: {exc}", "identity-error")
        try:
            decision = self.policy.evaluate(self.actor, tool, arguments)
        except Exception as exc:  # A policy that cannot answer is a denial.
            return Decision(
                False, f"policy evaluation failed closed: {type(exc).__name__}", "policy-error"
            )
        if not isinstance(decision, Decision) or not isinstance(decision.allow, bool):
            return Decision(False, "policy returned a malformed decision", "policy-error")
        return decision

    # -- outcomes ----------------------------------------------------------
    def _close(
        self,
        pending: PendingCall,
        outcome: str,
        reason: str,
        client_stdout: TextIO,
        result: object = None,
        answer: str | None = None,
    ) -> bool:
        """Record what happened to an allowed call. False if it could not be recorded."""
        try:
            self._record(
                tool=pending.tool,
                decision="allow",
                reason=reason,
                action=ACTION_RESULT,
                outcome=outcome,
                params=pending.arguments,
                result=result,
                trace_id=pending.trace_id,
                call_id=pending.call_id,
                rule_id=pending.rule_id,
                policy_ref=pending.policy_ref,
            )
        except Exception as exc:
            print(f"obsigno: outcome record failed, result withheld: {exc}", file=sys.stderr)
            self._write_json(
                client_stdout,
                _tool_error(
                    pending.request_id,
                    "Withheld by obsigno: the outcome could not be recorded",
                ),
            )
            return False
        if answer is not None:
            self._write_json(client_stdout, _tool_error(pending.request_id, answer))
        return True

    def handle_server_line(self, line: str, client_stdout: TextIO) -> None:
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            # It could be a tool result, and an unrecorded result must not get
            # through. A call waiting on it is closed as a timeout.
            if line.strip():
                print("obsigno: dropped a line from the MCP server that is not valid JSON", file=sys.stderr)
            return
        if isinstance(message, list):
            # Requests are never batched, so a batch cannot be a valid answer.
            print("obsigno: dropped a JSON-RPC batch from the MCP server", file=sys.stderr)
            return

        pending = None
        is_response = (
            isinstance(message, dict)
            and "method" not in message
            and ("result" in message or "error" in message)
        )
        if is_response:
            key = _id_key(message.get("id"))
            if key is not None:
                with self._lock:
                    if key in self._late:
                        del self._late[key]
                        print("obsigno: dropped a result that arrived after its timeout", file=sys.stderr)
                        return
                    pending = self._pending.pop(key, None)
                    self._other.discard(key)
        if pending is not None:
            if "error" in message:
                outcome, reason, result = OUTCOME_ERROR, "the MCP server returned an error", {"error": message["error"]}
            else:
                result = message["result"]
                failed = isinstance(result, dict) and result.get("isError") is True
                outcome = OUTCOME_ERROR if failed else OUTCOME_SUCCESS
                reason = "the tool reported an error" if failed else "completed"
            if not self._close(pending, outcome, reason, client_stdout, result=result):
                return
        self._to_client(client_stdout, line)

    def expire_overdue(self, client_stdout: TextIO, now: float | None = None) -> int:
        """Close every call past its deadline. Returns how many were closed."""
        current = time.monotonic() if now is None else now
        with self._lock:
            for key in [key for key, free_at in self._late.items() if free_at <= current]:
                del self._late[key]
            overdue = [key for key, call in self._pending.items() if call.deadline <= current]
            calls = [self._pending.pop(key) for key in overdue]
            self._late.update((key, current + LATE_RESULT_GRACE_SECONDS) for key in overdue)
        for call in calls:
            text = f"no result within {self.call_timeout:g} seconds"
            self._close(
                call, OUTCOME_TIMEOUT, text, client_stdout,
                answer=f"Stopped waiting by obsigno: {text}",
            )
        return len(calls)

    def server_exited(self, client_stdout: TextIO) -> int:
        """Close every open call after the MCP server has gone away."""
        with self._lock:
            calls = list(self._pending.values())
            self._pending.clear()
        for call in calls:
            self._close(
                call, OUTCOME_SERVER_EXIT, "the MCP server exited before answering", client_stdout,
                answer="Not completed: the MCP server exited before answering",
            )
        return len(calls)

    def run(self, server_command: list[str]) -> int:
        child = subprocess.Popen(
            server_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",  # Bad bytes from the server must not stop the reader.
            bufsize=1,
        )
        assert child.stdin is not None and child.stdout is not None
        self._child = child
        stopped = threading.Event()

        def guarded(step, *args) -> None:
            try:
                step(*args)
            except Exception as exc:  # One bad message must not stop the recording.
                print(f"obsigno: internal error, continuing: {type(exc).__name__}: {exc}", file=sys.stderr)

        def read_server() -> None:
            try:
                for line in child.stdout:
                    guarded(self.handle_server_line, line, sys.stdout)
            finally:
                # Covers a crash while the client is still connected.
                guarded(self.server_exited, sys.stdout)

        def watch_deadlines() -> None:
            while not stopped.wait(min(1.0, self.call_timeout / 4)):
                guarded(self.expire_overdue, sys.stdout)

        output_thread = threading.Thread(target=read_server, name="obsigno-server-output")
        watchdog = threading.Thread(target=watch_deadlines, name="obsigno-deadlines", daemon=True)
        output_thread.start()
        watchdog.start()
        try:
            for line in sys.stdin.buffer:  # Bytes, so bad encodings are refused and recorded.
                self.handle_client_line(line, child.stdin, sys.stdout)
                if self.client_gone.is_set():
                    break
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass
        return_code = child.wait()
        output_thread.join()
        stopped.set()
        watchdog.join()
        return return_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="obsigno-mcp",
        description="Run an MCP server behind obsigno's policy and signed audit proxy",
    )
    parser.add_argument("--ledger", default=".obsigno/audit.jsonl")
    parser.add_argument("--private-key", default=".obsigno/private_key.pem")
    parser.add_argument("--public-key", default=".obsigno/public_key.pem")
    parser.add_argument("--policy", help="JSON, YAML, or Cedar policy file")
    parser.add_argument(
        "--policy-backend",
        choices=("builtin", "cedar", "opa"),
        default="builtin",
        help="policy evaluator (default: built-in JSON rules)",
    )
    parser.add_argument(
        "--opa-url",
        help="OPA Data API URL, e.g. http://opa:8181/v1/data/obsigno/decision",
    )
    parser.add_argument(
        "--identity-token",
        help="file holding a signed identity token (see obsigno-identity); the actor is taken from it",
    )
    parser.add_argument(
        "--identity-key",
        help="public key of the identity authority that signed --identity-token",
    )
    parser.add_argument(
        "--actor",
        help="actor name; must match the identity token, or be used with --insecure-unverified-actor",
    )
    parser.add_argument(
        "--insecure-unverified-actor",
        action="store_true",
        help="accept --actor without proof; every entry is then signed as identity 'unverified'",
    )
    parser.add_argument(
        "--call-timeout",
        type=float,
        default=120.0,
        help="seconds to wait for a tool result before recording a timeout (default: 120)",
    )
    parser.add_argument(
        "--server-id",
        default="mcp-server",
        help="stable identity written into each signed event for cross-server correlation",
    )
    parser.add_argument("server", nargs=argparse.REMAINDER, help="MCP server command after --")
    return parser


def resolve_identity(args: argparse.Namespace, ledger_public_pem: bytes):
    """Return (actor, verified identity or None), or raise ValueError.

    ledger_public_pem is the public half of the key the ledger really signs with.
    """
    if args.identity_token or args.identity_key:
        if not (args.identity_token and args.identity_key):
            raise ValueError("--identity-token and --identity-key must be given together")
        if args.insecure_unverified_actor:
            raise ValueError("--insecure-unverified-actor cannot be combined with an identity token")
        authority = Path(args.identity_key).read_bytes()
        if _same_key(authority, ledger_public_pem):
            raise ValueError("the identity key must not be the ledger signing key")
        try:
            identity = IdentityVerifier.from_file(args.identity_key).verify(
                Path(args.identity_token).read_text(encoding="utf-8"), args.server_id
            )
        except IdentityError as exc:
            raise ValueError(str(exc)) from exc
        if args.actor is not None and args.actor != identity.actor:
            raise ValueError("--actor does not match the identity token")
        return identity.actor, identity
    if not args.insecure_unverified_actor:
        raise ValueError(
            "a verified identity is required: pass --identity-token and --identity-key, "
            "or accept an unverified name with --insecure-unverified-actor"
        )
    if not args.actor:
        raise ValueError("--insecure-unverified-actor needs --actor")
    return args.actor, None


def _same_key(first_pem: bytes, second_pem: bytes) -> bool:
    from cryptography.hazmat.primitives import serialization

    def raw(pem: bytes) -> bytes:
        return serialization.load_pem_public_key(pem).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    return raw(first_pem) == raw(second_pem)


def main() -> None:
    args = build_parser().parse_args()
    server_command = args.server
    if server_command and server_command[0] == "--":
        server_command = server_command[1:]
    if not server_command:
        raise SystemExit("missing MCP server command; pass it after --")

    try:
        policy = load_policy(
            args.policy,
            backend=args.policy_backend,
            opa_url=args.opa_url,
        )
        ledger = open_ledger(args.ledger, args.private_key, args.public_key)
        from cryptography.hazmat.primitives import serialization

        signing_public = ledger.signing_public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        actor, identity = resolve_identity(args, signing_public)
        proxy = MCPProxy(
            policy,
            ledger,
            actor,
            server_id=args.server_id,
            identity=identity,
            call_timeout=args.call_timeout,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise SystemExit(f"configuration error: {exc}") from exc

    raise SystemExit(proxy.run(server_command))


if __name__ == "__main__":
    main()
