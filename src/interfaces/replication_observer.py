"""Hosted observer for continuous-sync environment transfers (Prometheus /metrics).

Uses the same operator-pinned environment execution manifest as the
environment-execution worker, but only opens the registered runtime of each
approved continuous-sync (method="cdc") transfer and calls maintain(): pumps a
relayed follow, reports slot risk and the follow retirement recommendation.
It never journals or runs a cutover step, and never retires anything.
"""

import json
import os
import signal
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MIN_INTERVAL = 15


def _refuse_journal(_event):
    raise RuntimeError("Replication observation never journals cutover steps")


def observed_transfers(compositions):
    from application.replication_observation import ObservedTransfer

    targets = []
    for composition in compositions:
        execution = composition.execution
        if execution.job.transfer.policy.method != "cdc":
            continue
        runtime = getattr(composition.effect, "runtime", None)
        if not callable(runtime):
            raise TypeError("Registered continuous-sync runtime required")

        @contextmanager
        def opener(runtime=runtime, execution=execution):
            with runtime(execution, guard=lambda: None, journal=_refuse_journal) as (transport, _flow):
                yield transport

        targets.append(ObservedTransfer(execution.job.id, execution.job.transfer, opener))
    return targets


def summary(observer):
    """One JSON line per transfer, without driver messages."""
    lines = []
    for label, snapshot in observer.snapshots.items():
        state = snapshot.get("state") or {}
        lines.append(
            json.dumps(
                {
                    "transfer": label,
                    "up": snapshot["up"],
                    "error": snapshot.get("error"),
                    "risk": {
                        d: state[d].get("risk")
                        for d in ("forward", "reverse")
                        if isinstance(state.get(d), dict)
                    },
                    "retire_due": bool(state.get("recommendation")),
                    "relayed_transactions": (state.get("relay") or {}).get("transactions"),
                },
                sort_keys=True,
            )
        )
    return lines


def serve(observer, host, port):
    class Metrics(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/metrics":
                self.send_error(404)
                return
            body = observer.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer((host, port), Metrics)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def run_replication_observer(args, parser):
    from application.replication_observation import ReplicationObserver
    from interfaces.environment_execution_registration import (
        compose_environment_executions,
        environment_execution_entry_points,
        load_environment_execution_manifest,
        verify_environment_execution_descriptor,
        verify_environment_execution_provider,
    )
    from interfaces.environment_execution_worker import _reject_other_worker_options

    try:
        _reject_other_worker_options(args)
        workspace = os.environ.get("SKY_STATE_WORKSPACE", "team")
        manifest = load_environment_execution_manifest(args.environment_execution_config, workspace=workspace)
        (entry_point,) = environment_execution_entry_points(manifest.provider)
        verify_environment_execution_provider(manifest, entry_point)
        verify_environment_execution_descriptor(manifest, entry_point)
        if not 1 <= args.metrics_port <= 65535 or args.metrics_host not in {
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "::",
        }:
            raise ValueError("Bounded metrics listener required")
    except Exception:  # noqa: BLE001 -- provider/config diagnostics can contain private paths
        parser.error("Invalid reviewed environment manifest or metrics listener for the replication observer")
    if args.check_config:
        print(
            "Replication observer configuration valid; provider code, AWS and DB were not called", flush=True
        )
        return
    try:
        observer = ReplicationObserver(observed_transfers(compose_environment_executions(manifest)))
    except Exception:  # noqa: BLE001
        parser.exit(1, "No registered continuous-sync transfer to observe, or its composition is invalid.\n")
    if args.once:
        observer.observe_once()
        lines = summary(observer)
        print("\n".join(lines), flush=True)
        if any(json.loads(line)["up"] == 0 for line in lines):
            parser.exit(1, "Replication observation failed; inspect the registered runtime.\n")
        return
    server = serve(observer, args.metrics_host, args.metrics_port)
    stop = threading.Event()
    previous = {value: signal.getsignal(value) for value in (signal.SIGTERM, signal.SIGINT)}
    try:
        for value in previous:
            signal.signal(value, lambda *_: stop.set())
        while not stop.is_set():
            observer.observe_once()
            for line in summary(observer):
                print(line, flush=True)
            stop.wait(max(MIN_INTERVAL, args.interval))
    finally:
        server.shutdown()
        for value, handler in previous.items():
            signal.signal(value, handler)
