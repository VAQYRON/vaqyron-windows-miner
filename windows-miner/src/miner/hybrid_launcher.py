"""Isolated hybrid CLI; it never falls through to legacy runtime commands."""

from __future__ import annotations

import argparse
import sys


def run_hybrid_command(
    command: str,
    *,
    network: str,
    program_files: str,
    program_data: str,
    output_stream=None,
    authorized_start_bootstrap=None,
) -> int:
    output = output_stream if output_stream is not None else sys.stdout
    try:
        from config.hybrid_runtime import build_hybrid_runtime_configuration
        from config.network_profiles import require_activation_allowed
        from miner.hybrid_runtime_provider import compose_hybrid_offline_runtime

        configuration = build_hybrid_runtime_configuration(
            network,
            program_files_root=program_files,
            program_data_root=program_data,
        )
        composition = compose_hybrid_offline_runtime(configuration)
    except ImportError as exc:
        print(
            "HYBRID_CONFIG=REJECTED: hybrid runtime modules are unavailable: "
            f"{exc}",
            file=output,
        )
        return 2
    except (TypeError, ValueError) as exc:
        print(f"HYBRID_CONFIG=REJECTED: {exc}", file=output)
        return 2

    if command == "validate-config":
        print(
            "HYBRID_CONFIG=VALID "
            f"NETWORK={configuration.network.name} "
            f"GENESIS={configuration.network.genesis_hash} "
            f"READINESS={composition.readiness_state.upper()} "
            "ACTIVATION=DISABLED LIVE_OPERATIONS=NOT_PERFORMED",
            file=output,
        )
        return 0
    if command == "start":
        try:
            require_activation_allowed(configuration.network.name)
        except PermissionError as exc:
            print(f"HYBRID_START=REJECTED: {exc}", file=output)
            return 2
        if authorized_start_bootstrap is not None:
            try:
                lifecycle = authorized_start_bootstrap(configuration)
                lifecycle.start()
                print("HYBRID_START=AUTHORIZED", file=output)
                return 0
            except Exception as exc:
                print(
                    f"HYBRID_START=REJECTED: {type(exc).__name__}",
                    file=output,
                )
                return 3
        print(
            "HYBRID_START=REJECTED: activation boundaries are not ready; "
            "committed installer authorization and native Windows service, "
            "broker, credential and RPC verification are required",
            file=output,
        )
        return 2
    raise ValueError("Unsupported hybrid command")


def main(argv: list[str] | None = None, *, output_stream=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m miner.hybrid_launcher")
    parser.add_argument("command", choices=("validate-config", "start"))
    parser.add_argument("--network", required=True)
    parser.add_argument("--program-files", required=True)
    parser.add_argument("--program-data", required=True)
    arguments = parser.parse_args(argv)
    return run_hybrid_command(
        arguments.command,
        network=arguments.network,
        program_files=arguments.program_files,
        program_data=arguments.program_data,
        output_stream=output_stream,
    )
