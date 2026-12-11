"""Command-line launcher for the WiGuard Runtime API."""

from __future__ import annotations

import argparse
from pathlib import Path

import uvicorn

from wiguard.api.app import DEFAULT_CORS_ORIGINS, create_app
from wiguard.config import apply_config_defaults, get, load_config
from wiguard.logging_setup import configure_logging
from wiguard.runtime.store import DEFAULT_STATE_PATH


def _preparse_config_path(argv: list[str] | None) -> Path | None:
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config", type=Path, default=None)
    args, _ = pre.parse_known_args(argv)
    return args.config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the WiGuard Runtime Store API")
    parser.add_argument("--config", type=Path, default=None, help="path to config.yaml (defaults to ./config.yaml if present)")
    parser.add_argument("--log-level", default="INFO", help="logging level (DEBUG, INFO, WARNING, ERROR)")
    parser.add_argument("--log-file", type=Path, default=None, help="optional log file path")
    parser.add_argument("--host", default="127.0.0.1", help="API bind host")
    parser.add_argument("--port", type=int, default=8765, help="API bind port")
    parser.add_argument("--state-path", type=Path, default=DEFAULT_STATE_PATH, help="SQLite runtime state path")
    parser.add_argument(
        "--evaluation-report",
        type=Path,
        default=None,
        help="optional wiguard-evaluate-dataset JSON report surfaced read-only by the API",
    )
    parser.add_argument(
        "--cors-origin",
        action="append",
        dest="cors_origins",
        default=None,
        help="allowed CORS origin; repeat for multiple origins",
    )
    file_config = load_config(_preparse_config_path(argv))
    apply_config_defaults(parser, file_config)
    args = parser.parse_args(argv)
    configure_logging(args.log_level, args.log_file)
    if args.cors_origins:
        cors_origins = tuple(args.cors_origins)
    else:
        configured = get(file_config, "api.cors_origins")
        cors_origins = tuple(configured) if isinstance(configured, list) and configured else DEFAULT_CORS_ORIGINS
    evaluation_report = Path(args.evaluation_report) if args.evaluation_report else None
    app = create_app(
        state_path=Path(args.state_path),
        cors_origins=cors_origins,
        evaluation_report_path=evaluation_report,
    )
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
