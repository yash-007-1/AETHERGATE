"""Run the gateway: ``python -m aethergate [--demo] [--port 8000]``."""

from __future__ import annotations

import argparse
import logging

import uvicorn

from .app import create_app


def main() -> None:
    parser = argparse.ArgumentParser(prog="aethergate", description="Run the AetherGate server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--demo", action="store_true", help="seed sample agent traffic on startup")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    print(f"AetherGate dashboard: http://{args.host}:{args.port}/   API docs: http://{args.host}:{args.port}/docs")
    uvicorn.run(create_app(seed_demo=args.demo), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
