"""Mock tools so the gateway can be run end to end without real backends.

Some inputs fail on purpose so downstream failures show up on the dashboard.
"""

from __future__ import annotations

from .tools import Param, Tool, ToolError, ToolRegistry

_FILES = {
    "/reports/q3-summary.txt": "Q3 revenue up 12%. Churn flat.",
    "/reports/q4-plan.txt": "Ship AetherGate v1. Hire two engineers.",
    "/secrets/db-password.txt": "hunter2",
}

_WEATHER = {"chennai": 31, "bengaluru": 24, "london": 9, "new york": 4}

_BOUNCING = {"old.address@customer.example"}

_ORDERS = {"ORD-1001": 120.0, "ORD-1002": 45.5, "ORD-1003": 9.99}


def _read_file(path: str) -> dict:
    if path not in _FILES:
        raise ToolError(f"file not found: {path}")
    return {"path": path, "content": _FILES[path]}


def _send_email(to: str, subject: str, body: str) -> dict:
    if to in _BOUNCING:
        raise ToolError(f"mail server rejected recipient {to}")
    return {"queued": True, "to": to, "subject": subject, "chars": len(body)}


def _get_weather(city: str) -> dict:
    key = city.lower()
    if key not in _WEATHER:
        raise ToolError(f"weather provider has no data for '{city}'")
    return {"city": city, "temp_c": _WEATHER[key]}


def _refund(order_id: str, amount: float) -> dict:
    if order_id not in _ORDERS:
        raise ToolError(f"payments API: unknown order {order_id}")
    if amount > _ORDERS[order_id]:
        raise ToolError(f"payments API: refund exceeds order total for {order_id}")
    return {"order_id": order_id, "refunded": amount, "status": "processed"}


def _add(a: float, b: float) -> dict:
    return {"result": a + b}


def default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(Tool(
        "files.read", "Read a file from the document store.",
        {"path": Param(str, description="Absolute path of the file")},
        _read_file,
    ))
    registry.register(Tool(
        "email.send", "Send an email.",
        {
            "to": Param(str, description="Recipient address"),
            "subject": Param(str),
            "body": Param(str),
        },
        _send_email,
    ))
    registry.register(Tool(
        "weather.get", "Current temperature for a city.",
        {"city": Param(str)},
        _get_weather,
    ))
    registry.register(Tool(
        "payments.refund", "Refund part or all of an order.",
        {"order_id": Param(str), "amount": Param(float, description="Amount in USD")},
        _refund,
    ))
    registry.register(Tool(
        "calculator.add", "Add two numbers.",
        {"a": Param(float), "b": Param(float)},
        _add,
    ))
    return registry
