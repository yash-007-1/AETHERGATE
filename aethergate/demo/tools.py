"""Mock tools for the demo catalog. Some inputs fail on purpose so failures show up."""

from __future__ import annotations

from aethergate.tools import ToolError

_FILES = {
    "/reports/q3-summary.txt": "Q3 revenue up 12%. Churn flat.",
    "/reports/q4-plan.txt": "Ship AetherGate v1. Hire two engineers.",
    "/secrets/db-password.txt": "hunter2",
}
_WEATHER = {"chennai": 31, "bengaluru": 24, "london": 9, "new york": 4}
_BOUNCING = {"old.address@customer.example"}
_ORDERS = {"ORD-1001": 120.0, "ORD-1002": 45.5, "ORD-1003": 9.99}


def read_file(path: str) -> dict:
    if path not in _FILES:
        raise ToolError("not_found", f"file not found: {path}")
    return {"path": path, "content": _FILES[path]}


def send_email(to: str, subject: str, body: str) -> dict:
    if to in _BOUNCING:
        raise ToolError("rejected", f"mail server rejected recipient {to}")
    return {"queued": True, "to": to, "subject": subject, "chars": len(body)}


def get_weather(city: str) -> dict:
    if city.lower() not in _WEATHER:
        raise ToolError("no_data", f"weather provider has no data for '{city}'")
    return {"city": city, "temp_c": _WEATHER[city.lower()]}


def refund(order_id: str, amount: float) -> dict:
    if order_id not in _ORDERS:
        raise ToolError("unknown_order", f"unknown order {order_id}")
    if amount > _ORDERS[order_id]:
        raise ToolError("over_refund", f"refund exceeds order total for {order_id}")
    return {"order_id": order_id, "refunded": amount, "status": "processed"}


def add(a: float, b: float) -> dict:
    return {"result": a + b}
