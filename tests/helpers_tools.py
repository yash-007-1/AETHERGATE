"""Python tool functions used by the tests."""

import time


def echo(**kwargs):
    return kwargs


def slow(seconds: float):
    time.sleep(seconds)
    return {"slept": seconds}


def crash():
    raise RuntimeError("boom")


def not_json():
    return {1, 2, 3}


def big(size: int):
    return "x" * size


not_callable = 42
