"""What the vendors' own programs say about a subscription. Nothing here reads a login or calls an API."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import re
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from praxis._shared import parse_aware_iso


@dataclass(frozen=True)
class Headroom:
    """What is left of a pool, in percent. A window the vendor did not report is None."""

    remaining_5h: float | None
    remaining_weekly: float | None
    reset_5h: float | None = None  # epoch seconds
    reset_weekly: float | None = None
    source: str = "exact"

    @property
    def remaining(self) -> float:
        return min(v for v in (self.remaining_5h, self.remaining_weekly, 100.0) if v is not None)

    def reset_above(self, floor: float) -> float | None:
        """When every window that is at or below ``floor`` has been reset; None if one of them did not say."""
        low = [reset for left, reset in ((self.remaining_5h, self.reset_5h), (self.remaining_weekly, self.reset_weekly))
               if left is not None and left <= floor]
        known = [reset for reset in low if reset is not None]
        return max(known) if known and len(known) == len(low) else None


class ProbeError(ValueError):
    pass


def agy_usage(raw: str) -> dict[str, Headroom]:
    """``agy usage --json`` by model group (``gemini``, ``3p``)."""
    try:
        groups = json.loads(raw)["command"]["data"]["groups"]
        found: dict[str, dict[str, tuple[float, float | None]]] = {}
        for bucket in (b for group in groups for b in group["buckets"]):
            name, _, _ = str(bucket["id"]).rpartition("-")
            window, left = bucket["window"], bucket["remaining_fraction"]
            if window not in ("5h", "weekly") or type(left) not in (int, float) or not 0 <= left <= 1:
                raise ProbeError("agy_usage_unreadable")
            reset = bucket.get("reset_time")
            found.setdefault(name, {})[window] = (
                left * 100.0, None if reset is None else parse_aware_iso(reset, "agy_usage_unreadable").timestamp())
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ProbeError("agy_usage_unreadable") from None
    if not found:
        raise ProbeError("agy_usage_unreadable")
    empty = (None, None)
    return {name: Headroom(windows.get("5h", empty)[0], windows.get("weekly", empty)[0],
                           windows.get("5h", empty)[1], windows.get("weekly", empty)[1]) for name, windows in found.items()}


_USED = re.compile(r"^\s*(Current session|Current week \(all models\)): (\d+(?:\.\d+)?)% used(.*)$", re.MULTILINE)


def claude_usage(raw: str, now: float) -> Headroom:
    """The result of ``claude -p "/usage" --output-format json``, which costs no turn."""
    try:
        text = json.loads(raw)["result"]
    except (ValueError, KeyError, TypeError):
        raise ProbeError("claude_usage_unreadable") from None
    windows = {m[1]: (max(0.0, 100.0 - float(m[2])), reset_in(m[3], now)) for m in _USED.finditer(str(text))}
    session, week = windows.get("Current session"), windows.get("Current week (all models)")
    if session is None or week is None:
        raise ProbeError("claude_usage_unreadable")
    return Headroom(session[0], week[0], session[1], week[1])


_CLOCK = re.compile(
    r"resets?\s+(?:at\s+)?(?:(?P<month>[A-Z][a-z]{2})[a-z]*\s+(?P<day>\d{1,2}),?\s+(?:at\s+)?)?"
    r"(?P<hour>\d{1,2})(?::(?P<minute>\d{2}))?\s*(?P<half>am|pm)(?:\s*\((?P<zone>[A-Za-z0-9_+/-]+)\))?", re.IGNORECASE)
_EPOCH = re.compile(r"\|(\d{10})\b")
_SPAN = re.compile(r"(?:resets?|refresh(?:es)?|try again)\s+(?:in|after)\s+((?:\d+(?:\.\d+)?\s*[dhms][a-z]*\s*)+)", re.IGNORECASE)
_PART = re.compile(r"(\d+(?:\.\d+)?)\s*([dhms])", re.IGNORECASE)
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_SECONDS: Mapping[str, int] = {"d": 86400, "h": 3600, "m": 60, "s": 1}


def reset_in(text: str, now: float) -> float | None:
    """The reset time a limit message or usage line names, as epoch seconds."""
    if epoch := _EPOCH.search(text):
        return float(epoch[1])
    if span := _SPAN.search(text):
        return now + sum(float(n) * _SECONDS[unit.lower()] for n, unit in _PART.findall(span[1]))
    clock = _CLOCK.search(text)
    if clock is None or not 1 <= int(clock["hour"]) <= 12:
        return None
    try:
        zone: Any = ZoneInfo(clock["zone"]) if clock["zone"] else timezone.utc
        here = datetime.fromtimestamp(now, zone)
        hour = int(clock["hour"]) % 12 + (12 if clock["half"].lower() == "pm" else 0)
        when = here.replace(hour=hour, minute=int(clock["minute"] or 0), second=0, microsecond=0)
        if clock["month"]:
            when = when.replace(month=_MONTHS.index(clock["month"].lower()) + 1, day=int(clock["day"]))
            if when < here - timedelta(days=180):  # "Jan 2", read in December
                when = when.replace(year=when.year + 1)
        elif when <= here:
            when += timedelta(days=1)
    except (ValueError, ZoneInfoNotFoundError):
        return None
    return when.timestamp()


_LIMITS = re.compile(
    r"hit your .{0,40}limit|usage limit|limit reached|rate[_ ]limited|QUOTA_EXHAUSTED|RESOURCE_EXHAUSTED|quota (?:exceeded|exhausted)"
    r"|out of (?:extra usage|usage credits)|monthly spend limit", re.IGNORECASE)


def limit_reached(text: str) -> bool:
    """Whether a program ended because the subscription is used up, not because something broke."""
    return _LIMITS.search(text) is not None
