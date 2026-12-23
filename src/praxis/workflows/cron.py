"""Five-field schedules in a time zone, with stated rules for the days on which the clocks change.

- A time that the change to summer time leaves out runs as much later as the clocks jumped.
- A time that comes twice when summer time ends runs once, the first time.
- With ``*`` in the hour field a schedule follows real time: it leaves nothing out and runs in both hours.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

_FIELDS = (("minute", 0, 59), ("hour", 0, 23), ("day", 1, 31), ("month", 1, 12), ("weekday", 0, 7))
_HORIZON_DAYS = 366 * 8 + 2  # 29 February can be eight years away


class ScheduleError(ValueError):
    pass


def _numbers(text: str, low: int, high: int) -> frozenset[int]:
    found: set[int] = set()
    for part in text.split(","):
        span, _, step_text = part.partition("/")
        if "/" in part and not (step_text.isascii() and step_text.isdigit() and int(step_text) > 0):
            raise ScheduleError("invalid_schedule")
        first, dash, last = span.partition("-")
        if span == "*":
            start, end = low, high
        elif first.isascii() and first.isdigit() and (not dash or (last.isascii() and last.isdigit())):
            start = int(first)
            end = int(last) if dash else (high if step_text else start)
        else:
            raise ScheduleError("invalid_schedule")
        if not low <= start <= end <= high:
            raise ScheduleError("invalid_schedule")
        found.update(range(start, end + 1, int(step_text or 1)))
    return frozenset(found)


@dataclass(frozen=True)
class Schedule:
    text: str
    zone: ZoneInfo
    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]
    every_hour: bool
    either_day: bool  # like cron: with both day fields given, one of them is enough

    @classmethod
    def parse(cls, text: str, time_zone: str) -> "Schedule":
        parts = text.split() if isinstance(text, str) and len(text) <= 200 else []
        if len(parts) != len(_FIELDS):
            raise ScheduleError("invalid_schedule")
        try:
            zone = ZoneInfo(time_zone)
        except (ValueError, OSError, TypeError, KeyError):  # ZoneInfoNotFoundError is a KeyError
            raise ScheduleError("unknown_time_zone") from None
        minute, hour, day, month, weekday = (_numbers(p, low, high) for p, (_, low, high) in zip(parts, _FIELDS))
        schedule = cls(
            text, zone, minute, hour, day, month, frozenset(d % 7 for d in weekday), parts[1] == "*",
            not parts[2].startswith("*") and not parts[4].startswith("*"),
        )
        if schedule.after(datetime(2024, 1, 1, tzinfo=timezone.utc)) is None:
            raise ScheduleError("schedule_never_runs")
        return schedule

    def _on(self, day: date) -> bool:
        if day.month not in self.months:
            return False
        by_day, by_weekday = day.day in self.days, day.isoweekday() % 7 in self.weekdays
        return by_day or by_weekday if self.either_day else by_day and by_weekday

    def _instants(self, day: date) -> list[datetime]:
        found = set()
        for hour in self.hours:
            for minute in self.minutes:
                local = datetime.combine(day, time(hour, minute), self.zone)
                first = local.astimezone(timezone.utc)
                exists = first.astimezone(self.zone).replace(tzinfo=None) == local.replace(tzinfo=None)
                if exists or not self.every_hour:
                    found.add(first)
                if exists and self.every_hour:
                    found.add(local.replace(fold=1).astimezone(timezone.utc))
        return sorted(found)

    def between(self, start: datetime, end: datetime) -> Iterator[datetime]:
        """The instants after ``start`` up to ``end``, in order."""
        day = start.astimezone(self.zone).date() - timedelta(days=1)
        last = end.astimezone(self.zone).date() + timedelta(days=1)
        previous = start
        while day <= last:
            if self._on(day):
                for instant in self._instants(day):
                    if previous < instant <= end:
                        previous = instant
                        yield instant
            day += timedelta(days=1)

    def after(self, start: datetime) -> datetime | None:
        return next(self.between(start, start + timedelta(days=_HORIZON_DAYS)), None)
