from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
import math
import time

from praxis.host.config import LimitsConfig


@dataclass
class Bucket:
    tokens: float
    updated: float


class TokenBuckets:
    def __init__(self, per_minute: int, clock: Callable[[], float]):
        self.rate = per_minute / 60.0
        self.capacity = float(per_minute)
        self.clock = clock
        self.buckets: dict[str, Bucket] = {}

    def take(self, key: str) -> float:
        now = self.clock()
        bucket = self.buckets.setdefault(key, Bucket(self.capacity, now))
        bucket.tokens = min(self.capacity, bucket.tokens + (now - bucket.updated) * self.rate)
        bucket.updated = now
        if bucket.tokens >= 1:
            bucket.tokens -= 1
            return 0.0
        return (1 - bucket.tokens) / self.rate


@dataclass(frozen=True)
class Rejection:
    status: int
    code: str
    retry_after: int | None = None


class Limiter:
    def __init__(self, config: LimitsConfig, clock: Callable[[], float] = time.monotonic):
        self.config = config
        self.requests: TokenBuckets | None = None if config.requests_per_minute is None else TokenBuckets(config.requests_per_minute, clock)
        self.client_requests: TokenBuckets | None = None if config.client_requests_per_minute is None else TokenBuckets(config.client_requests_per_minute, clock)
        self.submissions: TokenBuckets | None = None if config.submit_per_minute is None else TokenBuckets(config.submit_per_minute, clock)
        self.client_submissions: TokenBuckets | None = (
            None if config.client_submit_per_minute is None else TokenBuckets(config.client_submit_per_minute, clock)
        )
        self.streams: Counter[str] = Counter()
        self.client_streams: Counter[str] = Counter()
        self.rejections: Counter[str] = Counter()

    def admit(self, identity: str, client: str, *, submit: bool) -> Rejection | None:
        checks = [(self.requests, identity), (self.client_requests, client)]
        if submit:
            # Per client as well: a delegating client cannot reset its budget by rotating users.
            checks.extend(((self.submissions, identity), (self.client_submissions, client)))
        for buckets, key in checks:
            if buckets is not None and (wait := buckets.take(key)) > 0:
                self.rejections["rate_limited"] += 1
                return Rejection(429, "rate_limited", max(1, math.ceil(wait)))
        return None

    def open_stream(self, identity: str, client: str | None = None) -> Rejection | None:
        per_client = self.config.client_max_streams
        if (self.config.max_streams is not None and self.streams[identity] >= self.config.max_streams) or (
            client is not None and per_client is not None and self.client_streams[client] >= per_client
        ):
            self.rejections["stream_limited"] += 1
            return Rejection(429, "stream_limited", 1)
        self.streams[identity] += 1
        if client is not None:
            self.client_streams[client] += 1
        return None

    def close_stream(self, identity: str, client: str | None = None) -> None:
        for counter, key in ((self.streams, identity), (self.client_streams, client)):
            if key is None:
                continue
            counter[key] -= 1
            if counter[key] <= 0:
                del counter[key]
