"""Integer UTC microseconds and civil-time semantics for database_inventory."""

from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo


UTC = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
COPENHAGEN = ZoneInfo("Europe/Copenhagen")
DAY_US = 86_400_000_000
CHROME_OFFSET = 11_644_473_600_000_000
SCALE = {"unix_s": 1_000_000, "unix_ms": 1000, "unix_us": 1, "chrome_us": 1}
NUMBER = re.compile(r"[+-]?[0-9]{1,20}(?:[.][0-9]{1,12})?")
DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
ISO = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[ T][0-9]{2}:[0-9]{2}"
                 r"(?::[0-9]{2}(?:[.][0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?")


def micros(dt: datetime) -> int:
    delta = dt.astimezone(UTC) - EPOCH
    return delta.days * DAY_US + delta.seconds * 1_000_000 + delta.microseconds


def render(value: int, zone=UTC) -> str:
    return (EPOCH + timedelta(microseconds=value)).astimezone(zone).isoformat().replace("+00:00", "Z")


def civil(value: datetime, zone) -> int:
    """Reject ambiguous/nonexistent wall times unless the input fixes an offset."""
    if value.tzinfo is not None:
        return micros(value)
    if zone is None:
        raise ValueError("timezone_required")
    instants = set()
    for fold in (0, 1):
        instant = value.replace(tzinfo=zone, fold=fold).astimezone(UTC)
        if instant.astimezone(zone).replace(tzinfo=None) == value:
            instants.add(micros(instant))
    if len(instants) != 1:
        raise ValueError("ambiguous_local_time" if instants else "nonexistent_local_time")
    return instants.pop()


def number(value) -> Decimal:
    if isinstance(value, bytes) or not NUMBER.fullmatch(str(value)):
        raise ValueError("invalid_number")
    try:
        return Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError("invalid_number") from exc


def decode(value, codec: str, zone=None) -> int:
    if codec in ("iso", "date", "compact_date"):
        text = str(value)
        if codec == "compact_date" and re.fullmatch(r"[0-9]{8}", text):
            text = f"{text[:4]}-{text[4:6]}-{text[6:]}"
        if not ISO.fullmatch(text):
            raise ValueError("invalid_iso")
        return civil(datetime.fromisoformat(text), zone)
    if codec in SCALE and isinstance(value, int):
        result = value * SCALE[codec]
    elif codec in SCALE and isinstance(value, float):
        # A REAL is binary64. Its shortest decimal rendering can be on the
        # other side of a half-microsecond. Round the exact stored ratio once,
        # ties to even, including negative values and sub-second durations.
        if not math.isfinite(value):
            raise ValueError("invalid_number")
        numerator, denominator = value.as_integer_ratio()
        result, residue = divmod(numerator * SCALE[codec], denominator)
        if residue * 2 > denominator or (residue * 2 == denominator and result % 2):
            result += 1
    elif codec == "unix_ns":
        result = int(number(value)) // 1000
    elif codec == "julian":
        result = round((number(value) - Decimal("2440587.5")) * DAY_US)
    elif codec in SCALE:
        result = round(number(value) * SCALE[codec])
    else:
        raise ValueError("unknown_encoding")
    if codec == "chrome_us":
        result -= CHROME_OFFSET
    if not -62_135_596_800_000_000 <= result < 253_402_300_800_000_000:
        raise ValueError("time_out_of_range")
    return result


def detect(value):
    """Recognize, but do not assert semantics for, a plausible temporal scalar."""
    if value is None or isinstance(value, bytes):
        return None
    text = str(value)
    try:
        if ISO.fullmatch(text):
            dt = datetime.fromisoformat(text)
            if DAY.fullmatch(text):
                return ("date", "unknown", "day")
            resolution = "minute" if len(text) == 16 else "second"
            if match := re.search(r"[.]([0-9]+)", text):
                resolution = "fraction_" + str(len(match[1]))
            zone = "unknown" if dt.tzinfo is None else ("UTC" if dt.utcoffset() == timedelta() else "offset")
            return ("iso", zone, resolution)
        if re.fullmatch(r"(?:19|20)[0-9]{6}", text):
            decode(text, "compact_date", UTC)
            return ("compact_date", "unknown", "day")
        n = number(value)
        if 2_400_000 < n < 2_500_000 and "." in text:
            return ("julian", "UTC", "fractional_day")
        if 11_900_000_000_000_000 <= n < 15_800_000_000_000_000:
            return ("chrome_us", "UTC", "us")
        for power, unit in enumerate(("s", "ms", "us", "ns")):
            # 1980..2100 for unsupervised inference only. Explicit profiles can
            # also decode earlier events, including zero and negative epochs.
            if 315_532_800 <= n / 1000**power < 4_102_444_800:
                return ("unix_" + unit, "UTC", unit if "." not in text else "fractional_" + unit)
    except (ValueError, OverflowError):
        pass
    return None


def window(start: str, until: str | None = None, zone=COPENHAGEN) -> tuple[int, int]:
    if "/" in start and until is None:
        start, until = start.split("/", 1)

    def convert(text):
        if ISO.fullmatch(text):
            return decode(text, "iso", zone)
        if NUMBER.fullmatch(text):
            if len(text.lstrip("+-").split(".")[0]) <= 10:
                return decode(text, "unix_s")
            guess = detect(text)
            if guess and guess[0].startswith("unix_"):
                return decode(text, guess[0])
        raise ValueError("expected_iso_or_unix")

    begin = convert(start)
    if until is not None:
        end = convert(until)
    elif DAY.fullmatch(start):
        end = civil(datetime.fromisoformat(start) + timedelta(days=1), zone)
    else:
        end = begin + 1
    if end <= begin:
        raise ValueError("empty_or_reversed_window")
    return begin, end


def role(column: str) -> str:
    name = re.sub(r"([a-z])([A-Z])", r"\1_\2", column).lower()
    parts = set(re.split("[^a-z0-9]+", name))
    for label, words in (
        ("duration", {"duration", "elapsed", "runtime", "length"}),
        ("planned", {"expected", "scheduled", "expiry", "expires", "deadline", "due", "reset"}),
        ("created", {"created", "creation", "inserted", "imported", "acquired"}),
        ("modified", {"updated", "modified", "edited", "changed", "mtime", "synced"}),
        ("deleted", {"deleted", "removed", "archived"}),
        ("end", {"last", "until", "end", "ended", "finished", "stop", "recovered", "dismissed"}),
        ("start", {"start", "started", "begin", "began", "first", "since", "from"}),
        ("event", {"event", "occurred", "visited", "visit", "seen", "observed", "timestamp",
                   "ts", "date", "time", "when", "recorded", "datetime", "epoch", "utc"}),
    ):
        if words & parts:
            return label
    return "ambiguous"
