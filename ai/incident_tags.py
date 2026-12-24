"""Strict incident tag taxonomy, aliases and incident tagging operations.

Uses a caller-provided SQLite connection; no project inventory, Git or runtime
side effects. Re-exported by megavault_core for historical API compatibility.
"""

from __future__ import annotations

import re
import sqlite3


CANONICAL_TAG_RE = re.compile(r"^[a-z][a-z0-9_]*$")


DEFAULT_CANONICAL_TAGS = {
    "alerts": "observable alerting, monitor red states, or notification signals",
    "android": "Android platform or Android application runtime",
    "android_studio": "Android Studio IDE/runtime",
    "autokey": "AutoKey automation/input tool",
    "backup": "backup or restore workflow",
    "boot": "bootloader, initramfs, or startup path",
    "btrfs": "Btrfs filesystem",
    "codec": "media codec or decoder behavior",
    "codex": "Codex CLI, plugins, logs, or quota tooling",
    "data_analytics": "Data Analytics plugin or related workflow",
    "disk": "disk usage or disk I/O condition",
    "espanso": "Espanso text expansion tool",
    "fedora": "Fedora host, desktop, or system service",
    "flatpak": "Flatpak packaging/runtime",
    "git": "Git repository or branch state",
    "gnome": "GNOME desktop/session behavior",
    "input": "keyboard, mouse, compositor input, or automation input path",
    "luks": "LUKS encrypted block device",
    "megavault": "MegaVault repository, protocol, schema, or canonical data",
    "metered": "metered network/background data policy",
    "monitor": "monitoring service or quota monitor",
    "network": "network connectivity or network service state",
    "notifications": "notification delivery, channel, listener, or user alert path",
    "ntfs": "NTFS filesystem or ntfs-3g path",
    "oracle": "Oracle VM or Oracle infrastructure",
    "performance": "CPU, thermal, fan, or resource runaway",
    "persistence": "state persistence, export, or durable mutation behavior",
    "pixel": "Google Pixel device family",
    "plugin": "Codex/OpenAI plugin runtime",
    "protocol": "MegaVault protocol/bootstrap contract",
    "quota": "usage/quota accounting",
    "secure_boot": "Secure Boot or signed boot chain",
    "silent": "silent, muted, or no-sound alert behavior",
    "sleep": "suspend, idle, screen-off, or dozing behavior",
    "smart": "SMART health checks or disk-health telemetry",
    "sqlite": "SQLite database, WAL, schema, or query behavior",
    "storage": "storage device, mount, filesystem capacity, or external volume",
    "swap": "swap or zram memory pressure accounting",
    "systemd": "systemd service/timer/user unit behavior",
    "telegram": "Telegram notification integration",
    "vlc": "VLC media player",
    "wayland": "Wayland compositor/session behavior",
    "whatsapp": "WhatsApp app/service behavior",
    "wifi": "WiFi interface or wireless connectivity",
    "zram": "zram compressed swap device",
}


DEFAULT_TAG_ALIASES = {
    "com.whatsapp": "whatsapp",
    "notification": "notifications",
    "notifiche": "notifications",
    "notifica": "notifications",
    "notificationmanager": "notifications",
    "notisave": "notifications",
    "tasker": "notifications",
    "no_sound": "silent",
    "muted": "silent",
    "silent_notification": "silent",
    "audioservice": "notifications",
    "metered_background": "metered",
    "networkpolicymanager": "metered",
    "fedora host": "fedora",
    "gnome wayland": "wayland",
    "gnome_wayland": "wayland",
    "sqlite wal": "sqlite",
    "zram-generator": "zram",
}


class TagConflictError(ValueError):
    """Raised when a tag alias and canonical tag name would be ambiguous."""


class TagNotFoundError(ValueError):
    """Raised when incident tagging references an unknown canonical tag or alias."""


def normalize_tag_name(name: str) -> str:
    normalized = " ".join(name.strip().lower().split())
    if not normalized:
        raise ValueError("tag name must not be empty")
    return normalized


def normalize_canonical_tag_name(name: str) -> str:
    canonical = normalize_tag_name(name)
    if not CANONICAL_TAG_RE.fullmatch(canonical):
        raise ValueError(
            "canonical tag must be lowercase atomic: /^[a-z][a-z0-9_]*$/"
        )
    return canonical


def resolve_tag(conn: sqlite3.Connection, name_or_alias: str) -> tuple[int, str] | None:
    name = normalize_tag_name(name_or_alias)
    row = conn.execute(
        "select tag_id, name from tags where name=? collate nocase",
        (name,),
    ).fetchone()
    if row:
        return int(row[0]), str(row[1])
    row = conn.execute(
        """
        select t.tag_id, t.name
        from tag_aliases a
        join tags t on t.tag_id=a.tag_id
        where a.alias=? collate nocase
        """,
        (name,),
    ).fetchone()
    if row:
        return int(row[0]), str(row[1])
    return None


def create_tag(
    conn: sqlite3.Connection, name: str, description: str | None = None
) -> tuple[int, str]:
    canonical = normalize_canonical_tag_name(name)
    row = conn.execute(
        "select tag_id, name from tags where name=? collate nocase",
        (canonical,),
    ).fetchone()
    if row:
        return int(row[0]), str(row[1])
    alias_row = conn.execute(
        """
        select a.alias, t.tag_id, t.name
        from tag_aliases a
        join tags t on t.tag_id=a.tag_id
        where a.alias=? collate nocase
        """,
        (canonical,),
    ).fetchone()
    if alias_row:
        raise TagConflictError(
            f"canonical tag {canonical!r} conflicts with alias for {alias_row[2]!r}"
        )
    cursor = conn.execute(
        "insert into tags(name, description) values (?, ?)",
        (canonical, description),
    )
    return int(cursor.lastrowid), canonical


def resolve_or_create_tag(
    conn: sqlite3.Connection, name_or_alias: str, description: str | None = None
) -> tuple[int, str]:
    resolved = resolve_tag(conn, name_or_alias)
    if resolved:
        return resolved
    return create_tag(conn, name_or_alias, description)


def ensure_default_incident_taxonomy(conn: sqlite3.Connection) -> None:
    for name, description in DEFAULT_CANONICAL_TAGS.items():
        create_tag(conn, name, description)
    from .installation import rows
    aliases = dict(DEFAULT_TAG_ALIASES)
    for row in rows(conn, "private_tag_alias"):
        if resolve_tag(conn, row["tag"]):
            if aliases.setdefault(row["alias"], row["tag"]) != row["tag"]:
                raise TagConflictError("conflicting private alias")
    for alias, tag_name in aliases.items():
        add_tag_alias(conn, alias, tag_name)


def add_tag_alias(conn: sqlite3.Connection, alias: str, tag_name_or_id: str | int) -> tuple[str, int]:
    normalized_alias = normalize_tag_name(alias)
    if isinstance(tag_name_or_id, int) or str(tag_name_or_id).isdigit():
        row = conn.execute(
            "select tag_id, name from tags where tag_id=?",
            (int(tag_name_or_id),),
        ).fetchone()
    else:
        row = resolve_tag(conn, str(tag_name_or_id))
    if not row:
        raise ValueError(f"tag not found: {tag_name_or_id!r}")
    tag_id, canonical_name = int(row[0]), str(row[1])
    canonical_conflict = conn.execute(
        "select tag_id, name from tags where name=? collate nocase",
        (normalized_alias,),
    ).fetchone()
    if canonical_conflict:
        raise TagConflictError(
            f"alias {normalized_alias!r} conflicts with canonical tag {canonical_conflict[1]!r}"
        )
    existing = conn.execute(
        """
        select a.tag_id, t.name
        from tag_aliases a
        join tags t on t.tag_id=a.tag_id
        where a.alias=? collate nocase
        """,
        (normalized_alias,),
    ).fetchone()
    if existing:
        if int(existing[0]) != tag_id:
            raise TagConflictError(
                f"alias {normalized_alias!r} already points to {existing[1]!r}"
            )
        return normalized_alias, tag_id
    conn.execute(
        "insert into tag_aliases(alias, tag_id) values (?, ?)",
        (normalized_alias, tag_id),
    )
    return normalized_alias, tag_id


def link_incident_tag(
    conn: sqlite3.Connection, incident_id: int, name_or_alias: str
) -> tuple[int, str]:
    resolved = resolve_tag(conn, name_or_alias)
    if not resolved:
        raise TagNotFoundError(
            f"tag or alias not found: {name_or_alias!r}; "
            "create it explicitly with 'megavault.py tag'"
        )
    tag_id, canonical_name = resolved
    conn.execute(
        "insert or ignore into incident_tags(incident_id, tag_id) values (?, ?)",
        (incident_id, tag_id),
    )
    return tag_id, canonical_name


def search_incidents_by_tags(
    conn: sqlite3.Connection, names_or_aliases: list[str]
) -> list[sqlite3.Row | tuple]:
    tag_ids: list[int] = []
    seen: set[int] = set()
    for value in names_or_aliases:
        resolved = resolve_tag(conn, value)
        if not resolved:
            return []
        tag_id = resolved[0]
        if tag_id not in seen:
            tag_ids.append(tag_id)
            seen.add(tag_id)
    if not tag_ids:
        return list(
            conn.execute(
                """
                select incident_id, title, status, first_seen_utc, last_seen_utc
                from incidents
                order by coalesce(last_seen_utc, first_seen_utc, '') desc, incident_id desc
                """
            )
        )
    placeholders = ",".join("?" for _ in tag_ids)
    return list(
        conn.execute(
            f"""
            select i.incident_id, i.title, i.status, i.first_seen_utc, i.last_seen_utc
            from incidents i
            join incident_tags it on it.incident_id=i.incident_id
            where it.tag_id in ({placeholders})
            group by i.incident_id
            having count(distinct it.tag_id)=?
            order by coalesce(i.last_seen_utc, i.first_seen_utc, '') desc, i.incident_id desc
            """,
            (*tag_ids, len(tag_ids)),
        )
    )


def split_legacy_tag_tokens(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [token.strip() for token in raw.split(";") if token.strip()]


def create_incident(
    conn: sqlite3.Connection,
    *,
    title: str,
    status: str,
    project_id: int | None = None,
    first_seen_utc: str | None = None,
    last_seen_utc: str | None = None,
    severity: str | None = None,
    root_cause: str | None = None,
    resolution_summary: str | None = None,
    systems: str | None = None,
    alerts: str | None = None,
    prompt_refs: str | None = None,
    commit_refs: str | None = None,
    notes: str | None = None,
    source_ref: str | None = None,
    tags: list[str] | None = None,
) -> int:
    cursor = conn.execute(
        """
        insert into incidents(
            project_id, title, first_seen_utc, last_seen_utc, severity, status,
            root_cause, resolution_summary, systems, alerts, prompt_refs,
            commit_refs, notes, source_ref
        )
        values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            project_id,
            title,
            first_seen_utc,
            last_seen_utc,
            severity,
            status,
            root_cause,
            resolution_summary,
            systems,
            alerts,
            prompt_refs,
            commit_refs,
            notes,
            source_ref,
        ),
    )
    incident_id = int(cursor.lastrowid)
    for tag_name in tags or []:
        link_incident_tag(conn, incident_id, tag_name)
    return incident_id
