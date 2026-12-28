from pathlib import Path
from shutil import move

from app.models import execute_write, fetch_all


def migrate_static_uploads(db_path, static_upload_dir, private_upload_dir, quarantine_dir):
    static_dir = Path(static_upload_dir)
    private_dir = Path(private_upload_dir)
    quarantine = Path(quarantine_dir)
    private_dir.mkdir(parents=True, exist_ok=True)
    quarantine.mkdir(parents=True, exist_ok=True)

    migrated = []
    quarantined = []
    missing = []

    rows = fetch_all(
        """
        SELECT id, image_path
        FROM tickets
        WHERE image_path LIKE ?
        """,
        ("/static/uploads/%",),
        db_path,
    )

    referenced_names = set()
    for row in rows:
        old_path = row["image_path"]
        filename = Path(old_path).name
        referenced_names.add(filename)
        source = static_dir / filename
        target = private_dir / filename
        new_path = f"/tickets/attachments/{filename}"

        if source.exists() and not target.exists():
            move(str(source), str(target))
        elif not source.exists() and not target.exists():
            missing.append(filename)

        execute_write(
            """
            UPDATE tickets
            SET image_path = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (new_path, row["id"]),
            db_path,
        )
        migrated.append({"ticket_id": row["id"], "old_path": old_path, "new_path": new_path})

    if static_dir.exists():
        for source in static_dir.iterdir():
            if source.name == ".gitkeep" or not source.is_file():
                continue
            if source.name in referenced_names:
                continue
            move(str(source), str(quarantine / source.name))
            quarantined.append(source.name)

    return {
        "migrated": migrated,
        "quarantined": quarantined,
        "missing": missing,
    }
