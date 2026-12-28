"""Create and validate an isolated restore; never replace the live database."""
import hashlib
import json
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def inventory(connection):
    tables = [row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")]
    return {table: connection.execute('SELECT COUNT(*) FROM "' + table.replace('"', '""') + '"').fetchone()[0]
            for table in tables}


def hash_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    live = ROOT / 'instance/secure_campus_helpdesk.sqlite3'
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    work = ROOT / 'instance/recovery_drills' / stamp
    work.mkdir(parents=True, exist_ok=False)
    snapshot = work / 'backup.sqlite3'
    with closing(sqlite3.connect(live.as_uri() + '?mode=ro', uri=True)) as source:
        with closing(sqlite3.connect(snapshot)) as backup:
            source.backup(backup)
    with closing(sqlite3.connect(snapshot)) as database:
        before = inventory(database)
        paths = [row[0] for row in database.execute(
            'SELECT image_path FROM tickets WHERE image_path IS NOT NULL AND image_path != ?', ('',))]
    files = {}
    uploads = ROOT / 'instance/uploads'
    for reference in paths:
        filename = Path(reference).name
        source = uploads / filename
        if source.resolve().parent != uploads.resolve() or not source.is_file():
            raise RuntimeError('A referenced private attachment is missing or invalid')
        destination = work / 'backup-uploads' / filename
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        files[filename] = hash_file(destination)
    restored = work / 'restored.sqlite3'
    with closing(sqlite3.connect(snapshot)) as source, closing(sqlite3.connect(restored)) as target:
        source.backup(target)
    if files:
        shutil.copytree(work / 'backup-uploads', work / 'restored-uploads')
    with closing(sqlite3.connect(restored)) as database:
        integrity = database.execute('PRAGMA quick_check').fetchone()[0]
        foreign_keys = database.execute('PRAGMA foreign_key_check').fetchall()
        after = inventory(database)
    assert integrity == 'ok' and not foreign_keys and before == after
    assert all(hash_file(work / 'restored-uploads' / name) == digest for name, digest in files.items())
    result = {'utc': datetime.now(timezone.utc).isoformat(), 'passed': True,
              'scope': 'SQLite backup API plus private attachment copy; isolated restore, no live replacement. Run with writers stopped for an application-consistent maintenance backup.',
              'table_counts': after, 'attachment_files_verified': len(files),
              'quick_check': integrity, 'foreign_key_violations': len(foreign_keys),
              'recovery_directory': str(work)}
    output = ROOT / 'docs/evidence/backup-restore.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
