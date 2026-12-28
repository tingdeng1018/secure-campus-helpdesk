from app import create_app
from app.config import BASE_DIR, INSTANCE_DIR
from app.migrations import migrate_static_uploads


def main():
    app = create_app()
    with app.app_context():
        result = migrate_static_uploads(
            db_path=app.config["DATABASE_PATH"],
            static_upload_dir=BASE_DIR / "app" / "static" / "uploads",
            private_upload_dir=app.config["UPLOAD_FOLDER"],
            quarantine_dir=INSTANCE_DIR / "quarantine" / "static_uploads",
        )
    print(
        "Migrated={migrated} Quarantined={quarantined} Missing={missing}".format(
            migrated=len(result["migrated"]),
            quarantined=len(result["quarantined"]),
            missing=len(result["missing"]),
        )
    )


if __name__ == "__main__":
    main()
