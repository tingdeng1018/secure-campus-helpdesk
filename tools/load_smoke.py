"""Local HTTP workload evidence, not production capacity certification."""
import json
import platform
import re
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from werkzeug.serving import make_server, WSGIRequestHandler
from app import create_app
from app.auth.service import create_user
from app.config import TestingConfig
from app.models import fetch_all


class QuietHandler(WSGIRequestHandler):
    def log(self, *args, **kwargs):
        pass


def main():
    with tempfile.TemporaryDirectory() as directory:
        class Config(TestingConfig):
            DATABASE_PATH = Path(directory) / 'load.sqlite3'
            UPLOAD_FOLDER = Path(directory) / 'uploads'
        app = create_app(Config)
        users = [create_user(Config.DATABASE_PATH, f'load-{i}', f'load-{i}@tarc.edu.my',
                             'Password123!', 'student', bcrypt_rounds=4) for i in range(50)]
        serializer = app.session_interface.get_signing_serializer(app)
        cookies = ['session=' + serializer.dumps({'user_id': uid, 'csrf_token': 'load-fixture-token'})
                   for uid in users]
        server = make_server('127.0.0.1', 0, app, threaded=True, request_handler=QuietHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'
        results = []
        try:
            for round_number in range(3):
                gate = threading.Barrier(50)
                def worker(item):
                    index, cookie = item
                    gate.wait(timeout=20)
                    records = []
                    for method, path, data in [
                        ('GET', '/tickets/', None),
                        ('POST', '/tickets/new', urlencode({'csrf_token': 'load-fixture-token',
                         'title': f'Load round {round_number} user {index}', 'category': 'IT',
                         'description': 'Synthetic performance fixture ticket.'}).encode())]:
                        start = time.perf_counter()
                        try:
                            request = Request(base + path, data=data, method=method,
                                              headers={'Cookie': cookie})
                            with urlopen(request, timeout=20) as response:
                                response.read()
                                status = response.status
                            error = None
                        except Exception as exception:
                            status, error = 0, type(exception).__name__
                        records.append({'operation': method, 'seconds': time.perf_counter() - start,
                                        'status': status, 'error': error})
                    return records
                with ThreadPoolExecutor(max_workers=50) as executor:
                    for records in executor.map(worker, enumerate(cookies)):
                        results.extend(records)
            created = fetch_all('SELECT COUNT(*) AS total FROM tickets', (), Config.DATABASE_PATH)[0]['total']
            assert created == 150, f'Only {created} of 150 tickets were persisted'
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    summary = {}
    for operation in ['GET', 'POST']:
        rows = [row for row in results if row['operation'] == operation]
        times = sorted(row['seconds'] for row in rows)
        summary[operation] = {'requests': len(rows), 'errors': sum(row['status'] != 200 for row in rows),
                              'p50': times[int(len(times) * .50) - 1],
                              'p95': times[int(len(times) * .95) - 1],
                              'max': max(times), 'all_under_2s': all(t < 2 for t in times)}
    output = {'platform': platform.platform(), 'processor': platform.processor(),
              'users': 50, 'rounds': 3, 'persisted_tickets': created, 'summary': summary,
              'scope': 'Local threaded Werkzeug HTTP server; synthetic pre-authenticated sessions, temporary SQLite WAL database; excludes bcrypt login/MFA, real SMTP, network and production Gunicorn/Nginx. POST latency includes redirected ticket-list response.',
              'samples': results}
    path = ROOT / 'docs' / 'evidence' / 'load-result.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(output, indent=2), encoding='utf-8')
    print(json.dumps({k: v for k, v in output.items() if k != 'samples'}, indent=2))


if __name__ == '__main__':
    main()
