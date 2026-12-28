"""Local deployment rehearsal only; run from canonical project tools."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone
import tempfile
from urllib.request import urlopen, Request

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = ROOT / 'instance/local_deploy'
NGINX = PRIVATE / 'nginx-1.31.8/nginx.exe'
PREFIX = PRIVATE.as_posix() + '/'
CREATE_HIDDEN = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0


def find_openssl():
    configured = os.environ.get('OPENSSL_EXE')
    candidates = ([configured] if configured else [
        shutil.which('openssl'),
        str(Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/mingw64/bin/openssl.exe'),
    ])
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())
    raise RuntimeError('OpenSSL was not found. Set OPENSSL_EXE to a trusted openssl executable.')


def generate_certificate(directory, executable=None):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    executable = executable or find_openssl()
    version = subprocess.check_output([executable, 'version'], text=True).strip()
    with tempfile.TemporaryDirectory(prefix='certificate-', dir=directory) as temporary:
        key, cert = Path(temporary) / 'localhost.key', Path(temporary) / 'localhost.crt'
        subprocess.run([
            executable, 'req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-sha256',
            '-days', '30', '-subj', '/CN=localhost',
            '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
            '-addext', 'basicConstraints=critical,CA:FALSE',
            '-addext', 'extendedKeyUsage=serverAuth',
            '-keyout', str(key), '-out', str(cert),
        ], check=True, capture_output=True, text=True)
        for option, value in [('-checkhost', 'localhost'), ('-checkip', '127.0.0.1'), ('-checkend', '0')]:
            subprocess.run([executable, 'x509', '-in', str(cert), '-noout', option, value],
                           check=True, capture_output=True)
        fingerprint = subprocess.check_output([
            executable, 'x509', '-in', str(cert), '-noout', '-fingerprint', '-sha256'
        ], text=True).strip()
        existing = [directory / name for name in ['localhost.key', 'localhost.crt', 'certificate-info.json']
                    if (directory / name).exists()]
        if existing:
            backup = directory / 'certificate-backups' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
            backup.mkdir(parents=True)
            for path in existing:
                shutil.copy2(path, backup / path.name)
        # All validation and backup operations finish before replacing active files.
        key.replace(directory / 'localhost.key')
        cert.replace(directory / 'localhost.crt')
        metadata = {'generator': version, 'sha256_fingerprint': fingerprint,
                    'utc': datetime.now(timezone.utc).isoformat(),
                    'scope': '30-day self-signed localhost certificate; SAN localhost and 127.0.0.1'}
        (directory / 'certificate-info.json').write_text(json.dumps(metadata, indent=2))
        return metadata


def renew_certificate():
    if (PRIVATE / 'nginx.pid').exists() or (PRIVATE / 'backend.pid').exists():
        raise RuntimeError('Stop the local rehearsal before rotating its certificate')
    print(json.dumps(generate_certificate(PRIVATE), indent=2))


def setup():
    PRIVATE.mkdir(parents=True, exist_ok=True)
    for directory in ['logs', 'temp']:
        (PRIVATE / directory).mkdir(exist_ok=True)
    present = [(PRIVATE / name).is_file() for name in ['localhost.key', 'localhost.crt']]
    if any(present) and not all(present):
        raise RuntimeError('Incomplete certificate pair; stop and run renew_certificate')
    if not any(present):
        generate_certificate(PRIVATE)
    if not (PRIVATE / 'session-secret').exists():
        (PRIVATE / 'session-secret').write_text(secrets.token_hex(32))
    config = '''worker_processes 1;
pid nginx.pid;
error_log error.log;
events { worker_connections 256; }
http {
    # Do not record request targets or Referer: recovery links contain secrets.
    log_format demo '$time_iso8601 $request_method $status $body_bytes_sent';
    access_log access.log demo;
    server_tokens off;
    client_max_body_size 5m;
    server {
        listen 127.0.0.1:8080;
        server_name localhost 127.0.0.1;
        return 308 https://localhost:8443$request_uri;
    }
    server {
        listen 127.0.0.1:8443 ssl;
        server_name localhost 127.0.0.1;
        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        location / {
            proxy_pass http://127.0.0.1:8001;
            proxy_set_header Host localhost:8443;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-Forwarded-Host "";
            proxy_set_header Forwarded "";
        }
    }
}
'''
    (PRIVATE / 'nginx.conf').write_text(config, encoding='ascii')
    subprocess.run([str(NGINX), '-p', PREFIX, '-c', 'nginx.conf', '-t'], check=True)


def backend():
    sys.path.insert(0, str(ROOT))
    os.environ['SECRET_KEY'] = (PRIVATE / 'session-secret').read_text().strip()
    from app import create_app
    from app.config import ProductionConfig
    from waitress import serve
    class LocalProductionConfig(ProductionConfig):
        TRUST_PROXY_HEADERS = False  # Waitress validates exactly one loopback proxy.
    app = create_app(LocalProductionConfig)
    app.config['SESSION_COOKIE_NAME'] = 'campus_helpdesk_https_v1'
    def traced(environ, start_response):
        (PRIVATE / 'proxy-observation.json').write_text(json.dumps({
            'remote_addr': environ.get('REMOTE_ADDR'),
            'scheme': environ.get('wsgi.url_scheme'),
            'debug': app.debug, 'database': str(app.config['DATABASE_PATH'])}))
        return app(environ, start_response)
    serve(traced, host='127.0.0.1', port=8001, threads=4, trusted_proxy='127.0.0.1',
          trusted_proxy_count=1, trusted_proxy_headers={'x-forwarded-for', 'x-forwarded-proto'},
          clear_untrusted_proxy_headers=True)


def start():
    setup()
    if (PRIVATE / 'backend.pid').exists():
        raise RuntimeError('Deployment PID file exists; stop the rehearsal before starting again')
    with (PRIVATE / 'backend.log').open('a') as log:
        process = subprocess.Popen([sys.executable, str(Path(__file__)), 'backend'], cwd=ROOT,
                                   stdout=log, stderr=log, creationflags=CREATE_HIDDEN)
    (PRIVATE / 'backend.pid').write_text(str(process.pid))
    with (PRIVATE / 'nginx-console.log').open('a') as log:
        subprocess.Popen([str(NGINX), '-p', PREFIX, '-c', 'nginx.conf'],
                         stdout=log, stderr=log, creationflags=CREATE_HIDDEN)
    time.sleep(2)
    verify()


def verify():
    # Use Python's explicit per-client CA store, not an injected OS trust adapter.
    # Certificate and hostname verification remain enabled.
    if ssl.SSLContext.__module__.startswith('pip._vendor.truststore'):
        from pip._vendor import truststore
        truststore.extract_from_ssl()
    context = ssl.create_default_context(cafile=str(PRIVATE / 'localhost.crt'))
    import socket
    with socket.create_connection(('127.0.0.1', 8443), timeout=10) as connection:
        with context.wrap_socket(connection, server_hostname='localhost') as tls:
            served_fingerprint = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
    if (PRIVATE / 'certificate-info.json').exists():
        info = json.loads((PRIVATE / 'certificate-info.json').read_text())
        expected = info['sha256_fingerprint'].split('=', 1)[-1].replace(':', '').lower()
        assert served_fingerprint == expected, 'Nginx is not serving the generated certificate'
    request = Request('https://localhost:8443/auth/login', headers={
        'X-Forwarded-For': '203.0.113.99', 'X-Forwarded-Proto': 'http'})
    with urlopen(request, context=context, timeout=10) as response:
        assert response.status == 200
        cookie = '; '.join(response.headers.get_all('Set-Cookie'))
        assert all(flag in cookie for flag in ['Secure', 'HttpOnly', 'SameSite=Lax'])
        assert 'unsafe-inline' not in response.headers['Content-Security-Policy']
    observed = json.loads((PRIVATE / 'proxy-observation.json').read_text())
    assert observed['remote_addr'] == '127.0.0.1' and observed['scheme'] == 'https', observed
    assert observed['debug'] is False
    assert Path(observed['database']).resolve() == (ROOT / 'instance/secure_campus_helpdesk.sqlite3').resolve()
    import http.client
    connection = http.client.HTTPConnection('127.0.0.1', 8080, timeout=10)
    connection.request('GET', '/auth/login')
    redirect = connection.getresponse()
    assert redirect.status == 308 and redirect.getheader('Location').startswith('https://localhost:8443/')
    connection.close()
    result = {'utc': datetime.now(timezone.utc).isoformat(), 'https': True, 'http_redirect': 308,
              'spoofed_forwarding_headers_overwritten': True, 'secure_cookie_flags': True,
              'debug': False, 'database': observed['database'],
              'certificate': '30-day self-signed localhost certificate; explicitly trusted by test client only',
              'served_certificate_sha256': served_fingerprint,
              'certificate_info': json.loads((PRIVATE / 'certificate-info.json').read_text()) if (PRIVATE / 'certificate-info.json').exists() else {'generator': 'legacy'},
              'scope': 'Windows Nginx 1.31.8 / Waitress 3.0.2 loopback rehearsal, not campus production'}
    output = ROOT / 'docs/evidence/local-https.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def stop():
    if (PRIVATE / 'nginx.pid').exists():
        subprocess.run([str(NGINX), '-p', PREFIX, '-c', 'nginx.conf', '-s', 'quit'], check=True)
    pid_file = PRIVATE / 'backend.pid'
    if pid_file.exists():
        pid = int(pid_file.read_text().strip())
        command = subprocess.check_output(['powershell', '-NoProfile', '-Command',
            f'(Get-CimInstance Win32_Process -Filter "ProcessId={pid}").CommandLine'], text=True)
        if str(Path(__file__).resolve()).lower() not in command.lower() or 'backend' not in command:
            raise RuntimeError('PID no longer belongs to this rehearsal backend; refusing to stop it')
        subprocess.run(['taskkill', '/PID', str(pid), '/F'], check=True,
                       creationflags=CREATE_HIDDEN)
        pid_file.unlink()
    time.sleep(1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['setup', 'start', 'stop', 'verify', 'backend', 'renew_certificate'])
    action = parser.parse_args().action
    globals()[action]()
