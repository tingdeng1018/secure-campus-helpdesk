"""Run separately: py tools/browser_matrix.py --browser chromium. Uses a disposable DB."""
import io
import argparse
import json
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PIL import Image
from playwright.sync_api import sync_playwright, expect
from werkzeug.serving import make_server
from app import create_app
from app.auth.service import create_user
from app.config import TestingConfig
from app.models import fetch_all


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--browser', choices=['chromium', 'firefox', 'webkit'], default='chromium')
    parser.add_argument('--mobile', action='store_true')
    parser.add_argument('--no-screenshots', action='store_true')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    profile = args.browser + ('-mobile' if args.mobile else '-desktop')
    output = args.output_dir or ROOT / 'docs' / 'evidence' / 'browser-matrix' / profile
    output.mkdir(parents=True, exist_ok=True)
    checks = []
    with tempfile.TemporaryDirectory() as directory:
        class Config(TestingConfig):
            DATABASE_PATH = Path(directory) / 'browser.sqlite3'
            UPLOAD_FOLDER = Path(directory) / 'uploads'
            LOGIN_MFA_ENABLED = True
            BCRYPT_LOG_ROUNDS = 4
            SMTP_HOST = ''
        app = create_app(Config)
        for name, role in [('student-one', 'student'), ('student-two', 'student'),
                           ('browser-admin', 'admin')]:
            create_user(Config.DATABASE_PATH, name, name + '@tarc.edu.my',
                        'Password123!', role, bcrypt_rounds=4)
        server = make_server('127.0.0.1', 0, app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'
        try:
            with sync_playwright() as playwright:
                browser = getattr(playwright, args.browser).launch()
                viewport = {'width': 390, 'height': 844} if args.mobile else {'width': 1280, 'height': 900}
                contexts = [browser.new_context(base_url=base, viewport=viewport) for _ in range(3)]
                violations = []
                for context in contexts:
                    context.add_init_script("document.addEventListener('securitypolicyviolation', e => console.error('CSP_VIOLATION:' + JSON.stringify({directive:e.violatedDirective,source:e.sourceFile,line:e.lineNumber,sample:e.sample,url:location.pathname})))")
                    context.on('page', lambda page: page.on('console', lambda message:
                        violations.append(message.text) if 'CSP_VIOLATION:' in message.text else None))
                student, other, admin = [context.new_page() for context in contexts]
                def login(page, name):
                    page.goto('/auth/login')
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'Login page overflows'
                    page.locator('[name=username]').fill(name)
                    page.locator('[name=password]').fill('Password123!')
                    page.locator('form').filter(has=page.locator('[name=password]')).locator('button[type=submit]').click()
                    page.wait_for_url('**/auth/verify-login-mfa')
                    code = page.locator('p.text-2xl').inner_text().strip()
                    page.locator('[name=code]').fill(code)
                    page.get_by_role('button', name='Verify and sign in', exact=True).click()
                    page.wait_for_url('**/dashboard/')
                login(student, 'student-one')
                login(other, 'student-two')
                login(admin, 'browser-admin')
                checks.append('Three isolated password plus local-MFA browser sessions')
                student.goto('/tickets/new')
                assert student.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'Ticket form overflows'
                student.locator('[name=title]').fill('Browser projector repair')
                student.locator('[name=category]').select_option('IT')
                student.locator('[name=description]').fill('Projector in classroom has no display.')
                buffer = io.BytesIO()
                Image.new('RGB', (16, 16), 'blue').save(buffer, format='PNG')
                student.locator('[name=image]').set_input_files({
                    'name': 'proof.png', 'mimeType': 'image/png', 'buffer': buffer.getvalue()})
                student.locator('form').filter(has=student.locator('[name=title]')).locator('button[type=submit]').click()
                student.wait_for_url(base + '/tickets/')
                ticket = fetch_all('SELECT id, image_path FROM tickets WHERE title = ?',
                                  ('Browser projector repair',), Config.DATABASE_PATH)[0]
                path = f"/tickets/{ticket['id']}"
                student.goto(path)
                expect(student.locator('body')).to_contain_text('Browser projector repair')
                if not args.no_screenshots:
                    student.screenshot(path=str(output / 'student-ticket.png'), full_page=True)
                checks.append('Student creates ticket with decoded private image')
                for context, expected in [(contexts[0], 200), (contexts[1], 403), (contexts[2], 200)]:
                    response = context.request.get(ticket['image_path'])
                    assert response.status == expected, (response.status, expected)
                checks.append('Owner/admin attachment allowed; other student denied')
                student_overview = contexts[0].new_page()
                student_overview.goto('/dashboard/')
                student_tickets = contexts[0].new_page()
                student_tickets.goto('/tickets/')
                live = '[data-student-ticket-live]'
                for view in (student_overview, student_tickets):
                    expect(view.locator(live)).to_contain_text('Submitted')
                student.locator('[name=body]').fill('Unsent student draft')
                admin.goto(path)
                admin.locator('[name=status]').select_option('In-Progress')
                admin.locator('[name=priority]').select_option('High')
                admin.locator('[name=internal_notes]').fill('Private browser test note')
                admin.locator('form').filter(has=admin.locator('[name=internal_notes]')).locator('button[type=submit]').click()
                expect(admin.locator('[name=status]')).to_have_value('In-Progress')
                checks.append('Administrator updates status, priority and private note')
                student.bring_to_front()
                expect(student.locator('.ticket-status-label')).to_have_text('In-Progress', timeout=12000)
                expect(student.locator('#ticket-status-history')).to_contain_text('Submitted -> In-Progress')
                expect(student.locator('#ticket-current-priority')).to_have_text('High')
                expect(student.locator('[name=body]')).to_have_value('Unsent student draft')
                for view in (student_overview, student_tickets):
                    view.bring_to_front()
                    expect(view.locator(live)).to_contain_text('In-Progress', timeout=12000)
                checks.append('Student detail, dashboard and ticket list show status changes without reload')
                student.bring_to_front()
                admin.locator('[name=body]').fill('Public browser reply for student')
                admin.get_by_role('button', name='Send reply', exact=True).click()
                expect(student.locator('body')).to_contain_text('Public browser reply for student', timeout=15000)
                expect(student.locator('body')).not_to_contain_text('Private browser test note')
                checks.append('Student receives reply through polling without refresh; private note hidden')
                assert other.goto('/dashboard/security').status == 403
                if not args.no_screenshots:
                    other.screenshot(path=str(output / 'forbidden.png'), full_page=True)
                assert other.goto('/browser-missing-page').status == 404
                expect(other.locator('body')).to_contain_text('Not Found')
                checks.append('Real browser 403 and 404 pages')
                admin.goto('/dashboard/security?from=2026-01-01&to=2026-01-31')
                expect(admin.locator('#securityChartMessage')).to_contain_text('No security events')
                if not args.no_screenshots:
                    admin.screenshot(path=str(output / 'security-dashboard.png'), full_page=True)
                if violations:
                    (output / 'result.json').write_text(json.dumps({
                        'profile': profile, 'passed': False, 'functional_checks_completed': checks,
                        'csp_violations': violations, 'scope': 'Synthetic browser workflow; CSP acceptance failed'
                    }, indent=2), encoding='utf-8')
                    for page in [student, other, admin]:
                        print(page.url, page.locator('[style]').evaluate_all('(items) => items.map(e => e.outerHTML.slice(0, 500))'))
                assert not violations, violations
                checks.append('Local Chart.js loads; selected dates render; no observed CSP violations')
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    result = {'checks': checks, 'passed': True, 'profile': profile,
              'scope': profile + ' localhost with synthetic temporary DB and local demo MFA; real SMTP and performance excluded'}
    (output / 'result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
