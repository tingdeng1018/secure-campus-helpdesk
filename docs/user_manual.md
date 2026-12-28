# User Manual

## Student Workflow

1. Open **Register**, enter a username, password, and TARUMT email, then verify the email OTP. An administrator can also initiate this flow from **Users -> Register Student**.
2. Log in with the registered email address or username and password, then enter the emailed login verification code. In local development without SMTP, use the development code shown on screen.
3. Select **New Ticket**, choose Electrical, Plumbing, HVAC, IT, or Other, enter a title and description, and optionally attach an image.
4. Open **Tickets** to search by ticket ID/title/content, filter by status or category, and sort results.
5. Open a ticket to review status history, download/view its attachment, and exchange replies with the helpdesk.
6. Close a ticket after it reaches **Resolved**.
7. Select the username in the navigation bar to update your profile name or change your own password. Use **Forgot password** to receive a reset link by email.

## Admin Workflow

1. Log in with an active administrator account.
2. Use **Users -> Register Student** to initiate email-verified student registration. Use **Create Administrator** only to provision another administrator account.
3. Open **Tickets** to search, filter by status/priority/category/assignment, and sort the queue.
4. Open a ticket to change its category, status, or priority; assign it to an active admin; and add private internal notes.
5. Use the **Conversation** section for messages visible to the student. Do not put private operational details there.
6. Export all or filtered tickets from the queue as CSV.
7. Open **Security** to review the 30-day attack chart, search/sort/paginate security events, acknowledge events, adjust login-lock settings, and export logs.
8. Open **Audit Logs** to search administrative actions. Use **Users** to view, create, disable/enable, and reset accounts.

## Security Controls

- Passwords use bcrypt hashes; student self-registration is restricted to TARUMT email domains and the address must be verified before activation. Administrator account creation remains admin-only.
- Registration codes are stored as hashes, expire after 10 minutes, and allow at most five attempts. Login MFA codes are stored as hashes and expire after 5 minutes.
- Login failures are tracked by source IP and normalized login identifier together. The combination is temporarily locked after the configured threshold within the configured failure window.
- CSRF tokens are required for state-changing forms.
- User-input SQL uses SQLite parameter placeholders; sort identifiers come from allowlists.
- Uploaded images are stored outside the public static directory and served through an authorized ticket route.
- Students can access only their own tickets; administrators can access the queue.
- Ticket replies are student-visible; the separate admin-only internal-notes field remains private.
- Users can edit their own profile name and password; email and role cannot be changed through the profile form.
