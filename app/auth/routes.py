import hashlib
import re
import secrets
import sqlite3

from flask import Blueprint, after_this_request, current_app, flash, redirect, render_template, request, session, url_for

from app.auth.service import (
    ALLOWED_ROLES,
    authenticate_user,
    create_login_mfa_challenge,
    create_pending_user_registration,
    create_password_reset_token,
    create_user,
    delete_pending_user_registration,
    delete_login_mfa_challenge,
    list_users,
    reset_password_with_token,
    reset_user_password,
    record_successful_login,
    set_user_active,
    update_user_profile,
    verify_pending_user_registration,
    verify_login_mfa_challenge,
    get_login_mfa_challenge_id,
)
from app.auth.email_policy import registration_email
from app.auth.decorators import admin_required
from app.auth.decorators import current_user, login_required
from app.dashboard.service import get_security_settings
from app.email import is_smtp_configured, send_email
from app.security.middleware import log_security_event

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")

PASSWORD_POLICY = re.compile(
    r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]).{8,}$'
)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    device_cookie = request.cookies.get("helpdesk_device_id", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", device_cookie):
        device_cookie = secrets.token_urlsafe(32)

        @after_this_request
        def set_device_cookie(response):
            response.set_cookie(
                "helpdesk_device_id",
                device_cookie,
                max_age=60 * 60 * 24 * 365,
                secure=bool(current_app.config.get("SESSION_COOKIE_SECURE")),
                httponly=True,
                samesite="Lax",
                path="/",
            )
            return response

    device_hash = hashlib.sha256(
        f"{device_cookie}\0{request.headers.get('User-Agent', '')[:500]}".encode("utf-8")
    ).hexdigest()

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip_address = _trusted_client_ip()

        result = authenticate_user(
            db_path=current_app.config["DATABASE_PATH"],
            username=username,
            password=password,
            ip_address=ip_address,
            failure_limit=_login_failure_limit(),
            lock_minutes=_login_lock_minutes(),
            window_minutes=_login_attempt_window_minutes(),
            device_hash=device_hash,
        )

        # 记录暴力破解事件到 security_logs
        if result.get("blocked"):
            log_security_event(
                db_path=current_app.config["DATABASE_PATH"],
                source_ip=ip_address,
                user_agent=request.headers.get("User-Agent", ""),
                payload=f"Blocked login attempt for username: {username}",
                event_type="BRUTE_FORCE",
                request_path=request.path,
                request_method=request.method,
                writer=current_app.extensions.get("security_log_writer"),
            )

        if result["authenticated"]:
            if _login_mfa_enabled():
                user = result["user"]
                try:
                    challenge_token, verification_code = create_login_mfa_challenge(
                        current_app.config["DATABASE_PATH"],
                        user["id"],
                        current_app.config["SECRET_KEY"],
                    )
                except ValueError as error:
                    if session.get("pending_login_challenge"):
                        return redirect(url_for("auth.verify_login_mfa"))
                    flash(str(error), "danger")
                    return render_template("auth/login.html"), 429

                local_mode = _is_local_verification_mode()
                if is_smtp_configured(current_app.config):
                    try:
                        send_email(
                            current_app.config,
                            to_address=user["email"],
                            subject="Secure Campus Helpdesk login verification",
                            body=(
                                f"Your login verification code is {verification_code}. "
                                "It expires in 5 minutes and can be used once."
                            ),
                        )
                    except Exception:
                        current_app.logger.exception("Login MFA email failed")
                        if not local_mode:
                            delete_login_mfa_challenge(
                                current_app.config["DATABASE_PATH"],
                                get_login_mfa_challenge_id(
                                    current_app.config["DATABASE_PATH"], challenge_token
                                ),
                            )
                            flash("Unable to complete verification. Please try again later.", "danger")
                            return render_template("auth/login.html"), 503
                        flash("SMTP send failed; use the local development code on the next page.", "warning")
                    else:
                        if local_mode:
                            flash(f"Local login demo code: {verification_code}", "info")
                elif local_mode:
                    flash(f"Local login verification code: {verification_code}", "info")
                else:
                    challenge_id = get_login_mfa_challenge_id(
                        current_app.config["DATABASE_PATH"], challenge_token
                    )
                    if challenge_id is not None:
                        delete_login_mfa_challenge(
                            current_app.config["DATABASE_PATH"], challenge_id
                        )
                    flash("Login verification is temporarily unavailable.", "danger")
                    return render_template("auth/login.html"), 503

                session.clear()
                session["pending_login_challenge"] = challenge_token
                session["pending_login_email"] = user["email"]
                if local_mode:
                    session["development_login_code"] = verification_code
                flash("Enter the one-time code to finish signing in.", "success")
                return redirect(url_for("auth.verify_login_mfa"))

            session.clear()
            session["user_id"] = result["user"]["id"]
            session["username"] = result["user"]["username"]
            session["role"] = result["user"]["role"]
            record_successful_login(
                current_app.config["DATABASE_PATH"], result["user"]["id"]
            )
            return redirect("/dashboard/")

        flash(result["message"], "danger")
        if result.get("blocked"):
            return render_template("auth/login.html"), 429

    return render_template("auth/login.html")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/auth/login")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # 后端验证
        error = _validate_registration(username, email, password, confirm_password)
        if error:
            flash(error, "danger")
            return render_template("auth/register.html"), 400

        try:
            verification_code = create_pending_user_registration(
                db_path=current_app.config["DATABASE_PATH"],
                username=username,
                email=email,
                password=password,
                bcrypt_rounds=current_app.config["BCRYPT_LOG_ROUNDS"],
                verification_secret=current_app.config["SECRET_KEY"],
            )
        except sqlite3.IntegrityError:
            flash("Unable to start registration. Username or email may already exist.", "danger")
        except ValueError as error:
            flash(str(error), "danger")
        else:
            local_mode = _is_local_verification_mode()
            if local_mode:
                session["development_registration_code"] = verification_code
            else:
                session.pop("development_registration_code", None)

            if is_smtp_configured(current_app.config):
                try:
                    send_email(
                        current_app.config,
                        to_address=email,
                        subject="Secure Campus Helpdesk email verification",
                        body=(
                            f"Your verification code is {verification_code}. "
                            "It expires in 10 minutes and can be used once."
                        ),
                    )
                except Exception:
                    current_app.logger.exception("Registration verification email failed")
                    if not local_mode:
                        delete_pending_user_registration(
                            current_app.config["DATABASE_PATH"], email
                        )
                        flash("Unable to send the verification email. Please try again later.", "danger")
                        return render_template("auth/register.html"), 503
                    flash("SMTP email could not be sent. Use the local development code below.", "warning")
                else:
                    if local_mode:
                        flash(f"Local demo verification code: {verification_code}", "info")
            elif local_mode:
                flash(f"Development verification code: {verification_code}", "info")
            else:
                delete_pending_user_registration(current_app.config["DATABASE_PATH"], email)
                flash("Email verification is temporarily unavailable.", "danger")
                return render_template("auth/register.html"), 503

            session["pending_registration_email"] = email
            flash("Enter the one-time code sent to your email.", "success")
            return redirect(url_for("auth.verify_email"))

    return render_template("auth/register.html")


@auth_bp.route("/verify-email", methods=["GET", "POST"])
def verify_email():
    pending_email = session.get("pending_registration_email", "")
    if not pending_email:
        flash("Enter your details on the registration page to begin.", "warning")
        return redirect(url_for("auth.register"))

    if request.method == "POST":
        email = request.form.get("email", pending_email).strip().lower()
        code = request.form.get("code", "").strip()
        actor = current_user()
        try:
            verified = verify_pending_user_registration(
                current_app.config["DATABASE_PATH"],
                email,
                code,
                verification_secret=current_app.config["SECRET_KEY"],
                actor_user_id=actor["id"] if actor and actor["role"] == "admin" else None,
            )
        except sqlite3.IntegrityError:
            verified = False
            flash("That username or email is already registered.", "danger")
            if actor and actor["role"] == "admin":
                return redirect(url_for("auth.admin_users"))
            return redirect(url_for("auth.register"))

        if verified:
            session.pop("pending_registration_email", None)
            session.pop("development_registration_code", None)
            flash("Email verified. You can now sign in.", "success")
            if actor and actor["role"] == "admin":
                return redirect(url_for("auth.admin_users"))
            return redirect(url_for("auth.login"))
        flash("The code is invalid, expired, or has reached its attempt limit.", "danger")
        pending_email = email

    return render_template(
        "auth/verify_email.html",
        email=pending_email,
        development_code=session.get("development_registration_code"),
    )


@auth_bp.route("/verify-login-mfa", methods=["GET", "POST"])
def verify_login_mfa():
    challenge_token = session.get("pending_login_challenge")
    if not challenge_token:
        flash("Please log in to request a verification code.", "warning")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        user = verify_login_mfa_challenge(
            current_app.config["DATABASE_PATH"],
            challenge_token,
            code,
            current_app.config["SECRET_KEY"],
        )
        if user:
            record_successful_login(current_app.config["DATABASE_PATH"], user["id"])
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            flash("You are now signed in.", "success")
            return redirect(url_for("dashboard.index"))

        log_security_event(
            db_path=current_app.config["DATABASE_PATH"],
            source_ip=_trusted_client_ip(),
            user_agent=request.headers.get("User-Agent", ""),
            payload="Login MFA verification failed",
            event_type="BRUTE_FORCE",
            request_path=request.path,
            request_method=request.method,
            writer=current_app.extensions.get("security_log_writer"),
        )
        flash("The code is invalid, expired, or has reached its attempt limit.", "danger")

    return render_template(
        "auth/verify_login_mfa.html",
        email=session.get("pending_login_email", ""),
        development_code=session.get("development_login_code"),
    )


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email_address = request.form.get("email", "")
        token = create_password_reset_token(
            current_app.config["DATABASE_PATH"],
            email_address,
        )
        if token:
            reset_url = url_for("auth.reset_password", token=token, _external=True)
            if is_smtp_configured(current_app.config):
                try:
                    send_email(
                        current_app.config,
                        to_address=email_address.strip(),
                        subject="Secure Campus Helpdesk password reset",
                        body=(
                            "Use the link below to reset your password. "
                            "This link expires in 30 minutes.\n\n"
                            f"{reset_url}\n\n"
                            "If you did not request this, ignore this email."
                        ),
                    )
                except Exception:
                    current_app.logger.exception("Password reset email failed")
            elif current_app.config.get("ENV_NAME") != "production":
                reset_url = url_for("auth.reset_password", token=token)
                flash(f"Development reset link: {reset_url}", "success")
                return redirect(url_for("auth.login"))

        flash("If the account exists, password reset instructions will be issued.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/forgot_password.html")


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("auth/reset_password.html", token=token), 400
        if not PASSWORD_POLICY.match(password):
            flash("Password must be 8+ characters with upper, lower, digit, and symbol.", "danger")
            return render_template("auth/reset_password.html", token=token), 400
        if reset_password_with_token(
            current_app.config["DATABASE_PATH"],
            token,
            password,
            bcrypt_rounds=current_app.config["BCRYPT_LOG_ROUNDS"],
        ):
            flash("Password reset successful. Please log in.", "success")
            return redirect(url_for("auth.login"))
        flash("Invalid or expired reset token.", "danger")
        return render_template("auth/reset_password.html", token=token), 400

    return render_template("auth/reset_password.html", token=token)


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = current_user()
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")
        if len(full_name) > 100:
            flash("Full name must be 100 characters or fewer.", "danger")
            return render_template("auth/profile.html", user=user), 400
        if (new_password or confirm_password) and new_password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("auth/profile.html", user=user), 400
        if new_password and not PASSWORD_POLICY.match(new_password):
            flash("Password must be 8+ characters with upper, lower, digit, and symbol.", "danger")
            return render_template("auth/profile.html", user=user), 400
        try:
            update_user_profile(
                db_path=current_app.config["DATABASE_PATH"],
                user_id=user["id"],
                full_name=full_name,
                email=user["email"],
                new_password=new_password,
                bcrypt_rounds=current_app.config["BCRYPT_LOG_ROUNDS"],
            )
        except sqlite3.IntegrityError:
            flash("Unable to update profile.", "danger")
        else:
            flash("Profile updated successfully.", "success")
            return redirect(url_for("auth.profile"))

    return render_template("auth/profile.html", user=current_user())


@auth_bp.route("/admin/users")
@admin_required
def admin_users():
    search = request.args.get("search", "").strip()
    role = request.args.get("role", "").strip()
    if role and role not in ALLOWED_ROLES:
        flash("Invalid role filter.", "danger")
        role = ""

    users = list_users(
        db_path=current_app.config["DATABASE_PATH"],
        search=search,
        role=role,
    )
    return render_template(
        "auth/admin_users.html",
        users=users,
        filters={"search": search, "role": role},
        roles=ALLOWED_ROLES,
    )


@auth_bp.route("/admin/users/new", methods=["GET", "POST"])
@admin_required
def admin_create_user():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "student")

        if role != "admin":
            flash("Create student accounts through Register Student so email ownership is verified.", "danger")
            return render_template("auth/admin_create_user.html"), 400

        error = _validate_admin_user(username, email, password, role)
        if error:
            flash(error, "danger")
            return render_template("auth/admin_create_user.html"), 400

        if not PASSWORD_POLICY.match(password):
            flash("Password must be 8+ characters with upper, lower, digit, and symbol.", "danger")
            return render_template("auth/admin_create_user.html"), 400

        try:
            create_user(
                db_path=current_app.config["DATABASE_PATH"],
                username=username,
                email=email,
                password=password,
                role=role,
                bcrypt_rounds=current_app.config["BCRYPT_LOG_ROUNDS"],
                actor_user_id=session["user_id"],
            )
        except sqlite3.IntegrityError:
            flash("Unable to create user. Username or email already exists.", "danger")
        except ValueError as error:
            flash(str(error), "danger")
        except Exception:
            current_app.logger.exception("Admin user creation failed")
            flash("Unable to create user. Please check the details and try again.", "danger")
        else:
            flash("User created successfully.", "success")
            return redirect(url_for("auth.admin_users"))

    return render_template("auth/admin_create_user.html")


@auth_bp.route("/admin/users/<int:user_id>/active", methods=["POST"])
@admin_required
def admin_set_user_active(user_id):
    is_active = request.form.get("is_active") == "1"
    if session.get("user_id") == user_id and not is_active:
        flash("You cannot disable your own active admin session.", "danger")
        return redirect(url_for("auth.admin_users"))

    set_user_active(
        db_path=current_app.config["DATABASE_PATH"],
        user_id=user_id,
        is_active=is_active,
        actor_user_id=session.get("user_id"),
    )
    flash("User status updated successfully.", "success")
    return redirect(url_for("auth.admin_users"))


@auth_bp.route("/admin/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def admin_reset_user_password(user_id):
    new_password = request.form.get("password", "")
    if not PASSWORD_POLICY.match(new_password):
        flash("Password must be 8+ characters with upper, lower, digit, and symbol.", "danger")
        return redirect(url_for("auth.admin_users"))

    reset_user_password(
        db_path=current_app.config["DATABASE_PATH"],
        user_id=user_id,
        new_password=new_password,
        bcrypt_rounds=current_app.config["BCRYPT_LOG_ROUNDS"],
        actor_user_id=session.get("user_id"),
    )
    flash("Password reset successfully.", "success")
    return redirect(url_for("auth.admin_users"))


def _validate_registration(username, email, password, confirm_password):
    if not username or len(username) < 3:
        return "Username must be at least 3 characters."
    if len(username) > 50 or len(email) > 254:
        return "Username or email is too long."
    try:
        registration_email(email)
    except ValueError as error:
        return str(error)
    if password != confirm_password:
        return "Passwords do not match."
    if not PASSWORD_POLICY.match(password):
        return "Password must be at least 8 characters and include uppercase, lowercase, digit, and special character."
    return None


def _validate_admin_user(username, email, password, role):
    if not username or len(username) < 3:
        return "Username must be at least 3 characters."
    if len(username) > 50 or len(email) > 254:
        return "Username or email is too long."
    try:
        registration_email(email)
    except ValueError as error:
        return str(error)
    if role not in ALLOWED_ROLES:
        return "Invalid user role."
    if not PASSWORD_POLICY.match(password):
        return "Password must be 8+ characters with upper, lower, digit, and symbol."
    return None


def _trusted_client_ip():
    return request.remote_addr or "unknown"


def _is_local_verification_mode():
    return current_app.testing or current_app.config.get("ENV_NAME") in {
        "development",
        "testing",
    }


def _login_mfa_enabled():
    return bool(current_app.config.get("LOGIN_MFA_ENABLED", not current_app.testing))


def _get_client_ip():
    """Use the address validated by WSGI proxy middleware, when configured."""
    return request.remote_addr or "unknown"


def _login_failure_limit():
    return int(
        get_security_settings(current_app.config["DATABASE_PATH"]).get(
            "login_failure_limit",
            current_app.config["LOGIN_FAILURE_LIMIT"],
        )
    )


def _login_lock_minutes():
    return int(
        get_security_settings(current_app.config["DATABASE_PATH"]).get(
            "login_lock_minutes",
            current_app.config["LOGIN_LOCK_MINUTES"],
        )
    )


def _login_attempt_window_minutes():
    return int(
        get_security_settings(current_app.config["DATABASE_PATH"]).get(
            "login_attempt_window_minutes",
            15,
        )
    )
