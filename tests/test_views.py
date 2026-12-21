# tests/test_views.py
# Integration tests for Flask views using pytest-flask.

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest

from nrweb.session import SessionData

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_signed_cookie(app, session_data: SessionData) -> str:
    """Produce a signed session cookie value for use in test requests."""
    from itsdangerous import URLSafeTimedSerializer

    from nrweb.config import get_settings
    s = URLSafeTimedSerializer(get_settings().secret_key)
    return s.dumps(session_data.to_dict())


# ---------------------------------------------------------------------------
# Public routes (no login required)
# ---------------------------------------------------------------------------

def test_home_route_renders(client):
    with patch("nrweb.views.db_query") as mock_db:
        mock_db.return_value = (5, 3, 1)
        resp = client.get("/home")
    assert resp.status_code == 200


def test_root_redirects_to_home_or_renders(client):
    with patch("nrweb.views.db_query") as mock_db:
        mock_db.return_value = (5, 3, 1)
        resp = client.get("/")
    assert resp.status_code in (200, 302)


def test_rules_route(client):
    resp = client.get("/rules")
    assert resp.status_code == 200


def test_events_route(client):
    resp = client.get("/events")
    assert resp.status_code == 200


def test_linkedin_redirects(client):
    resp = client.get("/linkedin")
    assert resp.status_code == 303
    assert "linkedin.com" in resp.headers["Location"]


def test_survey_redirects(client):
    resp = client.get("/survey-dec2021")
    assert resp.status_code == 303
    assert "google.com" in resp.headers["Location"]


# ---------------------------------------------------------------------------
# Login flow
# ---------------------------------------------------------------------------

def test_login_redirects_to_discord(client):
    with patch("nrweb.views.DiscordOAuth") as MockOAuth:
        instance = MockOAuth.return_value
        instance.get_authorization_url.return_value = (
            "https://discord.com/oauth2/authorize?...", "test-state"
        )
        resp = client.get("/login")

    assert resp.status_code == 302
    assert "discord.com" in resp.headers["Location"]


def test_login_callback_error_param_redirects_home(client, app):
    resp = client.get("/login_callback?error=access_denied")
    assert resp.status_code == 302
    assert "/home" in resp.headers["Location"] or "/" in resp.headers["Location"]


def test_login_callback_invalid_state_redirects_login(client, app):
    resp = client.get("/login_callback?state=wrong&code=abc")
    assert resp.status_code == 302


def test_logout_clears_session(client, app):
    resp = client.get("/logout")
    assert resp.status_code == 302


# ---------------------------------------------------------------------------
# requires_login decorator
# ---------------------------------------------------------------------------

def test_myprofile_redirects_anonymous(client):
    resp = client.get("/myprofile")
    assert resp.status_code == 302
    assert "login" in resp.headers["Location"]


def test_myprofile_accessible_when_logged_in(client, app, logged_in_session):
    cookie_val = _make_signed_cookie(app, logged_in_session)
    db_user = MagicMock()
    db_user.permanent_roles = ["Member"]

    client.set_cookie("nrweb_session", cookie_val)
    with patch("nrweb.views.db_query", return_value=db_user), \
         patch("nrweb.views.DiscordAPI") as MockAPI:
        instance = MockAPI.return_value
        instance.get_user.return_value = {"id": "111222333", "username": "testuser"}

        resp = client.get("/myprofile")

    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# requires_member decorator
# ---------------------------------------------------------------------------

def test_members_route_forbidden_for_non_member(client, app, logged_in_session):
    cookie_val = _make_signed_cookie(app, logged_in_session)
    db_user = MagicMock()
    db_user.permanent_roles = ["periphery"]

    client.set_cookie("nrweb_session", cookie_val)
    with patch("nrweb.views.db_query", return_value=db_user):
        resp = client.get("/members")

    assert resp.status_code == 403


def test_members_route_accessible_for_member(client, app, logged_in_session):
    cookie_val = _make_signed_cookie(app, logged_in_session)
    db_user = MagicMock()
    db_user.permanent_roles = ["Member"]

    client.set_cookie("nrweb_session", cookie_val)
    with patch("nrweb.views.db_query") as mock_db:
        mock_db.side_effect = [db_user, []]
        resp = client.get("/members")

    assert resp.status_code == 200


def test_profile_not_found_returns_404(client, app, logged_in_session):
    cookie_val = _make_signed_cookie(app, logged_in_session)
    db_user_member = MagicMock()
    db_user_member.permanent_roles = ["Member"]

    client.set_cookie("nrweb_session", cookie_val)
    with patch("nrweb.views.db_query") as mock_db:
        mock_db.side_effect = [db_user_member, None]  # member check passes, profile not found
        resp = client.get("/members/99999")

    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Internal links point at real routes
# ---------------------------------------------------------------------------

def _internal_links(html: str) -> set[str]:
    import re

    return {m for m in re.findall(r'(?:href|src|action)="(/[^"#?]*)', html)}


def _assert_links_resolve(app, html: str) -> set[str]:
    from werkzeug.exceptions import MethodNotAllowed, NotFound

    adapter = app.url_map.bind("localhost")
    links = _internal_links(html)
    broken = []
    for path in sorted(links):
        try:
            adapter.match(path, method="GET")
        except NotFound:
            broken.append(path)
        except MethodNotAllowed:
            pass
    assert not broken, f"links to missing routes: {broken}"
    return links


def test_members_page_links_resolve(client, app, logged_in_session):
    """The member list links each name to that member's profile page."""
    from types import SimpleNamespace

    cookie_val = _make_signed_cookie(app, logged_in_session)
    db_user = MagicMock()
    db_user.permanent_roles = ["Member"]
    member = SimpleNamespace(
        id=444555666,
        name="someone",
        discriminator="0",
        member_number=7,
        first_joined_at=None,
        permanent_roles=["Member"],
    )

    client.set_cookie("nrweb_session", cookie_val)
    with patch("nrweb.views.db_query") as mock_db:
        mock_db.side_effect = [db_user, [member]]
        resp = client.get("/members")

    assert resp.status_code == 200
    links = _assert_links_resolve(app, resp.get_data(as_text=True))
    assert "/members/444555666" in links
    assert "/myprofile" in links  # the logged-in "My Profile" menu item


def test_myprofile_page_links_resolve(client, app, logged_in_session):
    cookie_val = _make_signed_cookie(app, logged_in_session)
    db_user = MagicMock()
    db_user.permanent_roles = ["Member"]

    client.set_cookie("nrweb_session", cookie_val)
    with patch("nrweb.views.db_query", return_value=db_user), \
         patch("nrweb.views.DiscordAPI") as MockAPI:
        MockAPI.return_value.get_user.return_value = {"id": "111222333", "username": "testuser"}
        resp = client.get("/myprofile")

    assert resp.status_code == 200
    _assert_links_resolve(app, resp.get_data(as_text=True))


def test_public_pages_links_resolve(client, app):
    for path in ("/home", "/rules", "/events"):
        with patch("nrweb.views.db_query", return_value=(5, 3, 1)):
            resp = client.get(path)
        assert resp.status_code == 200, path
        _assert_links_resolve(app, resp.get_data(as_text=True))


# ---------------------------------------------------------------------------
# Join form
# ---------------------------------------------------------------------------

def test_join_redirects_anonymous_to_login(client):
    resp = client.get("/join")
    assert resp.status_code == 302
    assert "login" in resp.headers["Location"]


def test_join_redirects_without_guilds_join_scope(client, app):
    session = SessionData(
        user_id="111",
        username="alice",
        access_token="tok",
        token_scope="identify",  # no guilds.join
    )
    cookie_val = _make_signed_cookie(app, session)

    client.set_cookie("nrweb_session", cookie_val)
    resp = client.get("/join")

    assert resp.status_code == 302
    assert "login" in resp.headers["Location"]


def test_join_shows_form_for_new_user(client, app, logged_in_session):
    cookie_val = _make_signed_cookie(app, logged_in_session)

    client.set_cookie("nrweb_session", cookie_val)
    with patch("nrweb.views.db_query", return_value=None), \
         patch("nrweb.views.get_settings") as mock_settings:
        mock_settings.return_value.guild_id = "123456789"
        resp = client.get("/join")

    assert resp.status_code == 200
    assert b"join" in resp.data.lower() or b"userclass" in resp.data.lower()


def test_join_post_missing_csrf_redirects(client, app, logged_in_session):
    cookie_val = _make_signed_cookie(app, logged_in_session)

    client.set_cookie("nrweb_session", cookie_val)
    resp = client.post(
        "/join",
        data={"userclass": "Member", "accept_general_rules": "on"},
    )

    assert resp.status_code == 302


def test_login_callback_preserves_internal_post_login_path_for_join_flow(client, app):
    session = SessionData(
        oauth_state="test-state",
        post_login_url="/members/42?tab=activity",
    )
    client.set_cookie("nrweb_session", _make_signed_cookie(app, session))

    with patch("nrweb.views.DiscordOAuth") as MockOAuth:
        instance = MockOAuth.return_value
        instance.exchange_code.return_value = MagicMock(
            access_token="access-token",
            refresh_token="refresh-token",
            scope="identify guilds.join",
        )
        instance.get_user.return_value = MagicMock(
            id="111222333",
            username="alice",
            discriminator="0",
            avatar=None,
        )

        resp = client.get("/login_callback?state=test-state&code=abc")

    assert resp.status_code == 302
    split = urlsplit(resp.headers["Location"])
    assert split.path == "/join"
    assert parse_qs(split.query)["next"] == ["/members/42?tab=activity"]


@pytest.mark.parametrize("target", ["https://evil.example/pwn", "//evil.example/pwn"])
def test_login_callback_discards_external_post_login_path(client, app, target):
    session = SessionData(
        oauth_state="test-state",
        post_login_url=target,
    )
    client.set_cookie("nrweb_session", _make_signed_cookie(app, session))

    with patch("nrweb.views.DiscordOAuth") as MockOAuth:
        instance = MockOAuth.return_value
        instance.exchange_code.return_value = MagicMock(
            access_token="access-token",
            refresh_token="refresh-token",
            scope="identify guilds.join",
        )
        instance.get_user.return_value = MagicMock(
            id="111222333",
            username="alice",
            discriminator="0",
            avatar=None,
        )

        resp = client.get("/login_callback?state=test-state&code=abc")

    assert resp.status_code == 302
    split = urlsplit(resp.headers["Location"])
    assert split.path == "/join"
    assert "next" not in parse_qs(split.query)


def test_join_success_redirects_to_internal_next_path(client, app, logged_in_session):
    client.set_cookie("nrweb_session", _make_signed_cookie(app, logged_in_session))
    db_user = MagicMock()
    db_user.permanent_roles = ["Member"]
    guild_role = MagicMock()
    guild_role.role_id = "role-123"

    with patch("nrweb.views.db_query") as mock_db, \
         patch("nrweb.views.get_settings") as mock_settings, \
         patch("nrweb.views.DiscordAPI") as MockAPI:
        mock_db.side_effect = [db_user, guild_role]
        mock_settings.return_value.guild_id = "123456789"
        MockAPI.return_value.add_guild_member.return_value = (True, 201)

        resp = client.get("/join", query_string={"next": "/members/42?tab=activity"})

    assert resp.status_code == 302
    split = urlsplit(resp.headers["Location"])
    assert split.path == "/members/42"
    assert split.query == "tab=activity"


def test_join_post_member_assigns_member_number(client, app, logged_in_session):
    import asyncio

    logged_in_session.csrf_token = "csrf-token"
    client.set_cookie("nrweb_session", _make_signed_cookie(app, logged_in_session))
    db_user = MagicMock()
    db_user.permanent_roles = ["Member"]
    fake_db = MagicMock()
    fake_db.users.upsert = AsyncMock()
    fake_db.users.add_permanent_role = AsyncMock()
    fake_db.users.assign_member_number = AsyncMock(return_value=12)
    fake_db.users.get = AsyncMock(return_value=db_user)
    fake_db.guilds.get_role_by_significance = AsyncMock(return_value=None)

    def run_db_query(coro_factory):
        return asyncio.run(coro_factory(fake_db))

    with patch("nrweb.views.db_query", side_effect=run_db_query), \
         patch("nrweb.views.get_settings") as mock_settings, \
         patch("nrweb.views.DiscordAPI") as MockAPI:
        mock_settings.return_value.guild_id = "123456789"
        MockAPI.return_value.add_guild_member.return_value = (True, 201)

        resp = client.post(
            "/join",
            data={
                "csrf_token": "csrf-token",
                "userclass": "Member",
                "accept_general_rules": "on",
                "accept_member_rules": "on",
            },
        )

    assert resp.status_code == 302
    fake_db.users.assign_member_number.assert_awaited_once_with(111222333)


@pytest.mark.parametrize("target", ["https://evil.example/pwn", "//evil.example/pwn"])
def test_join_success_rejects_external_next_path(client, app, logged_in_session, target):
    client.set_cookie("nrweb_session", _make_signed_cookie(app, logged_in_session))
    db_user = MagicMock()
    db_user.permanent_roles = ["Member"]
    guild_role = MagicMock()
    guild_role.role_id = "role-123"

    with patch("nrweb.views.db_query") as mock_db, \
         patch("nrweb.views.get_settings") as mock_settings, \
         patch("nrweb.views.DiscordAPI") as MockAPI:
        mock_db.side_effect = [db_user, guild_role]
        mock_settings.return_value.guild_id = "123456789"
        MockAPI.return_value.add_guild_member.return_value = (True, 201)

        resp = client.get("/join", query_string={"next": target})

    assert resp.status_code == 302
    split = urlsplit(resp.headers["Location"])
    assert split.path == "/"
    assert "evil.example" not in resp.headers["Location"]
