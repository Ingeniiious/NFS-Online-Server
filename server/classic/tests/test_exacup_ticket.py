"""ExA Cup automatic login (classic/exa_ticket.py, ExA Cup repo docs/NFS-ONLINE.md)."""

import base64
import hashlib
import hmac
import json
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from common.accounts import SQLiteAccountDatabase
from classic.accounts.credentials import CredentialStore
from classic.accounts.identity import IdentityStore
from classic.accounts.sqlite_backend import SQLiteCredentialStore, SQLiteIdentityStore
from classic.exa_ticket import ExaTicket, verify_ticket
from classic.games.most_wanted.auth import create_auth_service as create_mw_auth_service
from classic.games.underground2.auth import create_auth_service as create_u2_auth_service
from classic.protocols.password import make_password_token
from classic.protocols.auth import ClassicActiveSessionRegistry, ClassicAuthContext

SECRET = b"s" * 48


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_ticket(user_id: str, persona: str, expiry: int, secret: bytes = SECRET) -> str:
    """What the ExA Cup api issues (apps/api/src/lib/nfsmw.ts)."""
    body = _b64(json.dumps({"u": user_id, "p": persona, "e": expiry}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret, ("exa1." + body).encode(), hashlib.sha256).digest())
    return f"exa1.{body}.{sig}"


class TicketVerifyTests(unittest.TestCase):
    def test_the_api_vector_verifies(self) -> None:
        """The exact ticket the ExA Cup api's test signs (apps/api/src/lib/nfsmw.test.ts)."""
        vector = (
            "exa1.eyJ1IjoidXNlci0xIiwicCI6IlJhY2VyXzAxIiwiZSI6MTgwMDAwMDAwMH0"
            ".q9jLCPTdRQhqolal-6L_pl5cT2wnIAT8rl3aZ4Uglhk"
        )
        self.assertEqual(verify_ticket(vector, SECRET, now=1_800_000_000 - 1), ExaTicket("user-1", "Racer_01"))
        self.assertIsNone(verify_ticket(vector, SECRET, now=1_800_000_001))

    def test_a_good_ticket_names_its_account(self) -> None:
        later = int(time.time()) + 600
        ticket = verify_ticket(make_ticket("user-1", "Racer_01", later), SECRET)
        self.assertEqual(ticket, ExaTicket(user_id="user-1", persona="Racer_01"))
        self.assertEqual(ticket.account_name, "x" + hashlib.sha256(b"user-1").hexdigest()[:24])

    def test_a_forged_expired_or_odd_ticket_is_refused(self) -> None:
        later = int(time.time()) + 600
        good = make_ticket("user-1", "Racer", later)
        self.assertIsNone(verify_ticket(make_ticket("user-1", "Racer", later, secret=b"o" * 48), SECRET))
        self.assertIsNone(verify_ticket(good[:-2] + ("AA" if good[-2:] != "AA" else "BB"), SECRET))
        self.assertIsNone(verify_ticket(make_ticket("user-1", "Racer", int(time.time()) - 1), SECRET))
        self.assertIsNone(verify_ticket(make_ticket("user-1", "no spaces!", later), SECRET))
        self.assertIsNone(verify_ticket(make_ticket("user-1", "ab", later), SECRET))
        self.assertIsNone(verify_ticket("exa1.only-one-part", SECRET))
        self.assertIsNone(verify_ticket("not-a-ticket", SECRET))
        self.assertIsNone(verify_ticket(good, b""))


class TicketLoginTests(unittest.TestCase):
    """On the production store (SQLite: persona names are unique across accounts)."""

    def setUp(self) -> None:
        self._dir = TemporaryDirectory()
        root = Path(self._dir.name)
        database = SQLiteAccountDatabase(root / "accounts.sqlite3", root / "users")
        self.credentials = SQLiteCredentialStore(database)
        self.credentials.create_account("someone", "pw-someone", persona="Taken", email="")
        self.service = create_mw_auth_service(
            self.credentials,
            SQLiteIdentityStore(database, token_factory=lambda: "classic-session-token."),
            active_sessions=ClassicActiveSessionRegistry(),
            auto_enroll=True,  # the private test's setting: tickets must never use it
            ticket_secret=SECRET,
        )

    def tearDown(self) -> None:
        self._dir.cleanup()

    def _login(self, password: str, conn: str = "c1", name: str = "anything"):
        return self.service.login(
            {"NAME": name, "PASS": password, "PSES": "Public Key"},
            ClassicAuthContext(connection_id=conn, client_ip="203.0.113.9", mask="Public Key"),
        )

    def test_the_first_ticket_creates_the_account_and_the_next_reuses_it(self) -> None:
        later = int(time.time()) + 600
        first = self._login(make_ticket("user-7", "Driver7", later), conn="c1")
        self.assertTrue(first.accepted, first.reason)
        account_name = "x" + hashlib.sha256(b"user-7").hexdigest()[:24]
        account = self.credentials.resolve_account(account_name)
        self.assertIsNotNone(account)
        self.assertEqual(account.persona, "Driver7")
        self.service.active_sessions = ClassicActiveSessionRegistry()
        again = self._login(make_ticket("user-7", "Driver7", later), conn="c2")
        self.assertTrue(again.accepted, again.reason)

    def test_a_taken_name_gets_a_suffix_instead_of_failing(self) -> None:
        reply = self._login(make_ticket("user-8", "Taken", int(time.time()) + 600))
        self.assertTrue(reply.accepted, reply.reason)
        account = self.credentials.resolve_account("x" + hashlib.sha256(b"user-8").hexdigest()[:24])
        self.assertNotEqual(account.persona, "Taken")
        self.assertTrue(account.persona.startswith("Taken_"))

    def test_a_bad_ticket_is_refused_and_enrolls_nothing(self) -> None:
        reply = self._login(make_ticket("user-9", "Nobody", int(time.time()) - 5))
        self.assertFalse(reply.accepted)
        self.assertEqual(reply.reason, "ticket_invalid")
        self.assertIsNone(self.credentials.resolve_account("anything"))
        self.assertIsNone(self.credentials.resolve_account("x" + hashlib.sha256(b"user-9").hexdigest()[:24]))

    def test_a_banned_account_cannot_come_back_with_a_ticket(self) -> None:
        later = int(time.time()) + 600
        self.assertTrue(self._login(make_ticket("user-10", "Bad", later), conn="c1").accepted)
        account_name = "x" + hashlib.sha256(b"user-10").hexdigest()[:24]
        self.credentials.set_banned(account_name, True)
        self.service.active_sessions = ClassicActiveSessionRegistry()
        reply = self._login(make_ticket("user-10", "Bad", later), conn="c2")
        self.assertFalse(reply.accepted)
        self.assertEqual(reply.reason, "banned")

    def _create(self, password: str, name: str = "typed"):
        return self.service.create_account(
            {"NAME": name, "PASS": password, "MAIL": "a@example.com", "PSES": "Public Key"},
            ClassicAuthContext(connection_id="create", client_ip="203.0.113.9", mask="Public Key"),
        )

    def test_the_games_create_account_with_a_ticket_makes_only_the_ticket_account(self) -> None:
        """Live 2026-12-16: players pressed the game's "Create account" and were
        refused (create_disabled; the factory keeps allow_create off). With the
        ticket in `acct` too, it answers with the ticket's account instead."""
        self.assertFalse(self.service.allow_create)
        later = int(time.time()) + 600
        reply = self._create(make_ticket("user-30", "Thirty", later))
        self.assertTrue(reply.accepted, reply.reason)
        self.assertEqual(reply.reason, "exa_ticket")
        account_name = "x" + hashlib.sha256(b"user-30").hexdigest()[:24]
        self.assertEqual(self.credentials.resolve_account(account_name).persona, "Thirty")
        self.assertIsNone(self.credentials.resolve_account("typed"))
        self.assertTrue(self._login(make_ticket("user-30", "Thirty", later)).accepted)

    def test_create_account_without_a_good_ticket_makes_nothing(self) -> None:
        reply = self._create("pw-typed")
        self.assertFalse(reply.accepted)
        self.assertEqual(reply.reason, "create_disabled")
        reply = self._create(make_ticket("user-31", "Nobody", int(time.time()) - 5))
        self.assertFalse(reply.accepted)
        self.assertEqual(reply.reason, "ticket_invalid")
        self.assertIsNone(self.credentials.resolve_account("typed"))
        self.assertIsNone(self.credentials.resolve_account("x" + hashlib.sha256(b"user-31").hexdigest()[:24]))

    def test_tickets_are_off_without_a_secret(self) -> None:
        service = create_mw_auth_service(
            CredentialStore(),
            IdentityStore(token_factory=lambda: "t."),
            active_sessions=ClassicActiveSessionRegistry(),
            ticket_secret=None,
        )
        reply = service.login(
            {"NAME": "x", "PASS": make_ticket("u", "Someone", int(time.time()) + 60), "PSES": "Public Key"},
            ClassicAuthContext(connection_id="c", client_ip="203.0.113.9", mask="Public Key"),
        )
        self.assertFalse(reply.accepted)
        self.assertEqual(reply.reason, "ticket_off")


if __name__ == "__main__":
    unittest.main()


class Underground2TicketTests(unittest.TestCase):
    """The UG2 factory wires the same shared ticket backend (the server half of
    docs/NFS-ONLINE.md's U2 automatic login). The stock U2 client encodes what
    the player typed with the session mask; the ticket still lands, decoded."""

    def setUp(self) -> None:
        self._dir = TemporaryDirectory()
        root = Path(self._dir.name)
        database = SQLiteAccountDatabase(root / "accounts.sqlite3", root / "users")
        self.credentials = SQLiteCredentialStore(database)
        self.service = create_u2_auth_service(
            self.credentials,
            SQLiteIdentityStore(database, token_factory=lambda: "classic-session-token."),
            active_sessions=ClassicActiveSessionRegistry(),
            auto_enroll=True,  # tickets must never use it
            ticket_secret=SECRET,
        )

    def tearDown(self) -> None:
        self._dir.cleanup()

    def _login(self, password: str, conn: str = "c1") -> object:
        return self.service.login(
            {"NAME": "anything", "PASS": password, "PSES": "Public Key"},
            ClassicAuthContext(connection_id=conn, client_ip="203.0.113.9", mask="Public Key"),
        )

    def test_a_ticket_logs_the_shared_account_in_for_underground2(self) -> None:
        later = int(time.time()) + 600
        reply = self._login(make_ticket("user-11", "Bay_Driver", later))
        self.assertTrue(reply.accepted, reply.reason)
        account = self.credentials.resolve_account("x" + hashlib.sha256(b"user-11").hexdigest()[:24])
        self.assertIsNotNone(account)
        self.assertEqual(account.persona, "Bay_Driver")

    def test_a_u2_encoded_ticket_is_decoded_and_accepted(self) -> None:
        later = int(time.time()) + 600
        token = make_password_token(make_ticket("user-12", "Bayview", later), "Public Key")
        reply = self._login(token)
        self.assertTrue(reply.accepted, reply.reason)

    def test_underground2_tickets_are_off_without_a_secret(self) -> None:
        service = create_u2_auth_service(
            CredentialStore(),
            IdentityStore(token_factory=lambda: "t."),
            active_sessions=ClassicActiveSessionRegistry(),
            ticket_secret=None,
        )
        reply = service.login(
            {"NAME": "anything", "PASS": make_ticket("user-13", "Nobody", int(time.time()) + 600), "PSES": "Public Key"},
            ClassicAuthContext(connection_id="c1", client_ip="203.0.113.9", mask="Public Key"),
        )
        self.assertFalse(reply.accepted)
        self.assertEqual(reply.reason, "ticket_off")
