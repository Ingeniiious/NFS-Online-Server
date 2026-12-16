"""ExA Cup automatic login for Carbon (exa-cup repo: docs/NFS-ONLINE.md 2b).

The client plugin rewrites the game's acct/Login (and its acct/AddAccount,
the in-game "Create account") with name = the ExA Cup name and password = a
ticket the ExA Cup api signed. The server checks it
with the SAME backend as Most Wanted and Underground 2 (classic/exa_ticket.py,
EXA_LOGIN_SECRET), so one ExA Cup account is one account and one persona in
all three games. A ticket that does not verify is refused and is never
treated as a password, so it can never enroll an account, even with
AUTH_AUTO_ENROLL open.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from classic.accounts.sqlite_backend import (
    SQLiteCredentialStore as ClassicCredentialStore,
    SQLiteIdentityStore as ClassicIdentityStore,
)
from classic.games.most_wanted.auth import create_auth_service as create_mw_auth_service
from classic.protocols.auth import ClassicActiveSessionRegistry, ClassicAuthContext
from common.accounts import SQLiteAccountDatabase, SQLiteSessionRegistry
from carbon.accounts.sqlite_backend import SQLiteCredentialStore, SQLiteIdentityStore
from carbon.fesl.frame import FESLFrame, FESLStreamDecoder
from carbon.fesl.service import CarbonEndpoints, CarbonFESLService, FESLConnection

SECRET = b"s" * 48


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_ticket(user_id: str, persona: str, expiry: int, secret: bytes = SECRET) -> str:
    """What the ExA Cup api issues (apps/api/src/lib/nfsmw.ts issueNfsmwTicket)."""
    body = _b64(json.dumps({"u": user_id, "p": persona, "e": expiry}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret, ("exa1." + body).encode(), hashlib.sha256).digest())
    return f"exa1.{body}.{sig}"


def account_for(user_id: str) -> str:
    return "x" + hashlib.sha256(user_id.encode()).hexdigest()[:24]


class CarbonTicketLoginTests(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = TemporaryDirectory()
        root = Path(self._dir.name)
        # auto_enroll ON, the way the live box runs Carbon today: a ticket
        # must never reach the enrolment path.
        self.database = SQLiteAccountDatabase(root / "accounts.sqlite3", root / "users", auto_enroll=True)
        self.credentials = SQLiteCredentialStore(self.database)
        self.credentials.create_account("someone", "pw-someone", persona="Taken")
        tokens = iter(f"carbon-key-{n}." for n in range(100))
        self.service = self._service(SECRET, token_factory=lambda: next(tokens))

    def tearDown(self) -> None:
        self._dir.cleanup()

    def _service(self, secret: bytes | None, token_factory=None) -> CarbonFESLService:
        return CarbonFESLService(
            CarbonEndpoints("127.0.0.1", 13505, "127.0.0.1", 18215),
            SQLiteIdentityStore(self.database, token_factory=token_factory or (lambda: "carbon-key.")),
            credentials=self.credentials,
            authentication_mode="password",
            active_sessions=SQLiteSessionRegistry(self.database, game="carbon", server_id="carbon-test"),
            ticket_secret=secret,
        )

    def _login(self, password: str, *, name: str = "typed", conn: str = "c1", service=None):
        connection = FESLConnection(connection_id=conn)
        reply = (service or self.service).dispatch(
            FESLFrame.from_fields(
                "acct",
                {"TXN": "Login", "returnEncryptedInfo": "0", "name": name, "password": password, "macAddr": "$001122334455"},
                transaction=0xC0000002,
            ),
            connection,
        )[0]
        return reply, connection

    def test_the_first_ticket_creates_the_shared_account_and_the_next_reuses_it(self) -> None:
        later = int(time.time()) + 600
        reply, connection = self._login(make_ticket("user-7", "Driver7", later))
        self.assertNotIn("errorCode", reply.fields)
        self.assertEqual(reply.fields["TXN"], "Login")
        self.assertEqual(reply.fields["name"], "Driver7")
        self.assertEqual(reply.fields["displayName"], "Driver7")
        self.assertTrue(reply.fields["lkey"])
        self.assertEqual(connection.identity.account_name, account_for("user-7"))
        record = self.database.resolve_account(account_for("user-7"))
        self.assertEqual(record.primary_persona, "Driver7")
        self.assertEqual(record.personas, ("Driver7",))
        # The typed name made no account, even with auto-enrol on.
        self.assertIsNone(self.database.resolve_account("typed"))
        # The game's persona screen gets exactly that one persona.
        personas = self.service.dispatch(
            FESLFrame.from_fields("acct", {"TXN": "NuGetPersonas"}, transaction=3), connection
        )[0]
        self.assertEqual(personas.fields["personas.[]"], "1")
        self.assertEqual(personas.fields["personas.0"], "Driver7")
        self.service.disconnect(connection)

        again, second = self._login(make_ticket("user-7", "Driver7", later), conn="c2")
        self.assertNotIn("errorCode", again.fields)
        self.assertEqual(second.identity.account_name, account_for("user-7"))
        self.assertEqual(len([a for a in self.database.accounts() if a.account_name == account_for("user-7")]), 1)

    def test_most_wanted_and_carbon_share_one_account(self) -> None:
        """A player who first came through Most Wanted's ticket lands on the
        same account and persona in Carbon (and the reverse)."""
        later = int(time.time()) + 600
        mw = create_mw_auth_service(
            ClassicCredentialStore(self.database),
            ClassicIdentityStore(self.database, token_factory=lambda: "classic-token."),
            active_sessions=ClassicActiveSessionRegistry(),
            ticket_secret=SECRET,
        )
        accepted = mw.login(
            {"NAME": "x", "PASS": make_ticket("user-mw", "MwRacer", later), "PSES": "Public Key"},
            ClassicAuthContext(connection_id="mw-1", client_ip="203.0.113.9", mask="Public Key"),
        )
        self.assertTrue(accepted.accepted, accepted.reason)
        reply, connection = self._login(make_ticket("user-mw", "MwRacer", later))
        self.assertNotIn("errorCode", reply.fields)
        self.assertEqual(connection.identity.account_name, account_for("user-mw"))
        self.assertEqual(reply.fields["displayName"], "MwRacer")

        # Carbon first, then Most Wanted: still one account.
        self.service.disconnect(connection)
        reply, connection = self._login(make_ticket("user-c", "CarbonOne", later), conn="c3")
        self.assertNotIn("errorCode", reply.fields)
        self.service.disconnect(connection)
        accepted = mw.login(
            {"NAME": "x", "PASS": make_ticket("user-c", "CarbonOne", later), "PSES": "Public Key"},
            ClassicAuthContext(connection_id="mw-2", client_ip="203.0.113.9", mask="Public Key"),
        )
        self.assertTrue(accepted.accepted, accepted.reason)
        self.assertEqual(self.database.resolve_account(account_for("user-c")).primary_persona, "CarbonOne")

    def test_a_taken_name_gets_the_classic_suffix(self) -> None:
        reply, _ = self._login(make_ticket("user-8", "Taken", int(time.time()) + 600))
        self.assertNotIn("errorCode", reply.fields)
        persona = self.database.resolve_account(account_for("user-8")).primary_persona
        tag = hashlib.sha256(b"persona:user-8").hexdigest()
        self.assertEqual(persona, f"Taken_{tag[:3]}")
        self.assertEqual(reply.fields["displayName"], persona)

    def test_a_bad_ticket_is_refused_and_enrolls_nothing(self) -> None:
        later = int(time.time()) + 600
        cases = {
            "expired": make_ticket("user-9", "Nobody", int(time.time()) - 5),
            "forged": make_ticket("user-9", "Nobody", later, secret=b"o" * 48),
            "mangled": make_ticket("user-9", "Nobody", later)[:-3] + "AAA",
        }
        for label, ticket in cases.items():
            with self.subTest(label):
                reply, connection = self._login(ticket, name="Nobody")
                self.assertEqual(reply.fields["errorCode"], "122")
                self.assertIsNone(connection.identity)
        self.assertIsNone(self.database.resolve_account("Nobody"))
        self.assertIsNone(self.database.resolve_account(account_for("user-9")))

    def test_without_a_secret_tickets_are_off_and_never_a_password(self) -> None:
        service = self._service(None)
        reply, connection = self._login(make_ticket("user-11", "Eleven", int(time.time()) + 600), name="Eleven", service=service)
        self.assertEqual(reply.fields["errorCode"], "122")
        self.assertIsNone(connection.identity)
        self.assertIsNone(self.database.resolve_account("Eleven"))
        self.assertIsNone(self.database.resolve_account(account_for("user-11")))

    def test_banned_and_disabled_accounts_stay_out(self) -> None:
        later = int(time.time()) + 600
        reply, connection = self._login(make_ticket("user-10", "Bad", later))
        self.assertNotIn("errorCode", reply.fields)
        self.service.disconnect(connection)
        self.database.set_banned(account_for("user-10"), True)
        reply, connection = self._login(make_ticket("user-10", "Bad", later), conn="c2")
        self.assertEqual(reply.fields["errorCode"], "103")
        self.assertIsNone(connection.identity)

        reply, connection = self._login(make_ticket("user-12", "Off", later), conn="c3")
        self.service.disconnect(connection)
        self.database.set_enabled(account_for("user-12"), False)
        reply, connection = self._login(make_ticket("user-12", "Off", later), conn="c4")
        self.assertEqual(reply.fields["errorCode"], "102")
        self.assertIsNone(connection.identity)

    def test_a_typed_password_still_works_for_an_existing_account(self) -> None:
        """Launchers before the automatic login send what the player typed:
        the password path is unchanged."""
        reply, connection = self._login("pw-someone", name="someone")
        self.assertNotIn("errorCode", reply.fields)
        self.assertEqual(connection.identity.persona, "Taken")

    def _add_account(self, name: str, password: str, *, service=None):
        connection = FESLConnection(connection_id="add")
        return (service or self.service).dispatch(
            FESLFrame.from_fields(
                "acct",
                {
                    "TXN": "AddAccount", "name": name, "password": password,
                    "email": "a@example.com", "DOBDay": "1", "DOBMonth": "2", "DOBYear": "1990",
                    "countryCode": "IR",
                },
                transaction=0xC0000004,
            ),
            connection,
        )[0]

    def test_the_games_create_account_with_a_ticket_makes_only_the_ticket_account(self) -> None:
        """A player who presses the game's "Create account": the plugin puts
        the ticket there too, the ticket's account answers it, nothing typed is
        made, and the Login that follows signs in."""
        later = int(time.time()) + 600
        ticket = make_ticket("user-20", "Twenty", later)
        reply = self._add_account("Twenty", ticket)
        self.assertEqual(reply.fields["TXN"], "NuAddAccount")
        self.assertNotIn("errorCode", reply.fields)
        self.assertEqual(self.database.resolve_account(account_for("user-20")).primary_persona, "Twenty")
        self.assertIsNone(self.database.resolve_account("Twenty"))
        # Twice (the player presses it again): still one account, still fine.
        self.assertNotIn("errorCode", self._add_account("Twenty", ticket).fields)
        self.assertEqual(len([a for a in self.database.accounts() if a.account_name == account_for("user-20")]), 1)
        login, connection = self._login(ticket, name="Twenty")
        self.assertNotIn("errorCode", login.fields)
        self.assertEqual(connection.identity.account_name, account_for("user-20"))

    def test_create_account_with_a_bad_ticket_makes_nothing(self) -> None:
        reply = self._add_account("Nobody", make_ticket("user-21", "Nobody", int(time.time()) - 5))
        self.assertEqual(reply.fields["errorCode"], "120")
        self.assertIsNone(self.database.resolve_account("Nobody"))
        self.assertIsNone(self.database.resolve_account(account_for("user-21")))

    def test_typed_sign_up_follows_the_first_login_switch(self) -> None:
        # Open (today's live setting, for launchers without tickets): as before.
        reply = self._add_account("Typed_One", "pw-typed")
        self.assertNotIn("errorCode", reply.fields)
        self.assertIsNotNone(self.database.resolve_account("Typed_One"))
        # Closed: no account comes from the game's own form.
        self.database.auto_enroll = False
        self.credentials.auto_enroll = False
        reply = self._add_account("Typed_Two", "pw-typed")
        self.assertEqual(reply.fields["TXN"], "NuAddAccount")
        self.assertEqual(reply.fields["errorCode"], "120")
        self.assertIsNone(self.database.resolve_account("Typed_Two"))
        # ... while a ticket still answers it.
        reply = self._add_account("Driver22", make_ticket("user-22", "Driver22", int(time.time()) + 600))
        self.assertNotIn("errorCode", reply.fields)

    def test_the_wire_round_trip(self) -> None:
        """The exact bytes the rewritten client frame carries decode to a
        signed-in reply."""
        ticket = make_ticket("user-13", "Wire_13", int(time.time()) + 600)
        wire = (
            b"acct" + (0xC0000002).to_bytes(4, "big")
            + b"\x00\x00\x00\x00"
            + f"TXN=Login\nreturnEncryptedInfo=0\nname=Wire_13\npassword={ticket}\nmachineId=1\nmacAddr=$001122334455\n\x00".encode()
        )
        wire = wire[:8] + len(wire).to_bytes(4, "big") + wire[12:]
        frames = FESLStreamDecoder().feed(wire)
        self.assertEqual(len(frames), 1)
        connection = FESLConnection(connection_id="wire")
        reply = self.service.dispatch(frames[0], connection)[0]
        self.assertNotIn("errorCode", reply.fields)
        self.assertEqual(reply.fields["displayName"], "Wire_13")


if __name__ == "__main__":
    unittest.main()
