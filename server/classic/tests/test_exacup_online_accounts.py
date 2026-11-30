"""ExA Cup: the runtime status's account list (which accounts are signed in to a game's lobby)."""

from __future__ import annotations

import unittest
from threading import RLock
from types import SimpleNamespace

from classic.app import ClassicOnlineApplication


def peer(authenticated: bool, persona_selected: bool, account_name: str | None) -> SimpleNamespace:
    account = SimpleNamespace(account_name=account_name) if account_name is not None else None
    return SimpleNamespace(
        authenticated=authenticated,
        persona_selected=persona_selected,
        auth=SimpleNamespace(account=account),
    )


class OnlineAccountsTests(unittest.TestCase):
    def test_lists_signed_in_accounts_with_a_persona_sorted_once_each(self) -> None:
        peers = {
            1: peer(True, True, "xbbbbbbbbbbbbbbbbbbbbbbbb"),
            2: peer(True, False, "xcccccccccccccccccccccccc"),  # still choosing a persona
            3: peer(False, False, "xdddddddddddddddddddddddd"),  # never signed in
            4: peer(True, True, "xaaaaaaaaaaaaaaaaaaaaaaaa"),
            5: peer(True, True, "xaaaaaaaaaaaaaaaaaaaaaaaa"),  # the same account twice: once
            6: peer(True, True, None),  # no account on the context: skipped, never a crash
        }
        prelogin = SimpleNamespace(_connections_lock=RLock(), _connections=peers)
        self.assertEqual(
            ClassicOnlineApplication._online_accounts(prelogin),
            ["xaaaaaaaaaaaaaaaaaaaaaaaa", "xbbbbbbbbbbbbbbbbbbbbbbbb"],
        )

    def test_a_peer_without_an_auth_context_is_skipped(self) -> None:
        peers = {1: SimpleNamespace(authenticated=True, persona_selected=True)}
        prelogin = SimpleNamespace(_connections_lock=RLock(), _connections=peers)
        self.assertEqual(ClassicOnlineApplication._online_accounts(prelogin), [])

    def test_an_empty_lobby_is_an_empty_list(self) -> None:
        prelogin = SimpleNamespace(_connections_lock=RLock(), _connections={})
        self.assertEqual(ClassicOnlineApplication._online_accounts(prelogin), [])


if __name__ == "__main__":
    unittest.main()
