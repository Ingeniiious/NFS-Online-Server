"""ExA Cup: a login is not held up by the Messenger socket an earlier login left behind."""
from __future__ import annotations

import socket
from threading import Event, Thread
import time
import unittest
from unittest import mock

from classic.core.catalog import GameId
from classic.ea.social import SocialService
from classic.protocols.control import ClassicControlProfile, ClassicControlService
from classic.protocols.messenger import ClassicMessengerAdapter
from common.messenger import EAMessengerFrame
from common.messenger.hub import EAMessengerHub

HOME = "192.0.2.10"
AUTH = EAMessengerFrame.from_fields("AUTH", {"PROD": "NFS-CONSOLE-2005"}, transaction=0)


class LeftOverMessengerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1000.0
        self.social = SocialService(clock=lambda: self.now)
        self.adapter = ClassicMessengerAdapter(
            ClassicControlService(
                self.social,
                profile=ClassicControlProfile.for_game(GameId.UNDERGROUND2),
            ),
            game=GameId.UNDERGROUND2,
        )
        self.port = 40000

    def login(self, lobby: str, persona: str) -> None:
        self.social.register_lobby(
            lobby, persona, persona, HOME, game_id=GameId.UNDERGROUND2.value
        )

    def messenger(self):
        """A socket that sends the stock game's AUTH, which names nobody."""
        self.port += 1
        context = self.adapter.open((HOME, self.port), lambda _wire: True, now=self.now)
        return context, self.adapter.dispatch(AUTH, context, now=self.now)

    def wait(self, context, seconds: float = 3.1):
        self.now += seconds
        return self.adapter.poll(context, now=self.now)

    def end(self, lobby: str) -> None:
        """The lobby noticed that the line is gone; the Messenger socket never closed."""
        self.social.unregister_lobby(lobby)

    def test_a_dropped_line_does_not_block_the_next_login(self) -> None:
        self.login("lobby-1", "Alice")
        old, answer = self.messenger()
        self.assertTrue(answer)
        self.now += 600
        self.end("lobby-1")
        self.login("lobby-2", "Alice")
        self.now += 0.5
        new, answer = self.messenger()
        self.assertEqual(answer, [])
        self.assertTrue(self.wait(new), "the game waits for this answer on its login screen")
        self.assertEqual(new.control.persona, "Alice")
        self.assertTrue(new.control.authenticated)
        self.assertTrue(self.adapter.close_requested(old))
        self.adapter.close(old)
        self.assertTrue(self.social._online_locked("alice"), "closing the old one leaves the new one alone")
        self.assertEqual(set(self.social._control_lobby), set(self.social._control_senders))

    def test_the_same_login_keeps_its_socket(self) -> None:
        self.login("lobby-1", "Alice")
        self.now += 0.5
        first, _ = self.messenger()
        self.now += 0.5
        second, answer = self.messenger()
        self.assertEqual(answer, [])
        self.assertEqual(self.wait(second), [])
        self.assertFalse(self.adapter.close_requested(first))
        self.assertFalse(second.control.authenticated)

    def test_a_friend_at_the_same_address_gets_the_own_name(self) -> None:
        self.login("alice-1", "Alice")
        alice, _ = self.messenger()
        self.now += 400
        self.end("alice-1")
        self.login("alice-2", "Alice")  # back from a race on the socket that still works
        self.login("bob-1", "Bob")
        bob, _ = self.messenger()
        self.assertEqual(bob.control.persona, "Bob")
        self.assertFalse(self.adapter.close_requested(alice))

    def test_a_friend_whose_login_is_not_in_yet_waits(self) -> None:
        for since_alice, late in ((1.0, 2.0), (60.0, 9.0)):
            with self.subTest(since_alice=since_alice, late=late):
                self.setUp()
                self.login("alice-1", "Alice")
                alice, _ = self.messenger()
                self.now += 400
                self.end("alice-1")
                self.login("alice-2", "Alice")
                self.now += since_alice
                bob, answer = self.messenger()  # ahead of Bob's own lobby login
                self.assertEqual(answer, [])
                self.assertEqual(self.wait(bob, late), [])
                self.assertFalse(self.adapter.close_requested(alice))
                self.login("bob-1", "Bob")
                self.assertTrue(self.adapter.poll(bob, now=self.now))
                self.assertEqual(bob.control.persona, "Bob")

    def test_two_friends_back_from_one_race_and_one_lost_the_line(self) -> None:
        self.login("alice-1", "Alice")
        alice, _ = self.messenger()
        self.login("bob-1", "Bob")
        bob, _ = self.messenger()
        self.now += 400
        self.end("alice-1")
        self.end("bob-1")
        self.login("bob-2", "Bob")
        self.now += 0.4
        again, _ = self.messenger()
        self.now += 0.4
        self.login("alice-2", "Alice")  # while Bob's new socket waits; Alice's old one still works
        self.assertTrue(self.wait(again))
        self.assertEqual(again.control.persona, "Bob")
        self.assertTrue(self.adapter.close_requested(bob))
        self.assertFalse(self.adapter.close_requested(alice))

    def test_both_friends_dropped(self) -> None:
        for name in ("Alice", "Bob"):
            self.login(f"{name}-1", name)
            self.messenger()
        self.now += 600
        for name in ("Alice", "Bob"):
            self.end(f"{name}-1")
        for name in ("Alice", "Bob"):
            self.now += 8
            self.login(f"{name}-2", name)
            self.now += 0.5
            context, _ = self.messenger()
            self.assertTrue(self.wait(context))
            self.assertEqual(context.control.persona, name)

    def test_the_other_game_keeps_its_socket_while_its_session_runs(self) -> None:
        most_wanted = ClassicMessengerAdapter(
            ClassicControlService(
                self.social,
                profile=ClassicControlProfile.for_game(GameId.MOST_WANTED),
            ),
            game=GameId.MOST_WANTED,
        )
        self.social.register_lobby("mw-1", "Alice", "Alice", HOME, game_id=GameId.MOST_WANTED.value)
        running = most_wanted.open((HOME, 50001), lambda _wire: True, now=self.now)
        self.assertTrue(most_wanted.dispatch(AUTH, running, now=self.now))
        self.now += 60
        self.login("u2-1", "Alice")
        waiting, _ = self.messenger()
        self.assertEqual(self.wait(waiting), [])
        self.assertFalse(most_wanted.close_requested(running))
        self.now += 5
        self.end("mw-1")  # that session ended without a goodbye: the name is free for this one
        self.assertTrue(self.adapter.poll(waiting, now=self.now))
        self.assertTrue(most_wanted.close_requested(running))

    def test_the_hub_closes_the_old_connection(self) -> None:
        self.social._clock = time.time
        self.enterContext(mock.patch("classic.protocols.messenger.TAKE_OVER_WAIT", 0.1))
        hub = EAMessengerHub([self.adapter], poll_interval=0.02)
        stop = Event()
        threads = []

        def connect(port: int) -> socket.socket:
            ours, theirs = socket.socketpair()
            thread = Thread(target=hub.handle_connection, args=(theirs, (HOME, port), stop), daemon=True)
            thread.start()
            threads.append(thread)
            ours.settimeout(3)
            ours.sendall(AUTH.encode())
            return ours

        self.login("lobby-1", "Alice")
        old = connect(41001)
        self.assertTrue(old.recv(512))
        self.social.unregister_lobby("lobby-1")
        time.sleep(0.05)
        self.login("lobby-2", "Alice")
        new = connect(41002)
        self.assertTrue(new.recv(512))
        threads[0].join(3)
        self.assertFalse(threads[0].is_alive(), "the left-over connection ends")
        self.assertTrue(threads[1].is_alive())
        stop.set()
        threads[1].join(3)
        old.close()
        new.close()


if __name__ == "__main__":
    unittest.main()
