"""Shared by every test module: a guard that keeps the suite off the network,
and a clock for the tests that time a pattern.

The guard. Every client takes a fake session, and the tests of main stay
offline through --budget 0. Neither holds when the code under test is wrong:
with the budget check or the session default broken, a plain `pytest` sent
real, unpaced requests to Telegraph and to the four feeds (found on 22
November by breaking those lines on purpose). So no test can open a
connection or resolve a name, and a test that tries fails and says where to.

The clock. A page is up to 64 KB and whoever posts it chooses every character, so the
suite holds tests that a pattern stays quick on a long run. Their limit is one
second, chosen on the laptop, where a good pattern takes a tenth of that and a
bad one took 4 to 54 seconds.

A wall clock and a fixed second do not travel. The VPS has one CPU, slower
than the laptop's, and on 23 November the slowest of these tests took 1.0 to
1.2 seconds there while the re-redaction pass was running beside them: half
of that was time spent waiting for the CPU. Nothing was slow; the second was
the laptop's. (The slowest, a test of the JWT pattern, was removed that
night; the tests of a crafted page were the next.)

So the clock here counts CPU time, which another process cannot add to, and
divides it by how many times slower than the laptop this machine is: 5 to 7
on the VPS. "Under a second" then means what it meant where the limit was
chosen.
"""

import re
import socket
import time

import pytest

# A row of a parametrized test is named after its values, and a value can be
# a made-up page of 4,000 characters: a failing row then printed as a wall
# (72 names were over 300 characters on 6 December, the longest 4,212). A
# string longer than LONG_ID_CHARS is named by its start and its length
LONG_ID_CHARS = 80
LONG_ID_START_CHARS = 40


def pytest_make_parametrize_id(config, val, argname):
    """Names a long string in a parametrized test's name by its start and its length

    Args:
        config: the pytest configuration, not used
        val: one value of one row
        argname: the name of the argument it is a value of, not used

    Returns:
        str | None: the short name with line ends and other alphabets written
            as escapes; None for any other value, which leaves the name to
            pytest
    """
    if isinstance(val, str) and len(val) > LONG_ID_CHARS:
        start = val[:LONG_ID_START_CHARS].encode("unicode_escape").decode("ascii")
        return f"{start}... {len(val):,} characters"
    return None


class NetworkUse(OSError):
    """Raised in place of a connection or a name lookup

    An OSError, because that is what a real failure to connect is: the code
    under test handles it the way it would handle the network being down.
    """


@pytest.fixture(autouse=True)
def network_refused(monkeypatch):
    """Keeps every test off the network and fails the one that tried

    Two doors are shut: socket.getaddrinfo, which is where a host name is
    resolved (a DNS query is traffic too), and socket.socket.connect. The
    clients turn a failed request into an Outcome or a Verdict and carry on,
    so the refusal alone would not fail a test; the list checked at the end
    does.
    """
    tried = []

    def refuse_lookup(host, *args, **kwargs):
        tried.append(str(host))
        raise NetworkUse(f"the suite is offline; a test looked up {host}")

    def refuse_connect(sock, address, *args, **kwargs):
        tried.append(str(address))
        raise NetworkUse(f"the suite is offline; a test connected to {address}")

    monkeypatch.setattr(socket, "getaddrinfo", refuse_lookup)
    monkeypatch.setattr(socket.socket, "connect", refuse_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse_connect)
    yield
    assert not tried, f"this test tried to reach the network: {sorted(set(tried))}"


# The yardstick: one pattern over one text, both fixed. The pattern never
# matches: from every letter it reads up to 400 more, finds no digit and gives
# them back, which is the kind of work the timed patterns do on a long run.
# YARDSTICK_S is the CPU time it took on the laptop (22 November 2026, Python
# 3.14, quickest of three). The VPS took 0.36 to 0.51 s the same night
YARDSTICK_PATTERN = re.compile(r"[a-z]{2,400}\d")
YARDSTICK_TEXT = "abcdefgh" * 4000
YARDSTICK_S = 0.070
YARDSTICK_RUNS = 3


def cpu_seconds(work) -> float:
    """Function to time one piece of work in CPU seconds of this process

    Args:
        work: a function of no arguments

    Returns:
        float: the CPU time work() took; time spent waiting for another
            process to leave the CPU is not counted
    """
    started = time.process_time()
    work()
    return time.process_time() - started


def read_yardstick() -> None:
    for _match in YARDSTICK_PATTERN.finditer(YARDSTICK_TEXT):
        pass


@pytest.fixture(scope="session")
def slowdown() -> float:
    """How many times slower than the laptop this machine is, and never under 1

    The quickest of a few runs, measured once per session. A machine quicker
    than the laptop keeps the plain second.
    """
    quickest = min(cpu_seconds(read_yardstick) for _ in range(YARDSTICK_RUNS))
    return max(1.0, quickest / YARDSTICK_S)


@pytest.fixture
def laptop_seconds(slowdown):
    """A clock: laptop_seconds(work) runs work() and gives the seconds it would
    have taken on the laptop, so a test can say `< 1.0` and mean the same thing
    on every machine
    """

    def clock(work) -> float:
        return cpu_seconds(work) / slowdown

    return clock
