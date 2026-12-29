#!/usr/bin/env python3
"""
Seeded generator of synthetic auth.log lines. Uses only documentation IP ranges
and invented names. Usage: python generate_logs.py --seed 1 --scenarios 200
"""

import argparse
import random
from datetime import datetime, timedelta

NETWORKS = ["192.0.2.", "198.51.100.", "203.0.113."]
NAMES = ["alice", "bob", "carol", "dan", "eve", "frank", "grace", "heidi"]
HOST = "server"
START = datetime(2026, 1, 15, 10, 0, 0)


class Generator:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.now = START
        self.lines = []
        self.pid = 1000

    def _ip(self):
        return self.rng.choice(NETWORKS) + str(self.rng.randint(1, 254))

    def _line(self, program, message, seconds=0):
        self.now += timedelta(seconds=seconds)
        self.pid += 1
        stamp = self.now.strftime("%b %d %H:%M:%S")
        self.lines.append(f"{stamp} {HOST} {program}[{self.pid}]: {message}")

    def _ssh(self, result, user, ip, seconds=0):
        port = self.rng.randint(40000, 65000)
        self._line("sshd", f"{result} password for {user} from {ip} port {port} ssh2", seconds)

    def normal_login(self):
        self._ssh("Accepted", self.rng.choice(NAMES), self._ip(), self.rng.randint(30, 600))

    def mistyped_password(self):
        user, ip = self.rng.choice(NAMES), self._ip()
        for _ in range(self.rng.randint(1, 2)):
            self._ssh("Failed", user, ip, self.rng.randint(1, 20))
        self._ssh("Accepted", user, ip, self.rng.randint(1, 20))

    def brute_force(self, succeed):
        user, ip = self.rng.choice(NAMES), self._ip()
        for _ in range(self.rng.randint(5, 8)):
            self._ssh("Failed", user, ip, self.rng.randint(1, 8))
        if succeed:
            self._ssh("Accepted", user, ip, self.rng.randint(1, 20))

    def new_account(self):
        name = self.rng.choice(NAMES) + str(self.rng.randint(1, 99))
        self._line("useradd", f"new user: name={name}, UID={self.rng.randint(1000, 2000)}, "
                              f"GID={self.rng.randint(1000, 2000)}, home=/home/{name}, shell=/bin/bash",
                   self.rng.randint(30, 600))

    def sudo_grant(self):
        self._line("usermod", f"add '{self.rng.choice(NAMES)}' to group 'sudo'",
                   self.rng.randint(30, 600))

    def noise(self):
        self._line("cron", f"(root) CMD (/usr/lib/rotate-logs)", self.rng.randint(30, 600))


SCENARIOS = [
    ("normal_login", 30),
    ("mistyped_password", 20),
    ("brute_force_fail", 15),
    ("brute_force_success", 10),
    ("new_account", 5),
    ("sudo_grant", 5),
    ("noise", 15),
]


def generate(seed, scenarios):
    gen = Generator(seed)
    kinds = [name for name, weight in SCENARIOS for _ in range(weight)]
    for _ in range(scenarios):
        kind = gen.rng.choice(kinds)
        if kind == "normal_login":
            gen.normal_login()
        elif kind == "mistyped_password":
            gen.mistyped_password()
        elif kind == "brute_force_fail":
            gen.brute_force(succeed=False)
        elif kind == "brute_force_success":
            gen.brute_force(succeed=True)
        elif kind == "new_account":
            gen.new_account()
        elif kind == "sudo_grant":
            gen.sudo_grant()
        else:
            gen.noise()
    return gen.lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--scenarios", type=int, default=200)
    args = parser.parse_args()
    print("\n".join(generate(args.seed, args.scenarios)))


if __name__ == "__main__":
    main()
