"""Write samples/linux_auth.log: a made-up SSH log with normal use, a password-guessing attack and one break-in pattern."""
import random
from datetime import datetime, timedelta
from pathlib import Path


def main():
    rng, start, lines = random.Random(4), datetime(2026, 11, 2), []
    add = lambda t, program, text: lines.append((t, f"{t:%b} {t.day:>2} {t:%H:%M:%S} web01 {program}[{rng.randrange(1000, 30000)}]: {text}"))
    staff = {"asha": "192.0.2.15", "dev": "192.0.2.21", "meera": "198.51.100.40"}
    for day in range(10):
        for user, ip in staff.items():
            if (start + timedelta(days=day)).weekday() >= 5:
                continue
            for _ in range(rng.randrange(1, 4)):
                t = start + timedelta(days=day, hours=rng.uniform(8, 17.5))
                if rng.random() < 0.15:
                    add(t, "sshd", f"Failed password for {user} from {ip} port {rng.randrange(30000, 60000)} ssh2")
                    t += timedelta(seconds=9)
                add(t, "sshd", f"Accepted publickey for {user} from {ip} port {rng.randrange(30000, 60000)} ssh2: ED25519 SHA256:example")
                add(t, "sshd", f"pam_unix(sshd:session): session opened for user {user}(uid=1000) by (uid=0)")
                if rng.random() < 0.4:
                    add(t + timedelta(minutes=5), "sudo", f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl reload nginx")
    t = start + timedelta(days=5, hours=2.2)
    for name in ["root", "admin", "test", "oracle", "ubuntu", "postgres", "git"] * 3:
        prefix = "" if name == "root" else "invalid user "
        add(t, "sshd", f"Failed password for {prefix}{name} from 203.0.113.77 port {rng.randrange(30000, 60000)} ssh2")
        t += timedelta(seconds=rng.uniform(2, 5))
    t = start + timedelta(days=8, hours=1.6)
    for _ in range(9):
        add(t, "sshd", f"Failed password for dev from 203.0.113.142 port {rng.randrange(30000, 60000)} ssh2")
        t += timedelta(seconds=rng.uniform(4, 15))
    add(t, "sshd", "Accepted password for dev from 203.0.113.142 port 51515 ssh2")
    add(t + timedelta(minutes=2), "sudo", "dev : TTY=pts/1 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
    lines.sort(key=lambda x: x[0])
    (Path(__file__).resolve().parents[2] / "samples" / "linux_auth.log").write_text("\n".join(x for _, x in lines) + "\n")


if __name__ == "__main__":
    main()
