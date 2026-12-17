"""Day 2 - Generate fake SIEM logs with fake Saudi PII and real-looking attack patterns.

Run:  python mock_data/generate_logs.py            -> writes mock_data/sample_logs.txt (150 lines)
      python mock_data/generate_logs.py --n 500
All names, IDs and numbers are randomly generated and fake.
"""
import argparse
import random
from datetime import datetime, timedelta
from pathlib import Path

FIRST = ["ahmed", "mohammed", "fahad", "sara", "noura", "khalid", "reem", "abdullah", "lama", "yousef"]
LAST = ["alharbi", "alqahtani", "alghamdi", "alzahrani", "alotaibi", "alshehri", "aldosari", "almutairi"]
HOSTS = ["WS-FIN-01", "WS-HR-07", "SRV-DB-02", "SRV-FILE-01", "DC-01", "WS-IT-03"]


def fake_user():
    return f"{random.choice(FIRST)}.{random.choice(LAST)}"


def fake_internal_ip():
    return f"10.{random.randint(1, 250)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def fake_external_ip():
    return f"{random.choice([45, 91, 185, 203])}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def fake_national_id():
    # Saudi IDs are 10 digits: start with 1 (citizen) or 2 (resident / Iqama)
    return random.choice("12") + "".join(random.choices("0123456789", k=9))


def fake_phone():
    num = "5" + "".join(random.choices("0123456789", k=8))
    return random.choice([f"+966{num}", f"0{num}", f"+966 {num[:2]} {num[2:5]} {num[5:]}"])


def ts(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def normal_events(t):
    u, ip = fake_user(), fake_internal_ip()
    return random.choice([
        f"{ts(t)} {random.choice(HOSTS)} sshd[{random.randint(1000,9999)}]: Accepted password for user={u} from {ip} port 22",
        f"{ts(t)} {random.choice(HOSTS)} web-proxy: user={u} src={ip} GET https://intranet.local/portal 200",
        f"{ts(t)} {random.choice(HOSTS)} mail-gw: delivered message to {u}@company.sa from {fake_user()}@company.sa",
        f"{ts(t)} {random.choice(HOSTS)} HR-App: employee record viewed national_id={fake_national_id()} by user={u} src={ip}",
        f"{ts(t)} {random.choice(HOSTS)} CRM: customer callback scheduled phone={fake_phone()} agent user={u}",
    ])


def brute_force(t):
    """Many failed logins from one external IP, then a success."""
    attacker, victim = fake_external_ip(), fake_user()
    lines = [f"{ts(t + timedelta(seconds=i*3))} DC-01 sshd[4411]: Failed password for user={victim} from {attacker} port 22"
             for i in range(random.randint(8, 15))]
    lines.append(f"{ts(t + timedelta(seconds=60))} DC-01 sshd[4411]: Accepted password for user={victim} from {attacker} port 22")
    return lines


def lateral_movement(t):
    """One internal host touching many others over SMB."""
    src, u = fake_internal_ip(), fake_user()
    return [f"{ts(t + timedelta(seconds=i*5))} {random.choice(HOSTS)} winlog EventID=4624 LogonType=3 user={u} src={src} dst={fake_internal_ip()} proto=SMB"
            for i in range(random.randint(5, 9))]


def exfiltration(t):
    u, src = fake_user(), fake_internal_ip()
    return [f"{ts(t)} FW-EDGE firewall: ALLOW src={src} user={u} dst={fake_external_ip()} dport=443 bytes_out={random.randint(800, 4000)}000000 "
            f"note=upload contains customer phone={fake_phone()} national_id={fake_national_id()}"]


def priv_esc(t):
    u = fake_user()
    return [f"{ts(t)} SRV-DB-02 sudo: user={u} : TTY=pts/0 ; COMMAND=/bin/bash ; contact {u}@company.sa"]


def generate(n=150, seed=7):
    random.seed(seed)
    t = datetime(2026, 12, 1, 8, 0, 0)
    lines = []
    attacks = [brute_force, lateral_movement, exfiltration, priv_esc]
    while len(lines) < n:
        t += timedelta(minutes=random.randint(1, 12))
        if random.random() < 0.12:
            lines.extend(random.choice(attacks)(t))
        else:
            lines.append(normal_events(t))
    return lines[:n]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=150)
    ap.add_argument("--out", default=str(Path(__file__).parent / "sample_logs.txt"))
    args = ap.parse_args()
    logs = generate(args.n)
    Path(args.out).write_text("\n".join(logs), encoding="utf-8")
    print(f"Wrote {len(logs)} log lines to {args.out}")
