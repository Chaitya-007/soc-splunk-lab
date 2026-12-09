#!/usr/bin/env python3
"""Generate synthetic, reproducible log data for the SOC lab.

Everything is fictional: IPs come from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and users/hosts are made up.
Four attack scenarios are hidden inside normal-looking background noise:

  1. RDP brute force that ends in a successful logon, then follow-on activity
  2. Okta impossible travel
  3. Okta MFA push fatigue
  4. Leaked AWS access key used from a new IP to create an admin user

Run:  python3 data/generate_logs.py
"""
import base64   # encodes the PowerShell command in base64
import json     # writes each event as a line of JSON
import random   # picks the random users, machines, IPs and times
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(1337)  # fixed seed: the "random" data is identical on every run
OUT = Path(__file__).parent / "sample"  # output folder, next to this script
OUT.mkdir(exist_ok=True)
# Start of the pretend day (04:00 UTC = 09:30 IST). Every event is placed
# "some number of minutes after this moment".
DAY = datetime(2026, 11, 20, 4, 0, 0, tzinfo=timezone.utc)


def iso(dt):
    """Turn a date-time into text like 2026-11-20T07:15:01.000Z (the format props.conf reads)."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def at(minutes):
    """Return the moment that many minutes after DAY, e.g. at(195) = 07:15 UTC."""
    return DAY + timedelta(minutes=minutes)


def write(name, key, rows):
    """Sort events by their timestamp field and write one JSON event per line."""
    rows.sort(key=lambda r: r[key])
    with open(OUT / name, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
    print(f"{name}: {len(rows)} events")


# ---------------------------------------------------------------- Windows
def windows_events():
    """Normal Windows Security events plus attack 1 (brute force, then follow-on activity)."""
    users = ["asha.k", "rohan.m", "meera.s", "dev.p", "svc.backup"]
    hosts = ["WS-PUNE-01", "WS-PUNE-02", "WS-PUNE-03", "SRV-FILE-01"]
    apps = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Windows\System32\notepad.exe",
        r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
        r"C:\Windows\explorer.exe",
    ]
    ev = []

    # Event codes used below: 4624 = successful logon, 4625 = failed logon,
    # 4688 = a process (program) was started, 4720 = a user account was created.
    # random.uniform(0, 600) = a random minute in the first 10 hours (04:00-14:00 UTC).
    for _ in range(220):  # normal logons
        # LogonType 2 = at the keyboard, 3 = over the network; IPs are internal 10.10.x.x
        ev.append({"timestamp": iso(at(random.uniform(0, 600))), "EventCode": 4624,
                   "Computer": random.choice(hosts), "TargetUserName": random.choice(users),
                   "IpAddress": f"10.10.{random.randint(1, 4)}.{random.randint(10, 200)}",
                   "LogonType": random.choice([2, 3])})
    for _ in range(12):  # ordinary typo failures
        # Same shape as a normal logon; only EventCode 4625 marks it as failed
        ev.append({"timestamp": iso(at(random.uniform(0, 600))), "EventCode": 4625,
                   "Computer": random.choice(hosts), "TargetUserName": random.choice(users),
                   "IpAddress": f"10.10.{random.randint(1, 4)}.{random.randint(10, 200)}",
                   "LogonType": 2})
    for _ in range(60):  # ordinary processes
        # Normal programs are started by the user from the desktop, so the parent is explorer.exe
        app = random.choice(apps)
        ev.append({"timestamp": iso(at(random.uniform(0, 600))), "EventCode": 4688,
                   "Computer": random.choice(hosts), "SubjectUserName": random.choice(users),
                   "NewProcessName": app, "CommandLine": f'"{app}"',
                   "ParentProcessName": r"C:\Windows\explorer.exe"})

    # Scenario 1: brute force from one external IP, then success, then follow-on
    ip, host, t0 = "203.0.113.45", "SRV-FILE-01", 195.0  # t0 = minutes after DAY: 195 = 07:15 UTC
    targets = ["administrator", "admin", "admin.svc", "backup"]  # usernames the attacker guesses
    for i in range(60):
        # Guess number i happens 4 seconds * i after t0 (i * 4 / 60 converts seconds to minutes).
        # uniform(0, 0.03) adds up to ~1.8 seconds of jitter so the timing is not too perfect.
        ev.append({"timestamp": iso(at(t0 + i * 4 / 60 + random.uniform(0, 0.03))),
                   "EventCode": 4625, "Computer": host,
                   "TargetUserName": random.choice(targets), "IpAddress": ip, "LogonType": 3})
    # Success time: 60 guesses * 4 s = 4 minutes, plus 0.1 minute (6 s) = 07:19:06 UTC
    t_ok = t0 + 60 * 4 / 60 + 0.1
    # LogonType 10 = Remote Desktop (RDP)
    ev.append({"timestamp": iso(at(t_ok)), "EventCode": 4624, "Computer": host,
               "TargetUserName": "admin.svc", "IpAddress": ip, "LogonType": 10})
    # PowerShell's -enc option expects base64 of UTF-16 text; this one just decodes to "whoami"
    enc = base64.b64encode("whoami".encode("utf-16-le")).decode()  # harmless payload
    follow = [  # what the attacker does next: (minutes after the success, event code, program, command)
        (1, 4688, r"C:\Windows\System32\whoami.exe", "whoami /all"),
        (2, 4688, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         f"powershell.exe -nop -w hidden -enc {enc}"),
        (3, 4688, r"C:\Windows\System32\net.exe", "net user helpdesk2 <redacted> /add"),
    ]
    for dm, code, proc, cmd in follow:
        # The parent is cmd.exe (a command window), unlike the normal explorer.exe
        ev.append({"timestamp": iso(at(t_ok + dm)), "EventCode": code, "Computer": host,
                   "SubjectUserName": "admin.svc", "NewProcessName": proc,
                   "CommandLine": cmd, "ParentProcessName": r"C:\Windows\System32\cmd.exe"})
    # 4720 = the new backdoor account "helpdesk2" is created
    ev.append({"timestamp": iso(at(t_ok + 3.1)), "EventCode": 4720, "Computer": host,
               "SubjectUserName": "admin.svc", "TargetUserName": "helpdesk2", "IpAddress": "-"})
    return ev


# ------------------------------------------------------------------- Okta
def okta(ts, user, etype, result, ip, city, country, lat, lon):
    """Build one Okta event. The nested 'client' block is why Splunk fields look like client.ipAddress."""
    return {"published": iso(ts), "eventType": etype,
            "actor": {"alternateId": f"{user}@example.com", "displayName": user},
            "outcome": {"result": result},
            "client": {"ipAddress": ip,
                       "userAgent": {"rawUserAgent": "Mozilla/5.0"},
                       "geographicalContext": {"city": city, "country": country,
                                               "geolocation": {"lat": lat, "lon": lon}}}}


def okta_events():
    """Normal Okta sign-ins plus attack 2 (impossible travel) and attack 3 (MFA push fatigue)."""
    people = {  # user: (city, country, lat, lon, usual IP, last minute for normal sign-ins)
        # 325 stops asha.k's normal sign-ins before the Frankfurt one, so there is no second travel alert
        "asha.k": ("Pune", "India", 18.52, 73.86, "198.51.100.10", 325),
        "rohan.m": ("Pune", "India", 18.52, 73.86, "198.51.100.11", 600),
        "meera.s": ("Mumbai", "India", 19.07, 72.88, "198.51.100.20", 600),
        "dev.p": ("Pune", "India", 18.52, 73.86, "198.51.100.12", 600),
    }
    ev = []
    for _ in range(80):  # normal sign-ins from each person's usual city and IP
        user = random.choice(list(people))
        city, country, lat, lon, ip, last = people[user]
        ev.append(okta(at(random.uniform(0, last)), user, "user.session.start", "SUCCESS",
                       ip, city, country, lat, lon))
    # Scenario 2: impossible travel (Pune -> Frankfurt in 40 minutes)
    # minute 330 = 09:30 UTC, minute 370 = 10:10 UTC; Pune to Frankfurt is about 6,700 km
    ev.append(okta(at(330), "asha.k", "user.session.start", "SUCCESS",
                   "198.51.100.10", "Pune", "India", 18.52, 73.86))
    ev.append(okta(at(370), "asha.k", "user.session.start", "SUCCESS",
                   "192.0.2.77", "Frankfurt", "Germany", 50.11, 8.68))
    # Scenario 3: MFA push fatigue against rohan.m
    # Five denied pushes, 30 seconds apart, starting at minute 400 (10:40 UTC)
    for i in range(5):
        ev.append(okta(at(400 + i * 0.5), "rohan.m", "user.mfa.okta_verify.deny_push",
                       "FAILURE", "203.0.113.99", "Lagos", "Nigeria", 6.52, 3.38))
    # Then rohan approves one at minute 403 (10:43 UTC), from the same attacker IP
    ev.append(okta(at(403), "rohan.m", "user.authentication.auth_via_mfa", "SUCCESS",
                   "203.0.113.99", "Lagos", "Nigeria", 6.52, 3.38))
    return ev


# ------------------------------------------------------------- CloudTrail
def ct(ts, user, key, ip, agent, source, name, params=None):
    """Build one AWS CloudTrail event: who (user and key) did what (eventName) from which IP."""
    return {"eventTime": iso(ts), "eventSource": source, "eventName": name,
            "awsRegion": "ap-south-1", "sourceIPAddress": ip, "userAgent": agent,
            "userIdentity": {"type": "IAMUser", "userName": user, "accessKeyId": key},
            "requestParameters": params, "eventType": "AwsApiCall"}


def cloudtrail_events():
    """Normal AWS activity plus attack 4 (a leaked access key used from a new IP)."""
    boto = "Boto3/1.34.0 Python/3.11.6"  # user agent of the Python library the pipeline uses
    cli = "aws-cli/2.15.0 Python/3.11.6 Linux/5.15"  # user agent of the AWS command line
    leaked = "AKIAIOSFODNN7EXAMPLE"  # the sample key AWS uses in its own documentation
    ev = []
    for _ in range(35):  # normal: the CI pipeline works with S3 files from the company IP
        ev.append(ct(at(random.uniform(0, 600)), "ci-deploy", leaked, "198.51.100.20", boto,
                     "s3.amazonaws.com", random.choice(["PutObject", "ListBucket", "GetObject"])))
    for _ in range(30):  # normal: devops.asha lists servers and firewall rules
        ev.append(ct(at(random.uniform(0, 600)), "devops.asha", "AKIAEXAMPLE00000001A",
                     "198.51.100.10", cli, "ec2.amazonaws.com",
                     random.choice(["DescribeInstances", "DescribeSecurityGroups"])))
    # Scenario 4: the CI key is used from a new IP
    ip, t = "203.0.113.77", 480  # attacker IP; minute 480 = 12:00 UTC
    steps = [  # (AWS service, action, request details), in the order the attacker does them
        ("sts.amazonaws.com", "GetCallerIdentity", None),   # "who am I?"
        ("iam.amazonaws.com", "ListUsers", None),            # look around
        ("s3.amazonaws.com", "ListBuckets", None),           # look around
        ("iam.amazonaws.com", "CreateUser", {"userName": "backup-admin"}),  # backdoor user
        ("iam.amazonaws.com", "AttachUserPolicy",            # give it full admin rights
         {"userName": "backup-admin", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
        ("iam.amazonaws.com", "CreateAccessKey", {"userName": "backup-admin"}),  # its own key
    ]
    # One step every 0.7 minute (about 42 seconds), using ci-deploy's key from the new IP
    for i, (src, name, params) in enumerate(steps):
        ev.append(ct(at(t + i * 0.7), "ci-deploy", leaked, ip, cli, src, name, params))
    return ev


if __name__ == "__main__":  # run only when executed directly, not when imported
    # The third argument is the timestamp field each file is sorted by
    write("windows_security.json", "timestamp", windows_events())
    write("okta_system.json", "published", okta_events())
    write("cloudtrail.json", "eventTime", cloudtrail_events())
