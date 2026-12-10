#!/usr/bin/env python3
"""
benign_traffic.py - realistic NORMAL traffic for the lab (run on the client VM).

Why this matters for the thesis
-------------------------------
Precision and false positives only mean something if the detectors are
tested against normal traffic that LOOKS a bit like the attacks
("hard negatives"). This generator therefore also produces:
  * users who mistype their SSH password 1-3 times before logging in   (vs. brute force)
  * an application that retries a closed port a few times              (vs. port scan)
  * many reverse (PTR) lookups and many different domain names          (vs. DNS tunnel)
  * uploads to an external "cloud" host, sometimes a large backup        (vs. exfiltration)

Several simulated users ("personas") run in parallel. Each persona can use its
own source IP (add aliases first:  sudo ip addr add 192.168.10.11/24 dev ens33)
so one VM looks like several workstations.

Every action is written to benign_activity.csv (useful when you analyse false
positives: "which normal action caused this alert?").

Example
-------
  python3 benign_traffic.py --server 192.168.10.20 --resolver 192.168.10.53 \
      --cloud 203.0.113.10 --source-ips 192.168.10.10,192.168.10.11,192.168.10.12 \
      --ssh-user student --ssh-pass '<LAB_PASSWORD>' --duration 4h --seed 1

Needs: curl, dig (dnsutils), sshpass, openssh-client, netcat-openbsd.
"""
import argparse
import csv
import math
import os
import random
import shlex
import subprocess
import threading
import time

DEFAULT_DOMAINS = """google.com youtube.com facebook.com wikipedia.org instagram.com
bing.com yahoo.com twitter.com x.com whatsapp.com linkedin.com microsoft.com
apple.com amazon.com netflix.com office.com live.com github.com stackoverflow.com
cloudflare.com zoom.us reddit.com openai.com claude.ai anthropic.com ubuntu.com
debian.org kernel.org python.org pypi.org npmjs.com docker.com mozilla.org
gmail.com outlook.com icloud.com dropbox.com adobe.com spotify.com tiktok.com
num.edu.mn must.edu.mn gov.mn ikon.mn news.mn gogo.mn unread.today khanbank.com
golomtbank.com tdbm.mn mobicom.mn unitel.mn skytel.mn egov.mn e-mongolia.mn
""".split()

LOCK = threading.Lock()


def parse_duration(s):
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return float(s[:-1]) * units[s[-1]] if s[-1] in units else float(s)


def lognormal_bytes(rng, median, sigma, lo, hi):
    return int(min(hi, max(lo, rng.lognormvariate(math.log(median), sigma))))


class Persona(threading.Thread):
    def __init__(self, ip, args, writer, seed):
        super().__init__(daemon=True)
        self.ip, self.a, self.w = ip, args, writer
        self.rng = random.Random(seed)
        self.stop_at = time.time() + parse_duration(args.duration)

    # ---------- helpers ----------
    def run_cmd(self, activity, cmd, detail="", timeout=600, stdin_bytes=None):
        t0 = time.time()
        try:
            p = subprocess.run(cmd, shell=True, input=stdin_bytes, timeout=timeout,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            rc = -1
        with LOCK:
            self.w.writerow([f"{t0:.3f}", f"{time.time():.3f}", self.ip, activity, detail, rc])
        return rc

    def ssh_base(self, password):
        a = self.a
        return (f"sshpass -p {shlex.quote(password)} ssh -b {self.ip} "
                "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                "-o PreferredAuthentications=password -o PubkeyAuthentication=no "
                "-o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 "
                f"{a.ssh_user}@{a.server}")

    # ---------- activities ----------
    def web_browse(self):
        pages = ["/", "/index.html", "/news.html", "/about.html", "/files/report.pdf",
                 "/images/logo.png", "/api/status", "/login", "/search?q=test"]
        for _ in range(self.rng.randint(1, 8)):
            page = self.rng.choice(pages)
            self.run_cmd("web", f"curl -s -m 20 --interface {self.ip} -o /dev/null "
                                f"http://{self.a.server}{page}", page)
            time.sleep(self.rng.uniform(1, 15))   # reading time

    def dns_lookup(self):
        # Zipf-like popularity: a few domains are queried very often
        n = len(self.a.domains)
        idx = min(n - 1, int(self.rng.paretovariate(1.2)) - 1)
        name = self.a.domains[idx]
        if self.rng.random() < 0.5:
            name = self.rng.choice(["www.", "mail.", "api.", "cdn.", "static.", ""]) + name
        qtype = self.rng.choices(["A", "AAAA", "MX", "TXT"], weights=[70, 25, 3, 2])[0]
        self.run_cmd("dns", f"dig +short +time=2 +tries=1 -b {self.ip} @{self.a.resolver} "
                            f"{name} {qtype}", f"{name} {qtype}")

    def dns_ptr_burst(self):
        # e.g. a log viewer resolving many IPs -> many unique in-addr.arpa names
        base = self.a.server.rsplit(".", 1)[0]
        for _ in range(self.rng.randint(5, 40)):
            ip = f"{base}.{self.rng.randint(1, 254)}"
            self.run_cmd("dns_ptr", f"dig +short +time=1 +tries=1 -b {self.ip} "
                                    f"@{self.a.resolver} -x {ip}", ip)

    def ssh_session(self):
        cmds = ["uptime", "df -h", "ls -la /var/log", "cat /etc/os-release",
                "free -m", "who", "ps aux | head", "tail -n 50 /var/log/syslog"]
        # realistic typos: 10% of logins have 1-3 wrong passwords first
        if self.rng.random() < self.a.typo_rate:
            for k in range(self.rng.randint(1, 3)):
                self.run_cmd("ssh_typo", self.ssh_base(self.a.ssh_pass + "x") + " true",
                             f"wrong#{k+1}")
                time.sleep(self.rng.uniform(2, 8))
        c = self.rng.choice(cmds)
        self.run_cmd("ssh", self.ssh_base(self.a.ssh_pass) + " " + shlex.quote(c), c)

    def scp_internal(self):
        size = lognormal_bytes(self.rng, 2_000_000, 1.2, 10_000, 50_000_000)
        path = f"/tmp/benign_{self.ip}_{size}.bin"
        with open(path, "wb") as f:
            f.write(os.urandom(size))
        up = self.rng.random() < 0.5
        scp = (f"sshpass -p {shlex.quote(self.a.ssh_pass)} scp -o BindAddress={self.ip} "
               "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
               "-o PreferredAuthentications=password -o PubkeyAuthentication=no ")
        if up:
            cmd = scp + f"{path} {self.a.ssh_user}@{self.a.server}:/tmp/"
        else:
            cmd = scp + f"{self.a.ssh_user}@{self.a.server}:/tmp/{os.path.basename(path)} /dev/null"
        self.run_cmd("scp_up" if up else "scp_down", cmd, f"{size}B")
        os.remove(path)

    def cloud(self):
        """External 'cloud' service: mostly downloads, sometimes uploads."""
        if not self.a.cloud:
            return
        r = self.rng.random()
        if r < 0.70:      # download (software update, video...) -> PCR < 0
            self.run_cmd("cloud_download", f"curl -s -m 300 --interface {self.ip} -o /dev/null "
                                           f"http://{self.a.cloud}/files/update.bin", "download")
        elif r < 0.97:    # small upload (photo, document)
            size = lognormal_bytes(self.rng, 300_000, 1.0, 5_000, 5_000_000)
            self.run_cmd("cloud_upload", f"nc -q 1 -s {self.ip} {self.a.cloud} 8080",
                         f"{size}B", stdin_bytes=os.urandom(size))
        else:             # rare large legitimate backup -> hardest negative for exfil
            size = self.rng.randint(25_000_000, 60_000_000)
            self.run_cmd("cloud_backup", f"nc -q 1 -s {self.ip} {self.a.cloud} 8080",
                         f"{size}B", stdin_bytes=os.urandom(size))

    def service_retry(self):
        # misconfigured app retrying a closed port a few times
        port = self.rng.choice([5432, 3306, 6379, 8081, 9200])
        for _ in range(self.rng.randint(2, 6)):
            self.run_cmd("service_retry", f"nc -z -w 2 -s {self.ip} {self.a.server} {port}",
                         str(port))
            time.sleep(self.rng.uniform(1, 10))

    def dead_host(self):
        """A device that is switched off (printer, laptop): its IP does not answer.
        On one Ethernet subnet this shows up only as unanswered ARP requests."""
        if not self.a.dead_ips:
            return
        ip = self.rng.choice(self.a.dead_ips)
        port = self.rng.choice([9100, 631, 445, 3389])
        self.run_cmd("dead_host", f"nc -z -w 2 -s {self.ip} {ip} {port}", f"{ip}:{port}")

    def run(self):
        acts = [(self.dead_host, 2), (self.web_browse, 30), (self.dns_lookup, 35), (self.ssh_session, 10),
                (self.scp_internal, 5), (self.cloud, 10), (self.service_retry, 3),
                (self.dns_ptr_burst, 2)]
        funcs, weights = zip(*acts)
        while time.time() < self.stop_at:
            self.rng.choices(funcs, weights=weights)[0]()
            time.sleep(self.rng.expovariate(1.0 / self.a.mean_gap))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", required=True)
    ap.add_argument("--resolver", required=True)
    ap.add_argument("--cloud", default="", help="benign EXTERNAL host (http on 80, nc sink on 8080)")
    ap.add_argument("--source-ips", required=True, help="comma separated, one persona per IP")
    ap.add_argument("--ssh-user", required=True)
    ap.add_argument("--ssh-pass", required=True)
    ap.add_argument("--domains", help="file with one domain per line (most popular first)")
    ap.add_argument("--duration", default="1h", help="e.g. 30m, 4h")
    ap.add_argument("--mean-gap", type=float, default=20.0, help="mean seconds between actions per persona")
    ap.add_argument("--dead-ips", default="", help="comma separated IPs of switched-off devices")
    ap.add_argument("--typo-rate", type=float, default=0.10)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default="benign_activity.csv")
    a = ap.parse_args()
    a.dead_ips = [x.strip() for x in a.dead_ips.split(",") if x.strip()]
    a.domains = ([l.strip() for l in open(a.domains) if l.strip()] if a.domains else DEFAULT_DOMAINS)

    new = not os.path.exists(a.out)
    f = open(a.out, "a", newline="")
    w = csv.writer(f)
    if new:
        w.writerow(["start_ts", "end_ts", "src_ip", "activity", "detail", "rc"])

    personas = [Persona(ip.strip(), a, w, a.seed * 1000 + i)
                for i, ip in enumerate(a.source_ips.split(","))]
    for p in personas:
        p.start()
        time.sleep(1)
    try:
        while any(p.is_alive() for p in personas):
            time.sleep(5)
            f.flush()
    except KeyboardInterrupt:
        pass
    f.close()


if __name__ == "__main__":
    main()
