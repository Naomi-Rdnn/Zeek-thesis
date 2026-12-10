#!/usr/bin/env python3
import subprocess, random, time, datetime

SRV = "198.51.100.66"
IFACE = "10.0.151.142"
DURATION = 10800
PROGRESS = "/tmp/benign_progress.log"
pages = ["page500k.bin", "page2m.bin", "page5m.bin"]

def log(msg):
    with open(PROGRESS, "a") as f:
        f.write("%s %s\n" % (datetime.datetime.now().strftime("%H:%M:%S"), msg))

def run(args):
    try:
        subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    except Exception:
        pass

def get(path):
    run(["curl", "-s", "--max-time", "30", "--interface", IFACE, "-o", "/dev/null",
         "http://%s:8000/%s" % (SRV, path)])

def post(path):
    run(["curl", "-s", "--max-time", "30", "--interface", IFACE, "-o", "/dev/null",
         "--data-binary", "@" + path, "http://%s:8080/" % SRV])

with open("/tmp/up_small.bin", "wb") as f:
    f.write(b"x" * 3000)
with open("/tmp/up_mid.bin", "wb") as f:
    f.write(b"x" * 1500000)

start = time.time()
n = 0
log("benign START dur=%ds" % DURATION)
while time.time() - start < DURATION:
    for _ in range(random.randint(1, 3)):
        get(random.choice(pages))
    r = random.random()
    if r < 0.30:
        post("/tmp/up_small.bin")
    elif r < 0.40:
        post("/tmp/up_mid.bin")
    n += 1
    if n % 20 == 0:
        log("alive iter=%d elapsed=%ds" % (n, int(time.time() - start)))
    time.sleep(random.uniform(1.0, 4.0))
log("benign DONE iter=%d elapsed=%ds" % (n, int(time.time() - start)))
