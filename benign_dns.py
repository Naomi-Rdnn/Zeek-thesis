#!/usr/bin/env python3
import subprocess, random, time, sys, threading
R = "10.0.151.20"
DUR = int(sys.argv[1]) if len(sys.argv) > 1 else 10800
SRCS = ["10.0.151.142", "10.0.151.143", "10.0.151.144"]
NORMAL = ["google.com","www.google.com","mail.google.com","github.com",
 "api.github.com","wikipedia.org","en.wikipedia.org","ubuntu.com",
 "archive.ubuntu.com","debian.org","stackoverflow.com","reddit.com",
 "amazon.com","cloudflare.com","mozilla.org","python.org","kernel.org",
 "microsoft.com","apple.com","bbc.co.uk","nytimes.com","wordpress.org",
 "gitlab.com","docker.com","npmjs.com","pypi.org","youtube.com",
 "facebook.com","linkedin.com","office.com"]
def q(src, name, rtype="A"):
    subprocess.run(["dig","-b",src,"@"+R,name,rtype,"+tries=1","+time=2","+short"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def rh(n): return "".join(random.choice("0123456789abcdef") for _ in range(n))
def normal_user(src, end):
    while time.time() < end:
        for _ in range(random.randint(3,8)):
            q(src, random.choice(NORMAL)); time.sleep(random.uniform(0.3,1.5))
        time.sleep(random.uniform(20,90))
def cdn_client(src, end):
    while time.time() < end:
        q(src, "d"+rh(8)+".assets.cdnsim.net"); time.sleep(random.uniform(8,20))
def av_client(src, end):
    while time.time() < end:
        q(src, rh(32)+".lookup.avcheck.net","TXT"); time.sleep(random.uniform(30,80))
def dnsbl_client(src, end):
    while time.time() < end:
        o=[random.randint(1,254) for _ in range(4)]
        q(src, "%d.%d.%d.%d.bl.spamcheck.net"%(o[3],o[2],o[1],o[0])); time.sleep(random.uniform(25,70))
end = time.time() + DUR
T = [threading.Thread(target=normal_user,args=(s,end)) for s in SRCS]
T.append(threading.Thread(target=cdn_client,args=(SRCS[0],end)))
T.append(threading.Thread(target=av_client,args=(SRCS[1],end)))
T.append(threading.Thread(target=dnsbl_client,args=(SRCS[2],end)))
for t in T: t.start()
print("benign DNS started %ds %d threads"%(DUR,len(T)), flush=True)
for t in T: t.join()
print("benign DNS done", flush=True)
