"""IoT security simulation: the same attacks run with security OFF and ON.
Software model only (no real network). Needs: pip install cryptography"""
import csv, hashlib, hmac, json, os, random
from collections import defaultdict, deque
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CONFIG = {"rate_limit_per_sec": 5, "block_seconds": 30, "max_age_seconds": 5,
          "capacity_per_sec": 100, "temp_range": (-10, 60)}
# Device registry: key and network segment (segmentation / access control)
DEVICES = {f"sensor{i:02d}": {"key": os.urandom(32), "segment": "sensors"} for i in range(1, 11)}
DEVICES["camera01"] = {"key": os.urandom(32), "segment": "cameras"}
ACL = {"sensors": "factory/sensors/", "cameras": "factory/cameras/"}

def make_packet(dev, topic, value, seq, t, key=None, secure=True):
    body = json.dumps({"value": value}).encode()
    pkt = {"dev": dev, "topic": topic, "seq": seq, "t": t}
    if not secure:
        return {**pkt, "data": body}
    key = key or DEVICES[dev]["key"]
    head = f"{dev}|{topic}|{seq}|{t}".encode()
    nonce = os.urandom(12)
    return {**pkt, "nonce": nonce, "data": AESGCM(key).encrypt(nonce, body, head)}

class Gateway:
    def __init__(self, secure):
        self.secure, self.last_seq, self.hits = secure, {}, defaultdict(deque)
        self.blocked, self.used, self.log = {}, defaultdict(int), []

    def drop(self, t, p, reason):
        self.log.append((t, p["dev"], p["topic"], reason))
        return False, reason

    def receive(self, p, now):
        if self.secure:
            dev = p["dev"]
            if dev not in DEVICES: return self.drop(now, p, "unknown_device")
            if self.blocked.get(dev, 0) > now: return self.drop(now, p, "blocked")
            head = f"{dev}|{p['topic']}|{p['seq']}|{p['t']}".encode()
            try:
                body = AESGCM(DEVICES[dev]["key"]).decrypt(p["nonce"], p["data"], head)
            except Exception:
                return self.drop(now, p, "auth_or_integrity_fail")
            # only authenticated packets count, so spoofing cannot block a real device
            if abs(now - p["t"]) > CONFIG["max_age_seconds"] or p["seq"] <= self.last_seq.get(dev, -1):
                return self.drop(now, p, "replay")
            self.last_seq[dev] = p["seq"]
            q = self.hits[dev]; q.append(now)
            while q and q[0] <= now - 1: q.popleft()
            if len(q) > CONFIG["rate_limit_per_sec"]:
                self.blocked[dev] = now + CONFIG["block_seconds"]
                return self.drop(now, p, "rate_limit")
            if not p["topic"].startswith(ACL[DEVICES[dev]["segment"]]):
                return self.drop(now, p, "segment_violation")
            lo, hi = CONFIG["temp_range"]
            if DEVICES[dev]["segment"] == "sensors" and not lo <= json.loads(body)["value"] <= hi:
                return self.drop(now, p, "out_of_range")
        sec = int(now)
        if self.used[sec] >= CONFIG["capacity_per_sec"]: return self.drop(now, p, "overload")
        self.used[sec] += 1
        return True, "accepted"

def pkt(g, dev, val, seq, t, topic=None, key=None):
    return make_packet(dev, topic or f"factory/sensors/{dev}", val, seq, t, key, g.secure)

def one(g, p, now=1.0):
    ok, why = g.receive(p, now)
    return ok, why

def spoof(g):
    return one(g, pkt(g, "sensor01", 99, 1, 1.0, key=os.urandom(32)))
def rogue(g):
    return one(g, pkt(g, "rogue99", 25, 1, 1.0, key=os.urandom(32)))
def eavesdrop(g):
    p = pkt(g, "sensor01", 27.5, 1, 1.0)
    readable = b"27.5" in p["data"]
    return readable, "plaintext_read" if readable else "ciphertext_only"
def tamper(g):
    p = pkt(g, "sensor01", 27.5, 1, 1.0)
    d = bytearray(p["data"])
    if g.secure: d[0] ^= 1
    else: d = bytearray(p["data"].replace(b"27.5", b"55.0"))
    p["data"] = bytes(d)
    return one(g, p)
def replay(g):
    p = pkt(g, "sensor01", 27.5, 1, 1.0)
    g.receive(p, 1.0)
    return one(g, p, 3.0)
def cross_segment(g):
    return one(g, pkt(g, "camera01", 1, 1, 1.0, topic="factory/sensors/sensor01"))
def false_data(g):   # compromised device with a VALID key, believable lie
    return one(g, pkt(g, "sensor02", 45.0, 1, 1.0))

def ddos(g):
    """3 compromised devices flood 200 msg/s each for 10 s; 7 others send 1 msg/s."""
    bots = ["sensor08", "sensor09", "sensor10"]
    events = []
    for s in range(10):
        for b in bots:
            events += [(s + i / 200, b, s * 200 + i) for i in range(200)]
        events += [(s + random.random(), f"sensor{i:02d}", s) for i in range(1, 8)]
    sent = got = flood = 0
    for t, d, seq in sorted(events):
        ok, _ = g.receive(pkt(g, d, 25.0, seq, t), t)
        if d in bots: flood += ok
        else: sent += 1; got += ok
    return sent, got, flood

if __name__ == "__main__":
    random.seed(42)
    tests = [("Spoofed identity", spoof), ("Unregistered device", rogue),
             ("Eavesdropping", eavesdrop), ("Message tampering", tamper),
             ("Replay", replay), ("Cross-segment access", cross_segment),
             ("False data, valid key", false_data)]
    rows, logs = [], []
    for name, fn in tests:
        res = []
        for secure in (False, True):
            g = Gateway(secure); ok, why = fn(g); logs += g.log
            res.append(("SUCCEEDED" if ok else "BLOCKED", why))
        rows.append([name, res[0][0], res[1][0], res[1][1]])
        print(f"{name:24} OFF:{res[0][0]:10} ON:{res[1][0]:10} ({res[1][1]})")
    for secure in (False, True):
        g = Gateway(secure); sent, got, flood = ddos(g); logs += g.log
        print(f"DDoS security={secure}: legit {got}/{sent}, flood accepted {flood}/6000")
    with open("attack_results.csv", "w", newline="") as f:
        csv.writer(f).writerows([["attack", "security_off", "security_on", "reason"]] + rows)
    with open("security_log.csv", "w", newline="") as f:
        csv.writer(f).writerows([["time", "device", "topic", "reason"]] + logs)
    with open("config.json", "w") as f:
        json.dump({**CONFIG, "acl": ACL, "encryption": "AES-256-GCM"}, f, indent=2)
