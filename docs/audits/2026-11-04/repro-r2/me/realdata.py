"""Real-capture checks: bad FCS, IE fingerprint stability, sequence gaps under hopping."""
import sys, hashlib
from collections import Counter, defaultdict
from scapy.utils import PcapReader
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11ProbeResp
from wiguard.features.frames import parse_frame, BeaconFrame, _information_elements
from wiguard.features.sequence import is_backward_jump, forward_distance

def pseud(b): return "AP-" + hashlib.sha256(b.encode()).hexdigest()[:6]

for path in sys.argv[1:]:
    flags = Counter(); total = 0; badfcs_beacon = 0; fcs_flag = 0
    fps = defaultdict(Counter); ie_by_fp = {}
    last = {}; gaps = []; bj = Counter(); bj_gap = []
    for p in PcapReader(path):
        total += 1
        if p.haslayer(RadioTap):
            f = p[RadioTap].Flags
            if f is not None:
                if "badFCS" in f: flags["badFCS"] += 1
                if "FCS" in f: fcs_flag += 1
        fr = parse_frame(p)
        if isinstance(fr, BeaconFrame) and fr.kind == "beacon":
            if p.haslayer(RadioTap) and p[RadioTap].Flags is not None and "badFCS" in p[RadioTap].Flags:
                badfcs_beacon += 1
            fps[fr.bssid][fr.ie.hash] += 1
            if fr.ie.hash not in ie_by_fp:
                body = p[Dot11Beacon]
                ie_by_fp[fr.ie.hash] = {e.id if e.id != 221 else (221, e.body[:4].hex()): e.body.hex() for e in _information_elements(bytes(body.payload))}
            if fr.sequence_number is not None:
                if fr.bssid in last:
                    t0, s0 = last[fr.bssid]
                    dt = fr.timestamp - t0
                    d = forward_distance(s0, fr.sequence_number)
                    if is_backward_jump(s0, fr.sequence_number):
                        bj[fr.bssid] += 1; bj_gap.append(round(dt, 1))
                    gaps.append(dt)
                last[fr.bssid] = (fr.timestamp, fr.sequence_number)
    print(f"== {path.split('/')[-1]}: packets={total} FCS-flag={fcs_flag} badFCS={flags['badFCS']} badFCS-beacons={badfcs_beacon}")
    for b, c in fps.items():
        if len(c) > 1:
            hs = list(c)
            a, z = ie_by_fp[hs[0]], ie_by_fp[hs[1]]
            diff = sorted(str(k) for k in set(a) | set(z) if a.get(k) != z.get(k))
            print(f"  {pseud(b)} fingerprints={dict((h[:8], n) for h, n in c.items())} differing IEs={diff}")
        else:
            print(f"  {pseud(b)} 1 fingerprint ({sum(c.values())} beacons)")
    if gaps:
        gaps.sort()
        print(f"  beacon-only seq: max gap between beacons of one BSSID={gaps[-1]:.1f}s; backward jumps={dict((pseud(k), v) for k, v in bj.items())} at gaps(s)={bj_gap[:20]}")
