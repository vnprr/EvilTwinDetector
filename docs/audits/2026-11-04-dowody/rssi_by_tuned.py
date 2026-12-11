# Sonda audytowa z 2026-11-04. Uruchamiać z katalogu repozytorium:
#   uv run python docs/audits/2026-11-04-dowody/rssi_by_tuned.py PLIK.pcap
# Nie modyfikuje kodu aplikacji; monkeypatching tylko w obrębie procesu sondy.
import sys, statistics, hashlib
from collections import defaultdict
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[3] / "src"))
from scapy.utils import PcapReader
from scapy.layers.dot11 import RadioTap
from wiguard.features import parse_frame, frequency_to_channel
rows = defaultdict(lambda: defaultdict(list)); ssid = {}
for p in PcapReader(sys.argv[1]):
    f = parse_frame(p)
    if f is None or f.__class__.__name__ != "BeaconFrame": continue
    tuned = frequency_to_channel(p[RadioTap].ChannelFrequency)
    rows[f.bssid][(f.channel, tuned)].append(f.rssi_dbm); ssid[f.bssid] = hashlib.sha256(f.ssid.encode()).hexdigest()[:6]
for b, groups in rows.items():
    print("AP-" + hashlib.sha256(b.encode()).hexdigest()[:6], "ssid#", ssid[b])
    for (adv, tuned), r in sorted(groups.items()):
        print(f"   advertised ch {adv} heard while tuned to {tuned}: n={len(r)} rssi={statistics.mean(r):.1f}±{statistics.pstdev(r):.1f}")
