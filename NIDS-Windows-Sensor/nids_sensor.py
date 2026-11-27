#!/usr/bin/env python3
"""Windows live packet-to-flow sensor for the NIDS Lab MVP.

Run only on machines/networks you own or are authorized to monitor.
"""
from __future__ import annotations
import argparse, json, logging, math, platform, socket, statistics, threading, time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests
from scapy.all import IP, IPv6, TCP, UDP, sniff, get_if_addr, get_if_list, conf

ROOT = Path(__file__).resolve().parent
CONFIG = json.loads((ROOT / 'config.json').read_text(encoding='utf-8'))
LOG = logging.getLogger('nids-sensor')

FEATURES = [
'Destination Port','Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets','Total Length of Bwd Packets','Fwd Packet Length Max','Fwd Packet Length Min','Fwd Packet Length Mean','Fwd Packet Length Std','Bwd Packet Length Max','Bwd Packet Length Min','Bwd Packet Length Mean','Bwd Packet Length Std','Flow Bytes/s','Flow Packets/s','Flow IAT Mean','Flow IAT Std','Flow IAT Max','Flow IAT Min','Fwd IAT Total','Fwd IAT Mean','Fwd IAT Std','Fwd IAT Max','Fwd IAT Min','Bwd IAT Total','Bwd IAT Mean','Bwd IAT Std','Bwd IAT Max','Bwd IAT Min','Fwd PSH Flags','Fwd URG Flags','Fwd Header Length','Bwd Header Length','Fwd Packets/s','Bwd Packets/s','Min Packet Length','Max Packet Length','Packet Length Mean','Packet Length Std','Packet Length Variance','FIN Flag Count','SYN Flag Count','RST Flag Count','PSH Flag Count','ACK Flag Count','URG Flag Count','CWE Flag Count','ECE Flag Count','Down/Up Ratio','Average Packet Size','Avg Fwd Segment Size','Avg Bwd Segment Size','Fwd Header Length.1','Subflow Fwd Packets','Subflow Fwd Bytes','Subflow Bwd Packets','Subflow Bwd Bytes','Init_Win_bytes_forward','Init_Win_bytes_backward','act_data_pkt_fwd','min_seg_size_forward','Active Mean','Active Std','Active Max','Active Min','Idle Mean','Idle Std','Idle Max','Idle Min']

@dataclass
class Flow:
    key: tuple
    first: float
    last: float
    packets: list = field(default_factory=list)
    fwd: list = field(default_factory=list)
    bwd: list = field(default_factory=list)
    fwd_headers: int = 0
    bwd_headers: int = 0
    fwd_init_win: Optional[int] = None
    bwd_init_win: Optional[int] = None
    fwd_min_seg: Optional[int] = None

    def add(self, ts, length, header_len, flags, win, direction):
        item = (ts, length, header_len, flags, win)
        self.packets.append(item)
        target = self.fwd if direction == 0 else self.bwd
        target.append(item)
        if direction == 0:
            self.fwd_headers += header_len
            if self.fwd_init_win is None and win is not None: self.fwd_init_win = win
            if length > 0: self.fwd_min_seg = length if self.fwd_min_seg is None else min(self.fwd_min_seg, length)
        else:
            self.bwd_headers += header_len
            if self.bwd_init_win is None and win is not None: self.bwd_init_win = win
        self.last = ts


def safe_mean(a): return statistics.mean(a) if a else 0.0
def safe_std(a): return statistics.stdev(a) if len(a) > 1 else 0.0
def iats(items): return [max(0.0, items[i][0]-items[i-1][0]) for i in range(1,len(items))]
def stats(prefix, values, out):
    out[prefix+' Max'] = max(values) if values else 0
    out[prefix+' Min'] = min(values) if values else 0
    out[prefix+' Mean'] = safe_mean(values)
    out[prefix+' Std'] = safe_std(values)

def flow_to_row(f: Flow):
    p, fw, bw = f.packets, f.fwd, f.bwd
    duration = max(0.0, (f.last-f.first)*1_000_000)
    fwd_l = [x[1] for x in fw]; bwd_l = [x[1] for x in bw]; all_l = fwd_l+bwd_l
    fwd_i, bwd_i, all_i = iats(fw), iats(bw), iats(p)
    flags = [x[3] for x in p]
    def rate(n): return (n/(duration/1_000_000)) if duration > 0 else 0.0
    out = {k: 0 for k in FEATURES}
    out.update({
      'Destination Port': f.key[3], 'Flow Duration': duration,
      'Total Fwd Packets': len(fw), 'Total Backward Packets': len(bw),
      'Total Length of Fwd Packets': sum(fwd_l), 'Total Length of Bwd Packets': sum(bwd_l),
      'Flow Bytes/s': rate(sum(all_l)), 'Flow Packets/s': rate(len(p)),
      'Flow IAT Mean': safe_mean(all_i)*1e6, 'Flow IAT Std': safe_std(all_i)*1e6,
      'Flow IAT Max': (max(all_i)*1e6 if all_i else 0), 'Flow IAT Min': (min(all_i)*1e6 if all_i else 0),
      'Fwd IAT Total': sum(fwd_i)*1e6, 'Fwd IAT Mean': safe_mean(fwd_i)*1e6, 'Fwd IAT Std': safe_std(fwd_i)*1e6,
      'Fwd IAT Max': (max(fwd_i)*1e6 if fwd_i else 0), 'Fwd IAT Min': (min(fwd_i)*1e6 if fwd_i else 0),
      'Bwd IAT Total': sum(bwd_i)*1e6, 'Bwd IAT Mean': safe_mean(bwd_i)*1e6, 'Bwd IAT Std': safe_std(bwd_i)*1e6,
      'Bwd IAT Max': (max(bwd_i)*1e6 if bwd_i else 0), 'Bwd IAT Min': (min(bwd_i)*1e6 if bwd_i else 0),
      'Fwd PSH Flags': sum(bool(x[3]&0x08) for x in fw), 'Fwd URG Flags': sum(bool(x[3]&0x20) for x in fw),
      'Fwd Header Length': f.fwd_headers, 'Bwd Header Length': f.bwd_headers,
      'Fwd Packets/s': rate(len(fw)), 'Bwd Packets/s': rate(len(bw)),
      'Min Packet Length': min(all_l) if all_l else 0, 'Max Packet Length': max(all_l) if all_l else 0,
      'Packet Length Mean': safe_mean(all_l), 'Packet Length Std': safe_std(all_l),
      'Packet Length Variance': statistics.variance(all_l) if len(all_l)>1 else 0,
      'FIN Flag Count': sum(bool(x&0x01) for x in flags), 'SYN Flag Count': sum(bool(x&0x02) for x in flags),
      'RST Flag Count': sum(bool(x&0x04) for x in flags), 'PSH Flag Count': sum(bool(x&0x08) for x in flags),
      'ACK Flag Count': sum(bool(x&0x10) for x in flags), 'URG Flag Count': sum(bool(x&0x20) for x in flags),
      'CWE Flag Count': sum(bool(x&0x80) for x in flags), 'ECE Flag Count': sum(bool(x&0x40) for x in flags),
      'Down/Up Ratio': len(bw)/len(fw) if fw else 0,
      'Average Packet Size': safe_mean(all_l), 'Avg Fwd Segment Size': safe_mean(fwd_l), 'Avg Bwd Segment Size': safe_mean(bwd_l),
      'Fwd Header Length.1': f.fwd_headers, 'Subflow Fwd Packets': len(fw), 'Subflow Fwd Bytes': sum(fwd_l),
      'Subflow Bwd Packets': len(bw), 'Subflow Bwd Bytes': sum(bwd_l),
      'Init_Win_bytes_forward': f.fwd_init_win or 0, 'Init_Win_bytes_backward': f.bwd_init_win or 0,
      'act_data_pkt_fwd': sum(1 for x in fw if x[1] > x[2]), 'min_seg_size_forward': f.fwd_min_seg or 0,
    })
    # CICFlowMeter active/idle windows are approximated using 5s active / 2s idle boundaries.
    # This is explicitly provisional; validate against the training exporter before operational use.
    active, idle = [], []
    if p:
        start = prev = p[0][0]
        for item in p[1:]:
            gap = item[0]-prev
            if gap > 2.0:
                active.append(max(0.0, prev-start)*1e6)
                idle.append(gap*1e6)
                start = item[0]
            prev = item[0]
        active.append(max(0.0, prev-start)*1e6)
    out.update({'Active Mean':safe_mean(active),'Active Std':safe_std(active),'Active Max':max(active) if active else 0,'Active Min':min(active) if active else 0,
                'Idle Mean':safe_mean(idle),'Idle Std':safe_std(idle),'Idle Max':max(idle) if idle else 0,'Idle Min':min(idle) if idle else 0})
    # Backend expects these exact metadata names alongside the 70 numeric columns.
    src_ip, src_port, dst_ip, dst_port, proto = f.key
    out.update({'Timestamp':datetime.fromtimestamp(f.first,timezone.utc).isoformat(),'Source IP':src_ip,'Destination IP':dst_ip,
                'Source Port':src_port,'Destination Port':dst_port,'Protocol':proto})
    # Keep the model's exact ordered feature schema and finite numeric values.
    for name in FEATURES:
        v = out.get(name, 0)
        try: v = float(v)
        except (TypeError,ValueError): v = 0.0
        out[name] = v if math.isfinite(v) else 0.0
    return out

class Sensor:
    def __init__(self, cfg):
        self.cfg=cfg; self.flows={}; self.lock=threading.Lock(); self.pending=[]; self.session=requests.Session()
        self.base=cfg['api_url'].rstrip('/'); self.key=cfg['sensor_key']; self.last_hb=0; self.last_flush=time.time()
        self.headers={'X-Sensor-Key':self.key,'Content-Type':'application/json'}
    def post(self,path,payload):
        r=self.session.post(self.base+path,json=payload,headers=self.headers,timeout=20,verify=self.cfg.get('verify_tls',True)); r.raise_for_status(); return r.json()
    def device_metadata(self):
        interfaces=[]
        local_ips=set()
        for name in get_if_list():
            try: address=get_if_addr(name)
            except OSError: address=''
            interfaces.append({'name':name,'ipv4':address or None})
            if address and address != '0.0.0.0': local_ips.add(address)
        try: local_ips.update(address for address in socket.gethostbyname_ex(socket.gethostname())[2] if address != '0.0.0.0')
        except OSError: pass
        system=platform.system()
        if system == 'Darwin': system='macOS'
        elif system not in ('Windows','Linux','macOS'): system='Other'
        return {
            'hostname':socket.gethostname(),
            'operating_system':system,
            'local_ips':sorted(local_ips)[:64],
            'interfaces':interfaces[:64],
        }
    def heartbeat(self):
        now=time.time()
        if now-self.last_hb >= self.cfg['heartbeat_interval_seconds']:
            try: self.post('/api/sensors/heartbeat',self.device_metadata()); self.last_hb=now
            except requests.RequestException as e: LOG.warning('Heartbeat failed: %s',e)
    def packet(self,pkt):
        if IP not in pkt or (TCP not in pkt and UDP not in pkt): return
        ip=pkt[IP]; proto='TCP' if TCP in pkt else 'UDP'; layer=pkt[TCP] if proto=='TCP' else pkt[UDP]
        sport,dport=int(layer.sport),int(layer.dport); src,dst=ip.src,ip.dst; ts=float(pkt.time)
        # Canonical bidirectional key. First observed direction becomes forward.
        a=(src,sport); b=(dst,dport); endpoints=tuple(sorted((a,b)))
        key=(endpoints[0][0],endpoints[0][1],endpoints[1][0],endpoints[1][1],proto)
        # Store canonical direction as forward; this is stable, but may differ from CICFlowMeter's first-packet direction.
        direction=0 if a==endpoints[0] else 1
        flags=int(layer.flags) if proto=='TCP' else 0
        hdr=int(len(pkt[IP]))-int(len(bytes(pkt[IP].payload)))+ (int(layer.dataofs)*4 if proto=='TCP' else 8)
        length=int(len(pkt[IP])); win=int(layer.window) if proto=='TCP' else None
        with self.lock:
            f=self.flows.get(key)
            if f is None:
                # CICIDS forward direction is the first packet observed in the flow.
                f=self.flows[key]=Flow((src,sport,dst,dport,proto),ts,ts)
                direction=0
            else:
                direction=0 if (src,sport)==(f.key[0],f.key[1]) else 1
            f.add(ts,length,hdr,flags,win,direction)
            if proto=='TCP' and (flags&0x01 or flags&0x04): self._finalize(key)
            self._expire(ts)
    def _finalize(self,key):
        f=self.flows.pop(key,None)
        if f and f.packets: self.pending.append(flow_to_row(f))
    def _expire(self,now):
        idle=self.cfg['flow_idle_timeout_seconds']; hard=self.cfg['flow_hard_timeout_seconds']
        for k,f in list(self.flows.items()):
            if now-f.last>=idle or now-f.first>=hard: self._finalize(k)
    def flush(self,force=False):
        now=time.time()
        if not force and now-self.last_flush < self.cfg['flush_interval_seconds']: return
        with self.lock:
            self._expire(now)
            while self.pending:
                batch=self.pending[:self.cfg['batch_size']]
                try:
                    result=self.post('/api/sensors/flows',{'flows':batch})
                    accepted=int(result.get('accepted',len(batch)))
                    if accepted != len(batch): LOG.warning('Backend accepted %s of %s flows',accepted,len(batch))
                    del self.pending[:len(batch)]
                    LOG.info('Uploaded %s flow(s); pending=%s',accepted,len(self.pending))
                except requests.RequestException as e:
                    LOG.error('Flow upload failed; retaining %s pending flow(s): %s',len(self.pending),e); break
            self.last_flush=now
    def run(self,iface):
        LOG.info('Sensor started on %s | API=%s',iface,self.base)
        LOG.info('Capture filter: %s',self.cfg['capture_filter'])
        def maintenance():
            while True:
                self.heartbeat(); self.flush(); time.sleep(1)
        threading.Thread(target=maintenance,daemon=True).start()
        sniff(iface=iface,filter=self.cfg['capture_filter'],prn=self.packet,store=False)


def main():
    ap=argparse.ArgumentParser(description='NIDS Lab Windows live packet sensor')
    ap.add_argument('--list-interfaces',action='store_true'); ap.add_argument('--interface')
    args=ap.parse_args()
    if args.list_interfaces:
        print('\n'.join(get_if_list())); return
    if not CONFIG.get('sensor_key') or 'PASTE_' in CONFIG['sensor_key']:
        raise SystemExit('Set sensor_key in config.json before starting.')
    if not CONFIG.get('api_url','').startswith('https://') and 'localhost' not in CONFIG.get('api_url','') and '127.0.0.1' not in CONFIG.get('api_url',''):
        raise SystemExit('Use HTTPS for a hosted backend URL.')
    iface=args.interface or CONFIG.get('interface') or conf.iface
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    Sensor(CONFIG).run(iface)

if __name__=='__main__': main()
