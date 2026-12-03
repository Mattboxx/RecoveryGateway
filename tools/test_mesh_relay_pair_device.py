"""Opt-in two-gateway multicast exercise on one owned physical LAN.

Uses temporary synthetic WoL targets only as 102-byte UDP generators. The PC
checks exact relay output and peer/OFF/loop restrictions. This is not a two-
remote-LAN, arbitrary-payload or Ethernet qualification. Do not edit relay/WoL
settings concurrently. Reports and recovery settings stay under ignored build/.
"""
import argparse,ipaddress,json,os,secrets,socket,time,sys
from pathlib import Path
sys.path.insert(0,'tools')
from test_snmp_device import login
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--host-a',required=True,type=ipaddress.IPv4Address)
parser.add_argument('--host-b',required=True,type=ipaddress.IPv4Address)
parser.add_argument('--lan-source',required=True,type=ipaddress.IPv4Address)
parser.add_argument('--interface-index',required=True,type=int)
parser.add_argument('--expected-version',required=True)
parser.add_argument('--output',required=True,type=Path)
parser.add_argument('--allow-temporary-relay',required=True,action='store_true')
parser.add_argument('--allow-temporary-wol-target',required=True,action='store_true')
args=parser.parse_args()
private=Path(__file__).resolve().parents[1]/'build/private-device'
if args.output.exists() or not args.output.resolve().is_relative_to(private.resolve()):
 parser.error('Use a new report directory under ignored build/private-device/')
if args.host_a==args.host_b or not 1<=args.interface_index<=0xffffffff:
 parser.error('Distinct gateways and a valid physical interface are required')
HOSTS=(str(args.host_a),str(args.host_b));LAN=str(args.lan_source)
apis=[login(h,password=os.environ['TEST_DEVICE_PASSWORD_'+('A' if i==0 else 'B')],source_ip=LAN,interface_index=args.interface_index) for i,h in enumerate(HOSTS)]
KEYS=('enabled','interface','tunnel_port','peers','groups')
def cfg(api):return {k:v for k,v in api('/api/mesh-relay').items() if k in KEYS}
original=[cfg(a) for a in apis];wol_original=[a('/api/wol') for a in apis];before=[a('/api/status') for a in apis]
assert all(not c['enabled'] for c in original),'Do not replace an active relay'
assert all(s['version']==args.expected_version and s['tailscale']['authority_ready'] for s in before)
ips=[s['tailscale']['tunnel_ip'] for s in before];assert ips[0]!=ips[1]
G='239.255.42.97';PORT=46007;TUNNEL=4430
configs=[dict(enabled=True,interface='uplink',tunnel_port=TUNNEL,peers=ips[1-i],groups=f'{G}:{PORT}') for i in range(2)]
out=args.output;out.mkdir(exist_ok=False)
report={'scope':'Two physical gateways on the same LAN; relay UDP travels through their distinct Tailnet identities. Each gateway generates a synthetic 102-byte multicast datagram; its own ingress is refused before dedup. PC verifies exact returned bytes and relay source port. Not two remote physical LANs or Ethernet.','checks':[],'before':before,'original_relay':original,'original_wol':wol_original}
(out/'recovery-private.json').write_text(json.dumps(report,indent=2))
def check(name,ok):
 report['checks'].append({'name':name,'passed':bool(ok)});report['live_counters']=[a('/api/mesh-relay') for a in apis];print(('PASS ' if ok else 'FAIL ')+name,flush=True);assert ok,name
def save(i,c):assert apis[i]('/api/mesh-relay',c)['ok']
def wait(i,enabled):
 time.sleep(2.4);deadline=time.monotonic()+15
 while time.monotonic()<deadline:
  d=apis[i]('/api/mesh-relay')
  if bool(d['running'])==enabled and (not enabled or d['status'].startswith('Relaying')):return d
  time.sleep(.5)
 raise AssertionError('Relay readiness')
rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
rx.bind((LAN if os.name == 'nt' else G, PORT))
rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(G) + socket.inet_aton(LAN))
rx.settimeout(.2)
tx=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);tx.bind((LAN,0));tx.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(LAN));tx.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_TTL,1)
def exchange(size,direction=0,seconds=5):
 # The opposite gateway generates local multicast itself, so its own local
 # receiver refuses the source BEFORE caching. The other gateway exports it
 # across Tailnet and the generator receives the tunnel copy and emits locally.
 # This separates ingress despite the two gateways sharing this physical LAN.
 generator=1-direction
 raw_mac=bytes([2])+secrets.token_bytes(5);mac=':'.join(f'{v:02x}' for v in raw_mac)
 payload=b'\xff'*6+raw_mac*16
 row=dict(name='relay-lab-generator',mac=mac,broadcast=G,port=PORT)
 rows=wol_original[generator]['devices'];assert len(rows)<wol_original[generator]['max']
 assert apis[generator]('/api/wol',{'devices':rows+[row]})['ok']
 assert apis[generator]('/api/wol/send',{'index':len(rows)})['ok']
 sources=set();deadline=time.monotonic()+seconds
 while time.monotonic()<deadline:
  try:data,source=rx.recvfrom(8192)
  except socket.timeout:continue
  # WOL originates on an ephemeral port; only relay output uses PORT.
  if data==payload and source[1]==PORT and source[0] in HOSTS:sources.add(source[0])
  if HOSTS[generator] in sources:break
 assert apis[generator]('/api/wol',{'devices':rows})['ok']
 return sources

try:
 for i in range(2):save(i,configs[i]);wait(i,True)
 baseline=[a('/api/mesh-relay') for a in apis]
 for direction in (0,1):
  for size in (102,):check('Gateway '+str(direction)+' to other gateway '+str(size)+' bytes',HOSTS[1-direction] in exchange(size,direction))
 after=[a('/api/mesh-relay') for a in apis]
 check('Both gateways received from configured Tailnet peers',all(after[i]['from_peers']>baseline[i]['from_peers'] for i in range(2)))
 counts=[d['from_peers'] for d in after];time.sleep(6);quiet=[a('/api/mesh-relay') for a in apis]
 check('No multicast feedback growth while idle',[d['from_peers'] for d in quiet]==counts)
 save(1,{**configs[1],'peers':'100.64.0.2'});wait(1,True)
 sources=exchange(128,0,3)
 denied=apis[1]('/api/mesh-relay')
 check('B rejects unconfigured actual gateway A',HOSTS[1] not in sources and denied['dropped_unknown_peer']>quiet[1]['dropped_unknown_peer'])
 save(1,configs[1]);wait(1,True)
 check('Restoring peer restores forwarding',HOSTS[1] in exchange(1400))
 save(1,{**configs[1],'enabled':False});wait(1,False)
 check('Disabled remote gateway emits no multicast',HOSTS[1] not in exchange(128,0,2))
 report['after']=[a('/api/status') for a in apis];check('No resets and both Tailnet authorities remain ready',all(report['after'][i]['uptime_s']>=before[i]['uptime_s'] and report['after'][i]['tailscale']['authority_ready'] for i in range(2)))
 report['passed']=True
finally:
 restored=[]
 for i in range(2):
  try:save(i,original[i]);wait(i,original[i]['enabled']);restored.append(cfg(apis[i])==original[i])
  except Exception as e:restored.append(False);report.setdefault('cleanup_errors',[]).append(type(e).__name__)
 report['restored']=restored
 for i in range(2):
  assert apis[i]('/api/wol',{'devices':wol_original[i]['devices']})['ok']
 report['wol_restored']=[apis[i]('/api/wol')==wol_original[i] for i in range(2)]
 rx.close();tx.close();(out/'result-private.json').write_text(json.dumps(report,indent=2))
 for a in apis:
  try:a('/api/auth/logout',{})
  except OSError:pass
