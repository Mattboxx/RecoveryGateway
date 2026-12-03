"""One owned gateway plus real PC Tailnet peer; private outputs only."""
import argparse, json, os, socket, struct, sys, time, urllib.error, urllib.request, secrets
from pathlib import Path
sys.path.insert(0,'tools')
from test_snmp_device import login
from lab_echo import client_socket
parser=argparse.ArgumentParser()
parser.add_argument('--host',required=True);parser.add_argument('--lan',required=True)
parser.add_argument('--peer',required=True);parser.add_argument('--interface',type=int,required=True)
parser.add_argument('--output',type=Path,required=True,help='New directory under ignored build/private-device/')
parser.add_argument('--expected-version',required=True);parser.add_argument('--allow-temporary-relay',action='store_true',required=True)
a=parser.parse_args()
private=Path(__file__).resolve().parents[1]/'build/private-device'
if not a.output.resolve().is_relative_to(private.resolve()) or a.output.exists():
    parser.error('Use a new report directory under ignored build/private-device/')
api=login(a.host,source_ip=a.lan,interface_index=a.interface)
KEYS=('enabled','interface','tunnel_port','peers','groups')
def config(): return {k:v for k,v in api('/api/mesh-relay').items() if k in KEYS}
original=config(); before=api('/api/status'); assert before['version']==a.expected_version
assert not original['enabled'], 'Do not replace an actively used relay'
report={'scope':'one physical ESP plus a real Tailnet PC peer; not two ESP gateways','checks':[],'original':original}
out=a.output;out.mkdir(parents=True,exist_ok=False)
def check(name,condition):
    report['checks'].append({'name':name,'passed':bool(condition)})
    assert condition,name
    print('PASS '+name,flush=True)
def save(c): assert api('/api/mesh-relay',c)['ok']
def wait_state(predicate,seconds=15):
    time.sleep(2.3) # Idle select is bounded to two seconds; wait for socket reconfiguration.
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        d=api('/api/mesh-relay')
        if predicate(d): return d
        time.sleep(.5)
    raise AssertionError('relay state: '+d.get('status','unknown'))
G='239.255.42.99';PORT=46001;TUNNEL=4430
c=dict(enabled=True,interface='uplink',tunnel_port=TUNNEL,peers=a.peer,groups=f'{G}:{PORT}')
def frame(payload,group=G,port=PORT): return b'MR\x02\0'+socket.inet_aton(group)+struct.pack('!H',port)+payload
def token(prefix): return prefix+secrets.token_bytes(12)
lan=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);lan.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
# Winsock binds the local interface address; POSIX binds the multicast
# group. The membership also names the physical receive interface.
lan.bind((a.lan if os.name == 'nt' else G, PORT))
lan.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(G) + socket.inet_aton(a.lan))
lan.settimeout(.3)
local=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);local.bind((a.lan,0))
local.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(a.lan))
local.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_TTL,1)
peer=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);peer.bind((a.peer,TUNNEL));peer.settimeout(.3)
physical=client_socket('udp',a.lan,a.interface,2)
def receive(sock,expected,seconds=4,esp_source=None):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        try: data,source=sock.recvfrom(8192)
        except socket.timeout: continue
        if data==expected and (not esp_source or source[0]==esp_source):return True
    return False
def drain(sock):
    sock.setblocking(False)
    try:
        while True:sock.recvfrom(8192)
    except BlockingIOError:pass
    finally:sock.settimeout(.3)
try:
    for method in ('GET','POST'):
        req=urllib.request.Request('http://'+a.host+'/api/mesh-relay',None if method=='GET' else b'{}',method=method)
        try:
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=10)
        except urllib.error.HTTPError as e:check('unauthenticated '+method+' denied',e.code==401)
        else:raise AssertionError('unauthenticated API accepted')
    try:
        api('/api/mesh-relay',c,request_headers={'Origin':'https://unrelated.example','Sec-Fetch-Site':'cross-site'})
    except urllib.error.HTTPError as e:check('cross-origin update denied',e.code==403 and config()==original)
    else:raise AssertionError('cross-origin update accepted')
    for changes in ({'tunnel_port':0},{'peers':'127.0.0.1'},{'groups':'224.0.0.251:5353'},{'groups':f'{G}:{TUNNEL}'},{'enabled':'true'}):
        bad={**c,**changes}
        try:api('/api/mesh-relay',bad)
        except urllib.error.HTTPError as e:check('invalid '+next(iter(changes))+' rejected',e.code==400 and config()==original)
        else:raise AssertionError('invalid settings accepted')
    save(c);state=wait_state(lambda d:d['running'] and d['status'].startswith('Relaying'))
    report['enabled_resources']=api('/api/operations')
    esp_ip=before['tailscale']['tunnel_ip']
    for size in (1,128,1400):
        p=token(b'local-')+bytes(max(0,size-18));drain(peer)
        local.sendto(p,(G,PORT))
        check('LAN multicast to Tailnet '+str(len(p)),receive(peer,frame(p),esp_source=esp_ip))
        p=token(b'peer-')+bytes(max(0,size-17));drain(lan)
        peer.sendto(frame(p),(esp_ip,TUNNEL))
        check('Tailnet to LAN multicast '+str(len(p)),receive(lan,p,esp_source=a.host))
    p=token(b'dup-');drain(lan)
    peer.sendto(frame(p),(esp_ip,TUNNEL));check('first duplicate candidate accepted',receive(lan,p,esp_source=a.host))
    peer.sendto(frame(p),(esp_ip,TUNNEL));check('duplicate suppressed',not receive(lan,p,seconds=1,esp_source=a.host))
    for name,data in [('wrong group',frame(token(b'wrong-'),group='239.255.42.98')),('bad protocol',b'XR\x02\0'+frame(token(b'bad-'))[4:]),('oversize',frame(b'x'*1401))]:
        prior=api('/api/mesh-relay')['from_peers'];peer.sendto(data,(esp_ip,TUNNEL));time.sleep(.4)
        check(name+' rejected',api('/api/mesh-relay')['from_peers']==prior)
    prior=api('/api/mesh-relay')['to_peers'];physical.sendto(token(b'unicast-'),(a.host,PORT));time.sleep(.4)
    check('local unicast not relayed',api('/api/mesh-relay')['to_peers']==prior)
    save({**c,'peers':'100.64.0.2'});wait_state(lambda d:d['status'].startswith('Relaying'))
    prior=api('/api/mesh-relay');peer.sendto(frame(token(b'unknown-')),(esp_ip,TUNNEL));time.sleep(.5)
    after=api('/api/mesh-relay');check('unknown Tailnet source rejected',after['from_peers']==prior['from_peers'] and after['dropped_unknown_peer']>prior['dropped_unknown_peer'])
    save({**c,'peers':a.lan});wait_state(lambda d:d['status'].startswith('Relaying'))
    p=token(b'lan-tunnel-');physical.sendto(frame(p),(a.host,TUNNEL))
    check('tunnel inaccessible over physical LAN',not receive(lan,p,seconds=1,esp_source=a.host))
    save(c);wait_state(lambda d:d['status'].startswith('Relaying'));prior=api('/api/mesh-relay')
    for i in range(120):peer.sendto(frame(token(b'budget-')),(esp_ip,TUNNEL));time.sleep(.005)
    time.sleep(.6);after=api('/api/mesh-relay')
    check('flood budget drops excess datagrams',after['dropped_budget']>prior['dropped_budget'])
    report['after_flood_resources']=api('/api/operations');report['counters']=after
    save({**c,'enabled':False});wait_state(lambda d:not d['running'] and d['status']=='Off')
    p=token(b'off-');local.sendto(p,(G,PORT));drain(peer)
    check('disabled relay has no worker',not api('/api/mesh-relay')['running'])
    check('disabled relay forwards nothing',not receive(peer,frame(p),seconds=1))
    final=api('/api/status');check('no reboot and Tailnet remains connected',final['uptime_s']>=before['uptime_s'] and final['tailscale']['connected'])
    report['passed']=True
finally:
    try:
        save(original);wait_state(lambda d:not d['running'] if not original['enabled'] else d['enabled'])
        report['configuration_restored']=config()==original
        report['off_resources']=api('/api/operations')
    finally:
        for s in (lan,local,peer,physical):s.close()
        (out/'result-private.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        api('/api/auth/logout',{})
