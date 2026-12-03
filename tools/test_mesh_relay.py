# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 And137. Part of a modified RecoveryGateway (Mattboxx Edition).
"""Actual multicast-relay core of main/mesh_relay.c.

Covered: empty OFF defaults, strict exact groups and peers, reserved bytes,
ports, bounded parsers, version-2 frames, group-aware duplicate suppression,
uptime wrap and traffic windows.
Sockets, IGMP membership and the HTTP API are NOT covered.
MESH_RELAY_SANITIZE=1 adds ASan/UBSan on Linux.
"""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'main/mesh_relay.c').read_text(encoding='utf-8')
core = source.split('/* --- mesh relay core (begin) --- */', 1)[1].split('/* --- mesh relay core (end) --- */', 1)[0]

PROGRAM = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "mesh_relay.h"
''' + core + r'''
#define IP(a,b,c,d) ((uint32_t)(a)|(uint32_t)(b)<<8|(uint32_t)(c)<<16|(uint32_t)(d)<<24)
static bool valid(const mesh_relay_config_t *c){char why[96]="";bool v=mesh_relay_config_valid(c,why,sizeof why);assert(v||why[0]);return v;}
static bool peers(const char *t,uint32_t out[4]){char why[96]="";bool v=mesh_relay_parse_peers(t,out,why,sizeof why);assert(v||why[0]);return v;}
static bool groups(const char *t,mesh_relay_group_t out[4]){char why[96]="";bool v=mesh_relay_parse_groups(t,out,why,sizeof why);assert(v||why[0]);return v;}
static mesh_relay_config_t on(void){mesh_relay_config_t c;mesh_relay_default_config(&c);c.enabled=1;c.peers[0]=IP(100,64,0,2);c.groups[0]=(mesh_relay_group_t){IP(239,255,42,1),5000,0};return c;}

int main(void){
    /* Defaults: off with no application-specific groups. */
    mesh_relay_config_t c;mesh_relay_default_config(&c);
    assert(!c.enabled&&c.iface==MESH_RELAY_IF_UPLINK&&c.tunnel_port==4430);
    for(unsigned i=0;i<MESH_RELAY_MAX_GROUPS;i++)assert(!c.groups[i].group&&!c.groups[i].port);
    assert(valid(&c)&&!mesh_relay_config_valid(NULL,NULL,0));
    /* Enabled needs a peer and a group. */
    assert(!valid(&c)||!c.enabled);
    c.enabled=1;assert(!valid(&c));
    c=on();assert(valid(&c));
    c=on();memset(c.groups,0,sizeof c.groups);assert(!valid(&c));
    /* Mode and ports. */
    c=on();c.enabled=2;assert(!valid(&c));
    c=on();c.iface=2;assert(!valid(&c));
    c=on();c.iface=MESH_RELAY_IF_AP;assert(valid(&c));
    c=on();c.reserved[1]=1;assert(!valid(&c));
    c=on();c.groups[0].reserved=1;assert(!valid(&c));
    c=on();c.tunnel_port=0;assert(!valid(&c));
    c=on();c.tunnel_port=5000;assert(!valid(&c));
    c=on();c.groups[2].group=IP(239,255,42,2);c.groups[2].port=5000;assert(valid(&c));   /* a third group on the same port */
    c=on();c.groups[2].group=IP(239,255,42,1);c.groups[2].port=5000;assert(!valid(&c));  /* the same group twice */
    c=on();c.groups[2].group=IP(239,255,42,1);c.groups[2].port=5001;assert(valid(&c));   /* same group, another port */
    c=on();c.groups[2].group=IP(239,255,42,2);assert(!valid(&c));              /* group without a port */
    /* Peer and group addresses. */
    uint32_t bad_peers[]={IP(239,0,0,1),IP(255,255,255,255),IP(127,0,0,1),IP(0,1,2,3),IP(224,0,0,1)};
    for(unsigned i=0;i<sizeof bad_peers/sizeof *bad_peers;i++){c=on();c.peers[1]=bad_peers[i];assert(!valid(&c));}
    c=on();c.peers[2]=IP(100,64,0,2);assert(!valid(&c));
    c=on();c.peers[3]=IP(192,168,1,109);assert(valid(&c));
    uint32_t bad_groups[]={IP(224,0,0,251),IP(224,0,0,1),IP(224,0,0,68),IP(224,0,0,70),IP(192,168,1,1),IP(240,0,0,1)};
    for(unsigned i=0;i<sizeof bad_groups/sizeof *bad_groups;i++){c=on();c.groups[0].group=bad_groups[i];assert(!valid(&c));}
    c=on();c.groups[0].group=IP(224,0,1,1);assert(valid(&c));
    c=on();memset(c.groups,0,sizeof c.groups);c.groups[0].group=IP(224,0,0,69);c.groups[0].port=5000;assert(!valid(&c));

    /* Peer lists. */
    uint32_t p[4]={1,2,3,4};
    assert(peers("",p)&&!p[0]&&!p[1]&&!p[2]&&!p[3]);
    assert(peers("  100.64.0.2 ",p)&&p[0]==IP(100,64,0,2)&&!p[1]);
    assert(peers("100.64.0.2,192.168.1.109 , 10.0.0.1,100.100.1.1",p)&&p[1]==IP(192,168,1,109)&&p[3]==IP(100,100,1,1));
    const char *bad_peer_text[]={"100.64.0","100.64.0.256","100.64.0.02","100.64.0.2,","100.64.0.2 100.64.0.3","100.64.0.2,,1.2.3.4",
        "239.255.42.1","a.b.c.d","1.2.3.4,1.2.3.4","1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5","1.2.3.4x","1234.1.1.1"};
    for(unsigned i=0;i<sizeof bad_peer_text/sizeof *bad_peer_text;i++){uint32_t keep[4]={9,9,9,9};assert(!peers(bad_peer_text[i],keep));assert(keep[0]==9);}
    /* Group lists. */
    mesh_relay_group_t g[4];
    assert(groups("239.255.42.1:5000",g)&&g[0].group==IP(239,255,42,1)&&g[0].port==5000&&!g[1].port);
    assert(groups("239.255.42.1:5000, 239.255.42.2:5001",g)&&g[1].port==5001);
    assert(!groups("224.0.0.69:5000, 239.255.42.1:5000",g));
    assert(groups("239.255.42.1:5000, 239.255.42.2:5000",g));
    assert(groups("",g)&&!g[0].port);
    const char *bad_group_text[]={"239.255.42.1","239.255.42.1:","239.255.42.1:0","239.255.42.1:65536","239.255.42.1:123456","10.0.0.1:5000",
        "224.0.0.251:5353","224.0.0.68:5000","239.255.42.1:5000,239.255.42.1:5000","239.255.42.1:5000,","239.255.42.1:5000 x",
        "239.0.0.1:1,239.0.0.2:2,239.0.0.3:3,239.0.0.4:4,239.0.0.5:5"};
    for(unsigned i=0;i<sizeof bad_group_text/sizeof *bad_group_text;i++)assert(!groups(bad_group_text[i],g));
    /* Formatting round trips. */
    char text[MESH_RELAY_TEXT_LEN];
    assert(peers("100.64.0.2, 192.168.1.109",p));mesh_relay_format_peers(p,text,sizeof text);assert(!strcmp(text,"100.64.0.2, 192.168.1.109"));
    uint32_t p2[4];assert(peers(text,p2)&&!memcmp(p,p2,sizeof p));
    assert(groups("239.255.42.1:5000, 239.255.255.255:65535",g));mesh_relay_format_groups(g,text,sizeof text);
    assert(!strcmp(text,"239.255.42.1:5000, 239.255.255.255:65535"));
    uint32_t full[4]={IP(100,100,100,100),IP(100,100,100,101),IP(100,100,100,102),IP(100,100,100,103)};
    mesh_relay_format_peers(full,text,sizeof text);assert(strlen(text)<sizeof text&&peers(text,p2));
    char tiny[8];mesh_relay_format_peers(full,tiny,sizeof tiny);assert(strlen(tiny)<sizeof tiny);

    /* Tunnel frame. */
    uint8_t payload[MESH_RELAY_MAX_PAYLOAD+1],frame[MESH_RELAY_HEADER_LEN+MESH_RELAY_MAX_PAYLOAD+1];
    for(unsigned i=0;i<sizeof payload;i++)payload[i]=(uint8_t)i;
    size_t n=mesh_relay_encap(IP(239,255,42,1),5000,payload,100,frame,sizeof frame);
    assert(n==110&&frame[0]=='M'&&frame[1]=='R'&&frame[2]==2&&frame[8]==0x13&&frame[9]==0x88);
    uint32_t grp;uint16_t port;const uint8_t *pl;size_t plen;
    assert(mesh_relay_decap(frame,n,&grp,&port,&pl,&plen)&&grp==IP(239,255,42,1)&&port==5000&&plen==100&&!memcmp(pl,payload,100));
    assert(mesh_relay_encap(IP(239,255,42,1),5000,payload,MESH_RELAY_MAX_PAYLOAD,frame,sizeof frame)==MESH_RELAY_HEADER_LEN+MESH_RELAY_MAX_PAYLOAD);
    assert(!mesh_relay_encap(IP(239,255,42,1),5000,payload,MESH_RELAY_MAX_PAYLOAD+1,frame,sizeof frame));
    assert(!mesh_relay_encap(IP(239,255,42,1),5000,payload,100,frame,109));
    assert(!mesh_relay_encap(IP(239,255,42,1),5000,NULL,1,frame,sizeof frame));
    assert(mesh_relay_encap(IP(239,255,42,1),5000,NULL,0,frame,sizeof frame)==MESH_RELAY_HEADER_LEN);
    assert(mesh_relay_decap(frame,MESH_RELAY_HEADER_LEN,&grp,&port,&pl,&plen)&&plen==0);
    assert(!mesh_relay_decap(frame,MESH_RELAY_HEADER_LEN-1,&grp,&port,&pl,&plen));
    assert(!mesh_relay_decap(frame,MESH_RELAY_HEADER_LEN+MESH_RELAY_MAX_PAYLOAD+1,&grp,&port,&pl,&plen));
    n=mesh_relay_encap(IP(239,255,42,1),5000,payload,10,frame,sizeof frame);
    frame[0]='X';assert(!mesh_relay_decap(frame,n,&grp,&port,&pl,&plen));frame[0]='M';
    frame[2]=1;assert(!mesh_relay_decap(frame,n,&grp,&port,&pl,&plen));frame[2]=2;
    frame[3]=1;assert(!mesh_relay_decap(frame,n,&grp,&port,&pl,&plen));frame[3]=0;
    frame[8]=frame[9]=0;assert(!mesh_relay_decap(frame,n,&grp,&port,&pl,&plen));
    assert(!mesh_relay_decap(NULL,20,&grp,&port,&pl,&plen));

    /* Hash and duplicate window. */
    uint32_t h1=mesh_relay_hash(IP(239,255,42,1),5000,payload,50),h2=mesh_relay_hash(IP(239,255,42,1),5001,payload,50);
    assert(h1!=h2&&h1!=mesh_relay_hash(IP(239,255,42,1),5000,payload,51)&&h1==mesh_relay_hash(IP(239,255,42,1),5000,payload,50));
    assert(h1!=mesh_relay_hash(IP(239,255,42,2),5000,payload,50));
    mesh_relay_seen_t s;memset(&s,0,sizeof s);
    assert(!mesh_relay_seen(&s,h1,1000)&&mesh_relay_seen(&s,h1,1000+MESH_RELAY_SEEN_WINDOW_MS-1));
    assert(!mesh_relay_seen(&s,h1,1000+MESH_RELAY_SEEN_WINDOW_MS));                /* expired: relayed again */
    assert(!mesh_relay_seen(&s,0,7000)&&mesh_relay_seen(&s,0,7001));                /* hash 0 is a real value */
    memset(&s,0,sizeof s);assert(!mesh_relay_seen(&s,h2,0xfffffff0u)&&mesh_relay_seen(&s,h2,0x10u));   /* timer wrap */
    memset(&s,0,sizeof s);
    for(uint32_t i=0;i<MESH_RELAY_SEEN_SLOTS;i++)assert(!mesh_relay_seen(&s,100+i,5000));
    assert(mesh_relay_seen(&s,100,5001));
    assert(!mesh_relay_seen(&s,999,5002));                                           /* overwrites the oldest slot */
    assert(!mesh_relay_seen(&s,100,5003));

    /* Both directions, five seconds plus a boundary burst: retain all keys. */
    memset(&s,0,sizeof s);
    for (unsigned i=0;i<240;i++) assert(!mesh_relay_seen(&s,i,1000));
    for (unsigned i=0;i<240;i++) assert(mesh_relay_seen(&s,i,5999));

    /* Lookups. */
    c=on();c.peers[2]=IP(100,64,0,9);c.groups[2].group=IP(239,255,42,2);c.groups[2].port=5001;
    assert(mesh_relay_is_peer(&c,IP(100,64,0,9))&&!mesh_relay_is_peer(&c,IP(100,64,0,3))&&!mesh_relay_is_peer(&c,0));
    assert(mesh_relay_port_owner(&c,5000)==0&&mesh_relay_port_owner(&c,5001)==2);
    assert(mesh_relay_port_owner(&c,5002)<0&&mesh_relay_port_owner(&c,0)<0);
    /* Strict group admission and fixed traffic windows, including wrap. */
    assert(mesh_relay_group_allowed(&c, IP(239,255,42,1),5000));
    assert(!mesh_relay_group_allowed(&c, IP(239,0,0,99),5000));
    assert(!mesh_relay_group_allowed(&c, IP(239,255,42,1),9999));
    mesh_relay_budget_t budget={0};
    for (unsigned i=0;i<MESH_RELAY_PACKETS_PER_SECOND;i++) assert(mesh_relay_admit(&budget,0));
    assert(!mesh_relay_admit(&budget,999));
    assert(mesh_relay_admit(&budget,1000));
    budget=(mesh_relay_budget_t){UINT32_MAX-500,MESH_RELAY_PACKETS_PER_SECOND};
    assert(!mesh_relay_admit(&budget,100));
    assert(mesh_relay_admit(&budget,600));
    puts("mesh relay core: ok");
    return 0;
}
'''


def main():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', '-I', str(ROOT / 'main')]
        if os.environ.get('MESH_RELAY_SANITIZE') == '1':
            flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
        c = path / 'mesh_relay.c'
        c.write_text(PROGRAM, encoding='utf-8')
        binary = path / ('mesh_relay.exe' if os.name == 'nt' else 'mesh_relay')
        subprocess.run([os.environ.get('CC', 'gcc'), *flags, str(c), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True, timeout=60)


if __name__ == '__main__':
    main()
