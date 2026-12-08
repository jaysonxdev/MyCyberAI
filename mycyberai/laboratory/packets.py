"""Bounded classic-PCAP analysis and capture planning. Live capture is not enabled."""
import hashlib
import struct
from lab_runner.protocol import address

def capture_plan(request,target):
    ip,_=address(target['ip'],target['network'])
    return {'status':'blocked_topology_verification_required','execution_enabled':False,
            'interface':request.interface,'target_id':target['id'],'max_bytes':request.max_bytes,
            'argv':['/usr/bin/dumpcap','-i',request.interface,'-p','-s','96','-f','host '+ip,
                    '-a','duration:'+str(request.duration_seconds),'-a','filesize:'+str(request.max_bytes//1024),
                    '-c',str(request.max_packets),'-w','<runner-generated-private-path>'],
            'reason':'No capture privileges or active interface authorization are provisioned. Never select household/uplink interfaces.'}

def summarize_pcap(data):
    if len(data)>2097152 or len(data)<24:raise ValueError('PCAP size limit or invalid header')
    magic=data[:4];endian='<' if magic in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>' if magic in (b'\xa1\xb2\xc3\xd4',b'\xa1\xb2\x3c\x4d') else None
    if endian is None:raise ValueError('Only classic PCAP is supported in this phase')
    major,minor,zone,sig,snap,link=struct.unpack(endian+'HHiIII',data[4:24])
    if (major,minor)!=(2,4) or link!=1 or not 0<snap<=262144:raise ValueError('Expected bounded Ethernet PCAP 2.4')
    offset=24;count=0;protocols={'tcp':0,'udp':0,'icmp':0,'other':0};captured=0
    while offset<len(data):
        if offset+16>len(data):raise ValueError('Truncated packet header')
        sec,micro,size,original=struct.unpack(endian+'IIII',data[offset:offset+16]);offset+=16
        if size>snap or size>original or offset+size>len(data):raise ValueError('Invalid captured length')
        packet=data[offset:offset+size];offset+=size;count+=1;captured+=size
        if count>500:raise ValueError('Packet count exceeds offline-analysis bound')
        proto='other'
        if len(packet)>=34 and packet[12:14]==b'\x08\x00' and packet[14]>>4==4:
            proto={6:'tcp',17:'udp',1:'icmp'}.get(packet[23],'other')
        protocols[proto]+=1
    return {'evidence_kind':'uploaded_capture','sha256':hashlib.sha256(data).hexdigest(),'packets':count,'captured_bytes':captured,
            'protocol_counts':protocols,'payload_stored':False,'limitations':'Header-only coarse summary; no decryption, interception, service verification or device attribution.'}
