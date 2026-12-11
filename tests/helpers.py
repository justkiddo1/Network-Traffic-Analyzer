from scapy.all import Ether, wrpcap

MAC_A = "00:11:22:33:44:55"
MAC_B = "66:77:88:99:aa:bb"


def eth():
    return Ether(src=MAC_A, dst=MAC_B)


def make_pcap(tmp_path, packets):
    for i, p in enumerate(packets):
        p.time = 1000.0 + i
    f = tmp_path / "t.pcap"
    wrpcap(str(f), packets)
    return f