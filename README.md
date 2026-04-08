# Dynamic Host Blocking System
### SDN Mininet-based Simulation Project | PES University | UE24CS252B

---

## Problem Statement

In traditional networks, blocking malicious or suspicious hosts requires manual intervention by a network administrator. This project implements a **Dynamic Host Blocking System** using Software Defined Networking (SDN) principles, where the controller automatically detects suspicious traffic behavior (flooding/DoS-like activity) and dynamically installs OpenFlow block rules on the switch — without any human intervention.

The system continuously monitors packet rates per host. If a host exceeds a defined packet threshold within a time window, it is flagged as suspicious and immediately blocked at the switch level using OpenFlow flow rules.

---

## Objectives

- Demonstrate controller–switch interaction using OpenFlow
- Implement explicit flow rules with match–action logic
- Dynamically detect and block suspicious hosts based on traffic behavior
- Log all network events (ALLOW / SUSPICIOUS / BLOCK)
- Validate blocking using Wireshark, ping, and iperf

---

## Network Topology

```
        [POX Controller]
               |
           [Switch s1]
          /    |    \    \
        h1    h2    h3   h4
    10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4
   (normal) (normal) (attacker) (attacker)
```

- 1 OVS Switch connected to POX controller via OpenFlow
- 4 hosts: h1, h2 act as normal hosts; h3, h4 simulate attackers
- Controller listens on port 6633

---

## SDN Logic & Flow Rule Design

### Packet-In Handling
Every packet that arrives at the switch and has no matching flow rule is sent to the controller as a `packet_in` event. The controller's `_handle_PacketIn` method processes it.

### Detection Logic (Sliding Window)
```
PACKET_THRESHOLD = 20   # packets
TIME_WINDOW      = 10   # seconds
BLOCK_DURATION   = 60   # seconds
```
- A sliding window tracks how many packets each source IP sent in the last 10 seconds
- If count >= 20 → host is flagged as SUSPICIOUS → block rule installed

### Match–Action Rule (Block)
```python
msg.match.dl_type = 0x0800       # Match IPv4
msg.match.nw_src  = IPAddr(src)  # Match source IP
msg.priority      = 100          # High priority
msg.hard_timeout  = 60           # Auto-expire after 60s
msg.actions       = []           # Empty = DROP
```

### Match–Action Rule (Allow)
Normal traffic is flooded out all ports (reactive forwarding), allowing hosts to communicate.

---

## Setup & Execution Steps

### Prerequisites
- Ubuntu 20.04 / 22.04
- Mininet installed (`sudo apt install mininet -y`)
- POX controller cloned (`git clone https://github.com/noxrepo/pox`)
- Python 3.x

### Step 1 — Clone / Download project files
```bash
mkdir ~/dynamic_host_blocker
cd ~/dynamic_host_blocker
# Place dynamic_blocker.py and topology.py here
```

### Step 2 — Copy controller to POX ext folder
```bash
cp ~/dynamic_host_blocker/dynamic_blocker.py /path/to/pox/ext/dynamic_blocker.py
```

### Step 3 — Terminal 1: Start POX Controller
```bash
cd /path/to/pox
python3 pox.py log.level --DEBUG dynamic_blocker
```
Expected output:
```
INFO:dynamic_blocker:Dynamic Host Blocker started
DEBUG:openflow.of_01:Listening on 0.0.0.0:6633
```

### Step 4 — Terminal 2: Start Mininet Topology
```bash
cd ~/dynamic_host_blocker
sudo python3 topology.py
```
Expected output:
```
*** Starting CLI:
mininet>
```

### Step 5 — Run Tests (inside Mininet CLI)
```bash
# Test 1: Normal ping (should succeed)
mininet> h1 ping -c 5 h2

# Test 2: Flood attack (should trigger block)
mininet> h3 ping -f -c 50 h2

# Test 3: Verify h3 is blocked
mininet> h3 ping -c 3 h2

# Test 4: Verify normal hosts still work
mininet> h1 ping -c 5 h2

# Test 5: Check flow table
mininet> sh ovs-ofctl dump-flows s1

# Test 6: iperf throughput test
mininet> h2 iperf -s &
mininet> h1 iperf -c 10.0.0.2 -t 5
mininet> h3 iperf -c 10.0.0.2 -t 5

# Test 7: Wireshark capture
mininet> h1 wireshark &
```

### Step 6 — Check Event Log
```bash
cat /tmp/blocker_events.log
```

---

## Expected Output

### Scenario 1 — Normal Traffic (ALLOWED)
```
h1 ping -c 5 h2
5 packets transmitted, 5 received, 0% packet loss
```
Controller log:
```
DEBUG:dynamic_blocker:TRAFFIC 10.0.0.1 -> 1 packets in last 10s
```

### Scenario 2 — Flood Attack (BLOCKED)
```
h3 ping -f -c 50 h2
50 packets transmitted, 19 received, 62% packet loss
```
Controller log:
```
WARNING:dynamic_blocker:SUSPICIOUS activity from 10.0.0.3 (20 pkts/10s)
WARNING:dynamic_blocker:BLOCKED host 10.0.0.3 on switch 00-00-00-00-00-01 (expires in 60s)
```

### Flow Table After Block
```
cookie=0x0, duration=20s, table=0, n_packets=49, n_bytes=4802,
hard_timeout=60, priority=100, ip, nw_src=10.0.0.3 actions=drop
```

### iperf Results
```
h1 → h2 : 183 Kbits/sec  (normal)
h3 → h2 : Connection timed out (blocked)
```

### Event Log
```
[2026-04-09 04:32:12] ALLOW      | IP: 10.0.0.1 | Switch: 00-00-00-00-00-01
[2026-04-09 04:32:13] SUSPICIOUS | IP: 10.0.0.3 | Switch: 00-00-00-00-00-01
[2026-04-09 04:32:13] BLOCK      | IP: 10.0.0.3 | Switch: 00-00-00-00-00-01
```

---

## Performance Observations

| Metric | Normal Host (h1) | Blocked Host (h3) |
|--------|-----------------|-------------------|
| Ping latency | ~2ms | N/A (blocked) |
| Packet loss | 0% | 100% |
| iperf throughput | 183 Kbits/sec | Connection timeout |
| Flow rule | Allow (flood) | DROP (priority 100) |

---

## Cleanup
```bash
# Exit Mininet
mininet> exit

# Clean up Mininet state
sudo mn -c

# Kill POX
Ctrl+C in Terminal 1
```

---

## References

1. Mininet Overview — https://mininet.org/overview/
2. Mininet Walkthrough — https://mininet.org/walkthrough/
3. POX Controller Wiki — https://noxrepo.github.io/pox-doc/html/
4. OpenFlow 1.0 Specification — https://opennetworking.org/wp-content/uploads/2013/04/openflow-spec-v1.0.0.pdf
5. Mininet GitHub — https://github.com/mininet/mininet
6. POX GitHub — https://github.com/noxrepo/pox
