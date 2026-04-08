# dynamic_blocker.py
# Dynamic Host Blocking System - SDN Project
# Uses POX controller to detect and block suspicious hosts

from pox.core import core
from pox.lib.revent import *
from pox.lib.util import dpidToStr
import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import IPAddr
from collections import defaultdict
import time

log = core.getLogger()

# ── Tunable thresholds ──────────────────────────────────────────
PACKET_THRESHOLD = 20      # packets within the window → suspicious
TIME_WINDOW      = 10      # seconds for the sliding window
BLOCK_DURATION   = 60      # hard-timeout on block rule (seconds)
# ────────────────────────────────────────────────────────────────

class DynamicBlocker(EventMixin):

    def __init__(self):
        self.listenTo(core.openflow)
        self.packet_counts  = defaultdict(list)
        self.blocked_hosts  = set()
        log.info("Dynamic Host Blocker started")

    def _block_host(self, event, src_ip):
        msg = of.ofp_flow_mod()
        msg.match.dl_type = 0x0800
        msg.match.nw_src  = IPAddr(src_ip)
        msg.priority      = 100
        msg.hard_timeout  = BLOCK_DURATION
        msg.actions       = []
        event.connection.send(msg)
        self.blocked_hosts.add(src_ip)
        log.warning("BLOCKED host %s on switch %s (expires in %ds)",
                    src_ip, dpidToStr(event.dpid), BLOCK_DURATION)
        self._log_event("BLOCK", src_ip, dpidToStr(event.dpid))

    def _log_event(self, event_type, ip, switch):
        with open("/tmp/blocker_events.log", "a") as f:
            f.write("[%s] %s | IP: %s | Switch: %s\n" %
                    (time.strftime("%Y-%m-%d %H:%M:%S"),
                     event_type, ip, switch))

    def _handle_PacketIn(self, event):
        packet  = event.parsed

        if not packet.find('ipv4'):
            msg = of.ofp_packet_out()
            msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
            msg.data = event.ofp
            event.connection.send(msg)
            return

        ip_pkt = packet.find('ipv4')
        src_ip = str(ip_pkt.srcip)
        dst_ip = str(ip_pkt.dstip)
        now    = time.time()

        if src_ip in self.blocked_hosts:
            log.info("Dropping packet from already-blocked host %s", src_ip)
            return

        self.packet_counts[src_ip] = [
            t for t in self.packet_counts[src_ip]
            if now - t < TIME_WINDOW
        ]
        self.packet_counts[src_ip].append(now)
        count = len(self.packet_counts[src_ip])
        log.debug("TRAFFIC %s -> %d packets in last %ds", src_ip, count, TIME_WINDOW)

        if count >= PACKET_THRESHOLD:
            log.warning("SUSPICIOUS activity from %s (%d pkts/%ds)",
                        src_ip, count, TIME_WINDOW)
            self._block_host(event, src_ip)
            self._log_event("SUSPICIOUS", src_ip, dpidToStr(event.dpid))
            return

        self._log_event("ALLOW", src_ip, dpidToStr(event.dpid))
        msg = of.ofp_packet_out()
        msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
        msg.data = event.ofp
        event.connection.send(msg)


def launch():
    core.registerNew(DynamicBlocker)
