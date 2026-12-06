# Airoha AN7581 QoS

AN7581 backend for `luci-app-airoha-qos` in `dwzcna/immortalwrt_packages`.
Shaping and audit capture default to disabled. Install matching firmware/kernel
modules before enabling either. The backend uses HTB hardware offload with ETS
child queues.
The eight queues run WRR with weights 2, 3, 5, 8, 12, 16, 23, 31.

The DPI engine derives from crysister/luci-app-rtl9617c-qos-v2 at
7a0d459e7087f73558cb3d5061bd2ce4c6b7105a under GPL-2.0-or-later.
The original TLS/HTTP/QUIC, byte signature, BT and initial-window classification
code is retained. Realtek FE callbacks and POL2 programming are removed.
Application signatures retain their upstream attribution and licenses.

## Data path

Classification reserves the upper eight conntrack mark bits, retaining the lower
24 bits. Queue IDs 0..7 are encoded as skb priorities 8..15 so queue zero has an
explicit nonzero flow priority. PPE consumes FLOW_ACTION_PRIORITY and retains
DSCP. The nft flowtable classification_mark parameter requires the DONE bit before
either software or hardware flow offload. QoS mode disables PPE L2 shortcuts,
which otherwise bypass classification. Bridge-only traffic consequently remains
on the software path while this service is active.

The initial implementation shapes the GDM2 WAN upload, including logical PPPoE
and VLAN interfaces resolved by netifd. Existing unrelated root qdiscs are refused.
GDM4 LAN download shaping requires additional GDM2 loopback resource handling.
Per-host/application rules assign priorities or block identified applications.
Independent per-host/application hardware rate meters and Realtek POL2, WRED/ECN
and hardware audit counters are outside this version's implemented capabilities.
DPI counters describe the CPU-visible classification window, including packets
before offload. Encrypted ClientHello and unrecognized/fragmented handshakes limit
domain classification.

Audit capture can run with shaping disabled. It delays flowtable offload for
eligible connections until the DPI inspection window finishes. The newest DPI
events remain in a kernel memory ring and can be exported through LuCI. Set
`audit_capacity` to retain 1 to 16384 events (default: 4096). The audit page
uses GDM2 WAN byte counters for throughput and PPE flow-type statistics for its
hardware table and traffic breakdown. PPE totals describe the current snapshot
and decrease when entries age out.

## Operation

Select `CONFIG_PACKAGE_luci-app-airoha-qos=y` from the supplementary feed.
Set the logical WAN interface and upload rate in LuCI, then enable the service.
`/etc/init.d/airoha-qos restart` validates configuration and applies the rules.
Interface hotplug reapplies settings after WAN reconnects. The fw4 ruleset-post
include restores manual rules on firewall start, restart and reload when fw4
automatic includes are enabled. The service reports configuration and driver
errors in `/var/run/airoha-qos/error` and logread.
Stopping restores owned qdiscs and kernel parameters. Saved state under /var/run
allows interrupted applications to be rolled back at the next start.

Verify `tc -d -s qdisc show dev wan10g0`, `tc -s class show dev wan10g0`, PPE
queue IDs, upload rate, loaded latency and CPU use under IPv4/IPv6 and PPPoE.
Check both offloaded and software forwarding. Firmware compilation and device
validation are required before treating configured offload as measured operation.
