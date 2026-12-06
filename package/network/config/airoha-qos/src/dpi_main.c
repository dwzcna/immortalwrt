// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/jhash.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/workqueue.h>
#include <linux/percpu.h>
#include <linux/skbuff.h>
#include <linux/etherdevice.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include "airoha-dpi.h"

struct dpi_config dpi_cfg = {
	.enabled = false,
	.anti_bt = true,
	.audit_enabled = false,
	.audit_quic = true,
	.audit_dns = false,
	.bt_cos = 0,
	.elephant_cos = 1,
	.pps_guard_cos = 2,
	.default_cos = 2,
	.dpi_max_pkts = 16,
	.elephant_max_pkts = 1800,
	.elephant_bytes = 2U * 1024U * 1024U,
	.pps_guard_pps = 450,
};

struct dpi_stats dpi_st;
struct dpi_ruleset __rcu *dpi_active_rs;
DEFINE_MUTEX(dpi_rules_lock);

DEFINE_SPINLOCK(dpi_apps_lock);
struct dpi_app_stat dpi_apps[DPI_MAX_APPS];
u32 dpi_app_count;

DEFINE_SPINLOCK(dpi_flow_lock);
struct hlist_head dpi_flow_ht[DPI_FLOW_HASH_BUCKETS];
u32 dpi_flow_count;

DEFINE_SPINLOCK(dpi_audit_lock);
static struct dpi_audit_event *dpi_audit_ring;
static u64 dpi_audit_next_seq;
static u32 dpi_audit_head;
u32 dpi_audit_count;
u32 dpi_audit_capacity = DPI_AUDIT_RING_DEFAULT;

struct dpi_dns_dedup {
	u32 hash;
	unsigned long last_jiffies;
};
static struct dpi_dns_dedup dpi_dns_cache[DPI_DNS_DEDUP_SLOTS];

static DEFINE_PER_CPU(u8[DPI_PAYLOAD_CAP], dpi_scratch_buf);
static DEFINE_PER_CPU(u8[DPI_PAYLOAD_CAP], dpi_quic_buf);
static struct delayed_work dpi_gc_work;

#define DPI_GC_INTERVAL_SEC	15
#define DPI_FLOW_IDLE_SEC	180

const char *dpi_source_name(u8 src)
{
	switch (src) {
	case DPI_SRC_TLS_SNI:	return "tls_sni";
	case DPI_SRC_QUIC_SNI:	return "quic_sni";
	case DPI_SRC_HTTP_HOST:	return "http_host";
	case DPI_SRC_OAF_BYTES:	return "oaf_bytes";
	case DPI_SRC_BT_DPI:	return "bt_dpi";
	case DPI_SRC_PORT_SIG:	return "port_sig";
	case DPI_SRC_ELEPHANT:	return "elephant";
	case DPI_SRC_PPS_GUARD:	return "pps_guard";
	case DPI_SRC_MANUAL:	return "manual";
	case DPI_SRC_EXEMPT:	return "exempt";
	case DPI_SRC_NFT_RULE:	return "nft_rule";
	case DPI_SRC_AUDIT_SNI:	return "audit_sni";
	case DPI_SRC_AUDIT_DNS:	return "audit_dns";
	default:		return "none";
	}
}

u16 dpi_find_or_add_app(const char *app_id, const char *app_name, u8 cos,
			u8 src, u8 audit_grp)
{
	u32 i;
	u16 slot = 0;

	if (!app_id || !*app_id)
		return 0;

	spin_lock_bh(&dpi_apps_lock);
	for (i = 1; i <= dpi_app_count && i < DPI_MAX_APPS; i++) {
		if (strcmp(dpi_apps[i].app_id, app_id) == 0) {
			dpi_apps[i].cos = cos;
			dpi_apps[i].blocked = (cos == DPI_COS_BLOCK) ? 1 : 0;
			if (audit_grp > 0 && audit_grp <= DPI_AUDIT_GRP_MAX)
				dpi_apps[i].audit_grp = audit_grp;
			if (app_name && *app_name)
				strscpy(dpi_apps[i].app_name, app_name, DPI_APP_NAME_LEN);
			slot = (u16)i;
			goto out;
		}
	}
	if (dpi_app_count + 1 < DPI_MAX_APPS) {
		struct dpi_app_stat *a;

		slot = (u16)(++dpi_app_count);
		a = &dpi_apps[slot];
		a->slot = slot;
		a->cos = cos;
		a->source = src;
		a->audit_grp = (audit_grp <= DPI_AUDIT_GRP_MAX) ? audit_grp : 0;
		a->blocked = (cos == DPI_COS_BLOCK) ? 1 : 0;
		strscpy(a->app_id, app_id, DPI_APP_ID_LEN);
		strscpy(a->app_name, (app_name && *app_name) ? app_name : app_id,
			DPI_APP_NAME_LEN);
		atomic64_set(&a->hits, 0);
		atomic64_set(&a->bytes, 0);
		atomic64_set(&a->blocked_pkts, 0);
		atomic64_set(&a->blocked_bytes, 0);
	}
out:
	spin_unlock_bh(&dpi_apps_lock);
	return slot;
}

void dpi_record_app_hit(u16 app_slot, u64 bytes)
{
	if (app_slot > 0 && app_slot < DPI_MAX_APPS) {
		atomic64_inc(&dpi_apps[app_slot].hits);
		atomic64_add(bytes, &dpi_apps[app_slot].bytes);
	}
}

void dpi_record_block(u16 app_slot, u8 audit_grp, u64 bytes, bool new_flow)
{
	if (new_flow)
		atomic64_inc(&dpi_st.blocked_flows);
	atomic64_inc(&dpi_st.blocked_pkts);
	atomic64_add(bytes, &dpi_st.blocked_bytes);
	if (app_slot > 0 && app_slot < DPI_MAX_APPS) {
		atomic64_inc(&dpi_apps[app_slot].blocked_pkts);
		atomic64_add(bytes, &dpi_apps[app_slot].blocked_bytes);
	}
	if (audit_grp > 0 && audit_grp <= DPI_AUDIT_GRP_MAX) {
		atomic64_inc(&dpi_st.blocked_grp_pkts[audit_grp]);
		atomic64_add(bytes, &dpi_st.blocked_grp_bytes[audit_grp]);
	}
}

void dpi_reset_block_stats(void)
{
	u32 i;

	atomic64_set(&dpi_st.blocked_flows, 0);
	atomic64_set(&dpi_st.blocked_pkts, 0);
	atomic64_set(&dpi_st.blocked_bytes, 0);
	for (i = 0; i <= DPI_AUDIT_GRP_MAX; i++) {
		atomic64_set(&dpi_st.blocked_grp_pkts[i], 0);
		atomic64_set(&dpi_st.blocked_grp_bytes[i], 0);
	}
	spin_lock_bh(&dpi_apps_lock);
	for (i = 1; i <= dpi_app_count && i < DPI_MAX_APPS; i++) {
		atomic64_set(&dpi_apps[i].blocked_pkts, 0);
		atomic64_set(&dpi_apps[i].blocked_bytes, 0);
	}
	spin_unlock_bh(&dpi_apps_lock);
}

/* Copy the newest count events in chronological order with the ring locked. */
void dpi_copy_audit_events(struct dpi_audit_event *items, u32 count)
{
	u32 start = (dpi_audit_head + dpi_audit_capacity - count) % dpi_audit_capacity;
	u32 span = min(count, dpi_audit_capacity - start);

	lockdep_assert_held(&dpi_audit_lock);
	memcpy(items, dpi_audit_ring + start, span * sizeof(*items));
	memcpy(items + span, dpi_audit_ring, (count - span) * sizeof(*items));
}

int dpi_resize_audit_ring(u32 capacity)
{
	struct dpi_audit_event *ring, *old;
	u32 count;

	if (!capacity || capacity > DPI_AUDIT_RING_MAX)
		return -ERANGE;
	if (capacity == READ_ONCE(dpi_audit_capacity))
		return 0;

	ring = vzalloc(array_size(capacity, sizeof(*ring)));
	if (!ring)
		return -ENOMEM;

	spin_lock_bh(&dpi_audit_lock);
	old = dpi_audit_ring;
	count = min(dpi_audit_count, capacity);
	dpi_copy_audit_events(ring, count);
	dpi_audit_ring = ring;
	dpi_audit_head = count == capacity ? 0 : count;
	dpi_audit_count = count;
	WRITE_ONCE(dpi_audit_capacity, capacity);
	spin_unlock_bh(&dpi_audit_lock);

	vfree(old);
	return 0;
}

void dpi_clear_audit_ring(void)
{
	spin_lock_bh(&dpi_audit_lock);
	dpi_audit_count = 0;
	memset(dpi_dns_cache, 0, sizeof(dpi_dns_cache));
	spin_unlock_bh(&dpi_audit_lock);
}

void dpi_audit_emit(const struct dpi_tuple_key *key, const u8 *lan_mac,
		    bool has_mac, u8 cos, u8 source, u8 audit_grp,
		    u16 app_slot, const char *host, u64 bytes)
{
	struct dpi_audit_event *ev;

	if (!READ_ONCE(dpi_cfg.audit_enabled) || !key)
		return;

	spin_lock_bh(&dpi_audit_lock);
	ev = &dpi_audit_ring[dpi_audit_head++];
	if (dpi_audit_head == dpi_audit_capacity)
		dpi_audit_head = 0;
	memset(ev, 0, sizeof(*ev));
	ev->seq = ++dpi_audit_next_seq;
	ev->ts_sec = ktime_get_real_seconds();
	ev->family = key->family;
	ev->proto = key->proto;
	ev->cos = cos;
	ev->source = source;
	ev->audit_grp = audit_grp;
	ev->has_mac = has_mac ? 1 : 0;
	if (has_mac && lan_mac)
		ether_addr_copy(ev->lan_mac, lan_mac);
	ev->sport = key->sport;
	ev->dport = key->dport;
	memcpy(&ev->ip, &key->ip, sizeof(ev->ip));
	ev->bytes = bytes;
	if (app_slot > 0 && app_slot < DPI_MAX_APPS) {
		strscpy(ev->app_id, dpi_apps[app_slot].app_id, sizeof(ev->app_id));
		strscpy(ev->app_name, dpi_apps[app_slot].app_name, sizeof(ev->app_name));
		if (!ev->audit_grp)
			ev->audit_grp = dpi_apps[app_slot].audit_grp;
	}
	if (host && *host)
		strscpy(ev->host, host, sizeof(ev->host));
	if (dpi_audit_count < dpi_audit_capacity)
		dpi_audit_count++;
	spin_unlock_bh(&dpi_audit_lock);

	atomic64_inc(&dpi_st.audit_events);
}

void dpi_reset_stats_all(void)
{
	u32 i;

	atomic64_set(&dpi_st.pkts_inspected, 0);
	atomic64_set(&dpi_st.flows_classified, 0);
	atomic64_set(&dpi_st.sni_hits, 0);
	atomic64_set(&dpi_st.quic_hits, 0);
	atomic64_set(&dpi_st.http_hits, 0);
	atomic64_set(&dpi_st.oaf_hits, 0);
	atomic64_set(&dpi_st.bt_hits, 0);
	atomic64_set(&dpi_st.port_hits, 0);
	atomic64_set(&dpi_st.elephant_hits, 0);
	atomic64_set(&dpi_st.pps_guard_hits, 0);
	atomic64_set(&dpi_st.manual_overrides, 0);
	atomic64_set(&dpi_st.audit_events, 0);

	spin_lock_bh(&dpi_apps_lock);
	for (i = 1; i <= dpi_app_count && i < DPI_MAX_APPS; i++) {
		atomic64_set(&dpi_apps[i].hits, 0);
		atomic64_set(&dpi_apps[i].bytes, 0);
	}
	spin_unlock_bh(&dpi_apps_lock);
	dpi_reset_block_stats();
}

void dpi_clear_all_flows(void)
{
	u32 bkt;

	spin_lock_bh(&dpi_flow_lock);
	for (bkt = 0; bkt < DPI_FLOW_HASH_BUCKETS; bkt++) {
		struct dpi_flow_entry *fe;
		struct hlist_node *tmp;

		hlist_for_each_entry_safe(fe, tmp, &dpi_flow_ht[bkt], hnode) {
			hlist_del(&fe->hnode);
			kfree(fe);
		}
	}
	dpi_flow_count = 0;
	spin_unlock_bh(&dpi_flow_lock);
}

static void dpi_clear_ct_done_by_key(const struct dpi_tuple_key *key)
{
	struct nf_conntrack_tuple tuple;
	struct nf_conntrack_tuple_hash *h;
	struct nf_conn *ct;

	memset(&tuple, 0, sizeof(tuple));
	tuple.dst.protonum = key->proto;
	tuple.dst.dir = IP_CT_DIR_ORIGINAL;
	tuple.src.u.all = key->sport;
	tuple.dst.u.all = key->dport;
	if (key->family == AF_INET) {
		tuple.src.l3num = NFPROTO_IPV4;
		tuple.src.u3.ip = key->ip.v4.src;
		tuple.dst.u3.ip = key->ip.v4.dst;
	} else if (key->family == AF_INET6) {
		tuple.src.l3num = NFPROTO_IPV6;
		tuple.src.u3.in6 = key->ip.v6.src;
		tuple.dst.u3.in6 = key->ip.v6.dst;
	} else {
		return;
	}

	h = nf_conntrack_find_get(&init_net, &nf_ct_zone_dflt, &tuple);
	if (!h)
		return;
	ct = nf_ct_tuplehash_to_ctrack(h);
	if (ct)
		dpi_ct_mark_update(ct, 0, DPI_MARK_DONE);
	nf_ct_put(ct);
}

/* Re-evaluate active classifications after an atomic ruleset commit. */
void dpi_rebind_flows_ruleset(const struct dpi_ruleset *rs)
{
	u32 bkt, i;

	if (!rs)
		return;

	spin_lock_bh(&dpi_flow_lock);
	for (bkt = 0; bkt < DPI_FLOW_HASH_BUCKETS; bkt++) {
		struct dpi_flow_entry *fe;

		hlist_for_each_entry(fe, &dpi_flow_ht[bkt], hnode) {
			bool was_blocked = !!(fe->flags & DPI_FFLAG_BLOCKED);
			bool now_blocked = false;
			u8 matched_cos = DPI_COS_AUDIT;

			if (fe->flags & DPI_FFLAG_BT) {
				fe->audit_grp = DPI_AUDIT_GRP_BT;
				now_blocked = !!(rs->block_grp_mask & BIT(DPI_AUDIT_GRP_BT));
				matched_cos = READ_ONCE(dpi_cfg.bt_cos);
			} else if (fe->source == DPI_SRC_ELEPHANT) {
				fe->audit_grp = DPI_AUDIT_GRP_ELEPHANT;
				now_blocked = !!(rs->block_grp_mask & BIT(DPI_AUDIT_GRP_ELEPHANT));
				matched_cos = READ_ONCE(dpi_cfg.elephant_cos);
			} else if (fe->flags & DPI_FFLAG_MANUAL) {
				now_blocked = (fe->audit_grp > 0 && fe->audit_grp <= DPI_AUDIT_GRP_MAX &&
					       (rs->block_grp_mask & BIT(fe->audit_grp)));
				matched_cos = fe->cos;
			} else if (fe->source == DPI_SRC_PPS_GUARD) {
				now_blocked = (rs->block_grp_mask & BIT(DPI_AUDIT_GRP_PPS)) != 0;
				matched_cos = fe->cos;
			} else if (fe->host[0]) {
				const struct dpi_dom_rule *dr;

				dr = dpi_lookup_domain_suffix(rs, fe->host, strlen(fe->host));
				if (dr) {
					fe->audit_grp = dr->audit_grp;
					fe->app_slot = dr->app_slot;
					matched_cos = dr->cos;
					now_blocked = (dr->blocked != 0) ||
						(dr->audit_grp > 0 && dr->audit_grp <= DPI_AUDIT_GRP_MAX &&
						 (rs->block_grp_mask & BIT(dr->audit_grp)));
				} else if (fe->audit_grp > 0 && fe->audit_grp < DPI_AUDIT_GRP_BT) {
					fe->audit_grp = DPI_AUDIT_GRP_OTHER;
					fe->app_slot = 0;
				}
			} else if (rs->n_sigs > 0) {
				u16 sp = ntohs(fe->key.sport);
				u16 dp = ntohs(fe->key.dport);
				bool matched = false;

				for (i = 0; i < rs->n_sigs; i++) {
					const struct dpi_sig_rule *sr = &rs->sigs[i];

					if (sr->n_bytes || sr->lit_len || sr->min_len || sr->max_len)
						continue;
					if (sr->proto && sr->proto != fe->key.proto)
						continue;
					if (!sr->port_min && !sr->port_max)
						continue;
					if ((dp >= sr->port_min && dp <= sr->port_max) ||
					    (sp >= sr->port_min && sp <= sr->port_max)) {
						fe->audit_grp = sr->audit_grp;
						fe->app_slot = sr->app_slot;
						matched_cos = sr->cos;
						now_blocked = (sr->blocked != 0) ||
							(sr->audit_grp > 0 && sr->audit_grp <= DPI_AUDIT_GRP_MAX &&
							 (rs->block_grp_mask & BIT(sr->audit_grp)));
						matched = true;
						break;
					}
				}
				if (!matched && fe->source == DPI_SRC_PORT_SIG &&
				    fe->audit_grp > 0 && fe->audit_grp < DPI_AUDIT_GRP_BT) {
					fe->audit_grp = DPI_AUDIT_GRP_OTHER;
					fe->app_slot = 0;
				}
			}

			if (now_blocked) {
				fe->flags |= DPI_FFLAG_BLOCKED;
				fe->flags &= ~DPI_FFLAG_DONE;
				fe->cos = DPI_COS_BLOCK;
				if (!was_blocked)
					dpi_clear_ct_done_by_key(&fe->key);
			} else if (was_blocked) {
				fe->flags &= ~DPI_FFLAG_BLOCKED;
				fe->cos = (matched_cos <= 7) ? matched_cos : DPI_COS_AUDIT;
			}
		}
	}
	spin_unlock_bh(&dpi_flow_lock);
}

u32 dpi_tuple_hash(const struct dpi_tuple_key *key)
{
	return jhash(key, sizeof(*key), 0x9617c002U);
}

struct dpi_flow_entry *dpi_flow_lookup_locked(const struct dpi_tuple_key *key, u32 hash)
{
	struct dpi_flow_entry *fe;
	u32 bkt = hash & (DPI_FLOW_HASH_BUCKETS - 1);

	hlist_for_each_entry(fe, &dpi_flow_ht[bkt], hnode) {
		if (fe->hash == hash && memcmp(&fe->key, key, sizeof(*key)) == 0)
			return fe;
	}
	return NULL;
}

static void dpi_flow_evict_one_locked(u32 start_bkt)
{
	u32 i;
	struct dpi_flow_entry *oldest = NULL;

	for (i = 0; i < 16; i++) {
		u32 bkt = (start_bkt + i) & (DPI_FLOW_HASH_BUCKETS - 1);
		struct dpi_flow_entry *fe;

		hlist_for_each_entry(fe, &dpi_flow_ht[bkt], hnode) {
			if (fe->flags & DPI_FFLAG_BLOCKED)
				continue;
			if (!oldest || time_before(fe->last_jiffies, oldest->last_jiffies))
				oldest = fe;
		}
	}
	if (oldest) {
		hlist_del(&oldest->hnode);
		kfree(oldest);
		if (dpi_flow_count > 0)
			dpi_flow_count--;
	}
}

struct dpi_flow_entry *dpi_flow_upsert_locked(const struct dpi_tuple_key *key, u32 hash)
{
	struct dpi_flow_entry *fe = dpi_flow_lookup_locked(key, hash);
	u32 bkt = hash & (DPI_FLOW_HASH_BUCKETS - 1);

	if (fe)
		return fe;

	if (dpi_flow_count >= DPI_MAX_FLOWS)
		dpi_flow_evict_one_locked(bkt);

	fe = kzalloc(sizeof(*fe), GFP_ATOMIC);
	if (!fe)
		return NULL;
	fe->key = *key;
	fe->hash = hash;
	fe->last_jiffies = jiffies;
	fe->pps_window_start = jiffies;
	hlist_add_head(&fe->hnode, &dpi_flow_ht[bkt]);
	dpi_flow_count++;
	return fe;
}

void dpi_ct_mark_update(struct nf_conn *ct, u32 set_bits, u32 clear_bits)
{
#ifdef CONFIG_NF_CONNTRACK_MARK
	u32 old, want;

	set_bits &= DPI_MARK_MASK;
	clear_bits &= DPI_MARK_MASK;
	old = READ_ONCE(ct->mark);
	do {
		want = (old & ~clear_bits) | set_bits;
		if (want == old)
			break;
	} while (!try_cmpxchg(&ct->mark, &old, want));
#endif
}

static bool dpi_extract_l4_payload(struct sk_buff *skb, u8 *proto_out,
				   u16 *sport_out, u16 *dport_out,
				   u8 *dst_buf, size_t *pay_len_out)
{
	unsigned int l4_off = 0, pay_off = 0;
	u8 proto = 0;
	__be16 frag_off = 0;

	*pay_len_out = 0;

	if (skb->protocol == htons(ETH_P_IP)) {
		struct iphdr _iph, *iph;

		iph = skb_header_pointer(skb, skb_network_offset(skb),
					 sizeof(_iph), &_iph);
		if (!iph || iph->ihl < 5)
			return false;
		if (iph->frag_off & htons(IP_OFFSET))
			return false;
		proto = iph->protocol;
		l4_off = skb_network_offset(skb) + iph->ihl * 4;
	} else if (skb->protocol == htons(ETH_P_IPV6)) {
		struct ipv6hdr _ip6h, *ip6h;
		int off;

		ip6h = skb_header_pointer(skb, skb_network_offset(skb),
					  sizeof(_ip6h), &_ip6h);
		if (!ip6h)
			return false;
		proto = ip6h->nexthdr;
		off = ipv6_skip_exthdr(skb, skb_network_offset(skb) + sizeof(*ip6h),
				       &proto, &frag_off);
		if (off < 0 || (frag_off & htons(0xfff8)))
			return false;
		l4_off = (unsigned int)off;
	} else {
		return false;
	}

	if (proto == IPPROTO_TCP) {
		struct tcphdr _th, *th;
		unsigned int hdr_len;

		th = skb_header_pointer(skb, l4_off, sizeof(_th), &_th);
		if (!th)
			return false;
		hdr_len = th->doff * 4;
		if (hdr_len < sizeof(*th))
			return false;
		*sport_out = ntohs(th->source);
		*dport_out = ntohs(th->dest);
		pay_off = l4_off + hdr_len;
	} else if (proto == IPPROTO_UDP) {
		struct udphdr _uh, *uh;

		uh = skb_header_pointer(skb, l4_off, sizeof(_uh), &_uh);
		if (!uh)
			return false;
		*sport_out = ntohs(uh->source);
		*dport_out = ntohs(uh->dest);
		pay_off = l4_off + sizeof(*uh);
	} else {
		return false;
	}

	*proto_out = proto;
	if (pay_off < skb->len) {
		size_t avail = min_t(size_t, skb->len - pay_off, DPI_PAYLOAD_CAP);
		const u8 *ptr = skb_header_pointer(skb, pay_off, avail, dst_buf);

		if (ptr) {
			if (ptr != dst_buf)
				memcpy(dst_buf, ptr, avail);
			*pay_len_out = avail;
		}
	}
	return true;
}

static bool dpi_extract_lan_mac(const struct sk_buff *skb,
				const struct net_device *indev,
				u8 mac_out[ETH_ALEN])
{
	const struct ethhdr *eh;

	if (!skb || !indev || !skb_mac_header_was_set(skb))
		return false;
	/* Only trust source MAC when packet entered from a LAN/bridge interface. */
	if (strncmp(indev->name, "pon", 3) == 0 ||
	    strncmp(indev->name, "pppoe", 5) == 0 ||
	    strncmp(indev->name, "wan", 3) == 0)
		return false;
	eh = eth_hdr(skb);
	if (!eh || !is_valid_ether_addr(eh->h_source))
		return false;
	ether_addr_copy(mac_out, eh->h_source);
	return true;
}

static u64 dpi_ct_total_bytes(struct nf_conn *ct, u64 fallback)
{
	struct nf_conn_acct *acct = nf_conn_acct_find(ct);

	if (!acct)
		return fallback;
	return (u64)atomic64_read(&acct->counter[IP_CT_DIR_ORIGINAL].bytes) +
	       (u64)atomic64_read(&acct->counter[IP_CT_DIR_REPLY].bytes);
}

static u32 dpi_ct_total_pkts(struct nf_conn *ct, u32 fallback)
{
	struct nf_conn_acct *acct = nf_conn_acct_find(ct);

	if (!acct)
		return fallback;
	return (u32)(atomic64_read(&acct->counter[IP_CT_DIR_ORIGINAL].packets) +
		     atomic64_read(&acct->counter[IP_CT_DIR_REPLY].packets));
}

static bool dpi_dns_should_emit(const struct dpi_tuple_key *key, const char *qname)
{
	u32 h;
	unsigned long now = jiffies;
	struct dpi_dns_dedup *slot;
	bool emit = true;

	h = jhash(qname, (u32)strlen(qname),
		  key->family == AF_INET ? (__force u32)key->ip.v4.src :
					   jhash(&key->ip.v6.src, 16, 0x53));
	spin_lock_bh(&dpi_audit_lock);
	slot = &dpi_dns_cache[h & (DPI_DNS_DEDUP_SLOTS - 1U)];
	if (slot->hash == h &&
	    time_before(now, slot->last_jiffies + msecs_to_jiffies(DPI_DNS_DEDUP_SEC * 1000U))) {
		emit = false;
	} else {
		slot->hash = h;
		slot->last_jiffies = now;
	}
	spin_unlock_bh(&dpi_audit_lock);
	return emit;
}

/* Optional lightweight LOCAL_IN hook for LAN -> router dnsmasq UDP/53 auditing. */
static unsigned int dpi_dns_local_in_hook(void *priv, struct sk_buff *skb,
					  const struct nf_hook_state *state)
{
	u8 proto = 0;
	u16 sport = 0, dport = 0;
	size_t pay_len = 0, qlen;
	u8 *scratch;
	char qname[DPI_HOST_LEN];
	struct dpi_tuple_key key;
	u8 mac[ETH_ALEN];
	if (!READ_ONCE(dpi_cfg.audit_enabled) || !READ_ONCE(dpi_cfg.audit_dns))
		return NF_ACCEPT;
	if (!dpi_extract_lan_mac(skb, state->in, mac))
		return NF_ACCEPT;

	scratch = this_cpu_ptr(dpi_scratch_buf);
	if (!dpi_extract_l4_payload(skb, &proto, &sport, &dport, scratch, &pay_len) ||
	    proto != IPPROTO_UDP || dport != 53 || pay_len < 17)
		return NF_ACCEPT;

	qlen = dpi_extract_dns_qname(scratch, pay_len, qname, sizeof(qname));
	if (qlen == 0)
		return NF_ACCEPT;

	memset(&key, 0, sizeof(key));
	key.proto = IPPROTO_UDP;
	key.sport = htons(sport);
	key.dport = htons(dport);
	if (skb->protocol == htons(ETH_P_IP)) {
		const struct iphdr *iph = ip_hdr(skb);

		key.family = AF_INET;
		key.ip.v4.src = iph->saddr;
		key.ip.v4.dst = iph->daddr;
	} else if (skb->protocol == htons(ETH_P_IPV6)) {
		const struct ipv6hdr *ip6h = ipv6_hdr(skb);

		key.family = AF_INET6;
		key.ip.v6.src = ip6h->saddr;
		key.ip.v6.dst = ip6h->daddr;
	} else {
		return NF_ACCEPT;
	}

	if (!dpi_dns_should_emit(&key, qname))
		return NF_ACCEPT;

	dpi_audit_emit(&key, mac, true, 7, DPI_SRC_AUDIT_DNS, 0, 0, qname, skb->len);
	return NF_ACCEPT;
}

static unsigned int dpi_forward_hook(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	const struct nf_conntrack_tuple *ot;
	u32 mark = 0, khash, total_pkts, ct_pkts, eleph_bytes, pps_lim;
	u64 total_bytes, ct_bytes;
	u8 proto = 0;
	u16 sport = 0, dport = 0, max_pkts, eleph_max_pkts;
	size_t pay_len = 0;
	struct dpi_tuple_key key;
	struct dpi_match_result res;
	const struct dpi_ruleset *rs;
	u8 *scratch, *quic_buf;
	u8 pkt_mac[ETH_ALEN];
	bool pkt_has_mac = false;
	bool qos_enabled = READ_ONCE(dpi_cfg.enabled);
	bool audit_enabled = READ_ONCE(dpi_cfg.audit_enabled);
	bool is_exempt = false;
	bool finalize_done = false;
	bool emit_audit = false;
	u8 emit_mac[ETH_ALEN];
	bool emit_has_mac = false;
	char emit_host[DPI_HOST_LEN];
	u8 out_cos = 0;
	bool out_cos_valid = false;
	bool out_blocked = false;
	u8 out_src = DPI_SRC_NONE;
	u8 out_grp = 0;
	u16 out_app = 0;
	bool out_bt = false;
	u32 block_grp_mask = 0;
	bool has_blocks = false;

	if (!qos_enabled && !audit_enabled)
		return NF_ACCEPT;

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || ctinfo == IP_CT_UNTRACKED)
		return NF_ACCEPT;

	ot = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	if (ot->dst.protonum != IPPROTO_TCP && ot->dst.protonum != IPPROTO_UDP)
		return NF_ACCEPT;

	if (qos_enabled)
		skb->priority = 8 | READ_ONCE(dpi_cfg.default_cos);

#ifdef CONFIG_NF_CONNTRACK_MARK
	mark = READ_ONCE(ct->mark);
#endif
	/* Fast path: manual override or already finalized flows -> zero DPI work */
	if (unlikely(mark & DPI_MARK_MANUAL)) {
		if (qos_enabled && (mark & DPI_MARK_COS_VALID))
			skb->priority = 8 | ((mark & DPI_MARK_COS_MASK) >> DPI_MARK_COS_SHIFT);
		if (!(mark & DPI_MARK_DONE))
			dpi_ct_mark_update(ct, DPI_MARK_DONE, 0);
		return NF_ACCEPT;
	}
	if (mark & DPI_MARK_DONE) {
		if (qos_enabled && (mark & DPI_MARK_COS_VALID))
			skb->priority = 8 | ((mark & DPI_MARK_COS_MASK) >> DPI_MARK_COS_SHIFT);
		return NF_ACCEPT;
	}

	max_pkts = READ_ONCE(dpi_cfg.dpi_max_pkts);
	if (!max_pkts) {
		if (qos_enabled)
			dpi_ct_mark_update(ct, DPI_MARK_DONE, 0);
		return NF_ACCEPT;
	}
	eleph_bytes = qos_enabled ? READ_ONCE(dpi_cfg.elephant_bytes) : 0;
	eleph_max_pkts = READ_ONCE(dpi_cfg.elephant_max_pkts);
	pps_lim = qos_enabled ? READ_ONCE(dpi_cfg.pps_guard_pps) : 0;
	ct_pkts = dpi_ct_total_pkts(ct, 0);
	ct_bytes = dpi_ct_total_bytes(ct, 0);

	/* Canonical 5-tuple from conntrack ORIGINAL direction */
	memset(&key, 0, sizeof(key));
	key.proto = ot->dst.protonum;
	key.sport = ot->src.u.all;
	key.dport = ot->dst.u.all;
	if (ot->src.l3num == NFPROTO_IPV4) {
		key.family = AF_INET;
		key.ip.v4.src = ot->src.u3.ip;
		key.ip.v4.dst = ot->dst.u3.ip;
	} else if (ot->src.l3num == NFPROTO_IPV6) {
		key.family = AF_INET6;
		key.ip.v6.src = ot->src.u3.in6;
		key.ip.v6.dst = ot->dst.u3.in6;
	} else {
		return NF_ACCEPT;
	}

	memset(&res, 0, sizeof(res));
	khash = dpi_tuple_hash(&key);

	rcu_read_lock();
	rs = rcu_dereference(dpi_active_rs);
	block_grp_mask = rs ? rs->block_grp_mask : 0;
	has_blocks = rs && (rs->n_blocked_doms || rs->n_blocked_sigs || block_grp_mask);
	is_exempt = (mark & DPI_MARK_EXEMPT) || dpi_is_exempt_rcu(rs, &key);

	/* Fast-drop path for already-blocked flows (bypasses payload inspection and max_pkts cutoff) */
	if (unlikely(has_blocks)) {
		bool already_blocked = false;
		u16 b_app = 0;
		u8 b_grp = 0;

		spin_lock_bh(&dpi_flow_lock);
		{
			struct dpi_flow_entry *bfe = dpi_flow_lookup_locked(&key, khash);

			if (bfe && (bfe->flags & DPI_FFLAG_BLOCKED)) {
				bfe->pkts++;
				bfe->bytes += skb->len;
				bfe->last_jiffies = jiffies;
				b_app = bfe->app_slot;
				b_grp = bfe->audit_grp;
				already_blocked = true;
			}
		}
		spin_unlock_bh(&dpi_flow_lock);
		if (already_blocked) {
			rcu_read_unlock();
			dpi_record_block(b_app, b_grp, skb->len, false);
			return NF_DROP;
		}
	}

	if (eleph_bytes == 0 && (block_grp_mask & BIT(DPI_AUDIT_GRP_ELEPHANT)))
		eleph_bytes = 2U * 1024U * 1024U;

	/*
	 * Fast-path past the initial L7 handshake window:
	 *  - Never re-extract or re-inspect payload bytes after dpi_max_pkts.
	 *  - While waiting for elephant_bytes on raw/unidentified bulk flows,
	 *    avoid taking dpi_flow_lock on every intermediate packet.
	 */
	if (ct_pkts > max_pkts) {
		rcu_read_unlock();
		if (!is_exempt && eleph_bytes > 0 &&
		    ct_pkts < eleph_max_pkts && ct_bytes < eleph_bytes &&
		    ct_bytes >= (u64)ct_pkts * 512ULL)
			return NF_ACCEPT;
	} else {
		bool want_bt = (qos_enabled && READ_ONCE(dpi_cfg.anti_bt)) ||
			       !!(block_grp_mask & BIT(DPI_AUDIT_GRP_BT));
		bool want_quic = READ_ONCE(dpi_cfg.audit_quic) || has_blocks;

		atomic64_inc(&dpi_st.pkts_inspected);
		scratch = this_cpu_ptr(dpi_scratch_buf);
		quic_buf = this_cpu_ptr(dpi_quic_buf);

		if (dpi_extract_l4_payload(skb, &proto, &sport, &dport, scratch, &pay_len) &&
		    pay_len > 0) {
			if (audit_enabled && READ_ONCE(dpi_cfg.audit_dns) &&
			    CTINFO2DIR(ctinfo) == IP_CT_DIR_ORIGINAL &&
			    proto == IPPROTO_UDP && dport == 53) {
				char qname[DPI_HOST_LEN];

				pkt_has_mac = dpi_extract_lan_mac(skb, state->in, pkt_mac);
				if (pkt_has_mac &&
				    dpi_extract_dns_qname(scratch, pay_len, qname, sizeof(qname)) > 0 &&
				    dpi_dns_should_emit(&key, qname)) {
					dpi_audit_emit(&key, pkt_mac, true, 7,
						       DPI_SRC_AUDIT_DNS, 0, 0, qname, skb->len);
				}
			}
			dpi_inspect_payload(rs, proto, sport, dport, scratch, pay_len,
					    quic_buf, DPI_PAYLOAD_CAP,
					    want_bt, READ_ONCE(dpi_cfg.bt_cos),
					    want_quic, &res);
		}
		rcu_read_unlock();
	}

	if (!pkt_has_mac && CTINFO2DIR(ctinfo) == IP_CT_DIR_ORIGINAL)
		pkt_has_mac = dpi_extract_lan_mac(skb, state->in, pkt_mac);
	emit_host[0] = '\0';

	/* Update flow cache + compute PPS + decide classification/audit/offload release */
	spin_lock_bh(&dpi_flow_lock);
	{
		struct dpi_flow_entry *fe = dpi_flow_upsert_locked(&key, khash);
		unsigned long now = jiffies;
		u32 cur_pps = 0;

		if (fe) {
			fe->pkts++;
			fe->bytes += skb->len;
			fe->last_jiffies = now;
			if (pkt_has_mac && !fe->has_mac) {
				ether_addr_copy(fe->lan_mac, pkt_mac);
				fe->has_mac = true;
			}
			if (is_exempt)
				fe->flags |= DPI_FFLAG_EXEMPT;

			/* 1-second rolling PPS window */
			if (time_after(now, fe->pps_window_start + HZ)) {
				if (fe->pps_window_pkts > fe->peak_pps)
					fe->peak_pps = fe->pps_window_pkts;
				fe->pps_window_start = now;
				fe->pps_window_pkts = 1;
			} else {
				fe->pps_window_pkts++;
				if (fe->pps_window_pkts > fe->peak_pps)
					fe->peak_pps = fe->pps_window_pkts;
			}
			cur_pps = fe->peak_pps;

			if (res.host[0] && !fe->host[0])
				strscpy(fe->host, res.host, sizeof(fe->host));

			total_pkts = dpi_ct_total_pkts(ct, fe->pkts);
			total_bytes = dpi_ct_total_bytes(ct, fe->bytes);

			if (res.matched) {
				out_src = res.source;
				out_grp = res.audit_grp;
				out_app = res.app_slot;
				out_bt = res.is_bt;
				out_blocked = res.blocked ||
					(out_grp > 0 && out_grp <= DPI_AUDIT_GRP_MAX &&
					 !!(block_grp_mask & BIT(out_grp)));

				if (out_blocked) {
					out_cos = DPI_COS_BLOCK;
					out_cos_valid = false;
					finalize_done = false;
				} else {
					out_cos = (res.cos <= 7) ? res.cos : DPI_COS_AUDIT;
					out_cos_valid = qos_enabled && (res.cos <= 7);
					finalize_done = true;

					if (out_cos_valid && !is_exempt && pps_lim > 0 &&
					    key.proto == IPPROTO_UDP && out_cos >= 6 &&
					    cur_pps > pps_lim) {
						out_cos = READ_ONCE(dpi_cfg.pps_guard_cos);
						out_src = DPI_SRC_PPS_GUARD;
						out_grp = DPI_AUDIT_GRP_PPS;
						atomic64_inc(&dpi_st.pps_guard_hits);
					}
				}

				fe->cos = out_cos;
				fe->source = out_src;
				fe->audit_grp = out_grp;
				fe->app_slot = out_app;
				if (out_blocked) {
					fe->flags |= DPI_FFLAG_BLOCKED;
					fe->flags &= ~DPI_FFLAG_DONE;
				} else {
					fe->flags |= DPI_FFLAG_DONE;
				}
				if (out_cos_valid)
					fe->flags |= DPI_FFLAG_COS_VALID;
				if (out_bt)
					fe->flags |= DPI_FFLAG_BT;
			} else if (res.host[0]) {
				/*
				 * Unmatched normal website/CDN with valid TLS/QUIC/HTTP host:
				 * capture behavior audit event immediately and release to HW offload
				 * instead of holding normal web/streaming flows on CPU for 2 MB.
				 */
				out_src = (res.host_source == DPI_SRC_QUIC_SNI ||
					   res.host_source == DPI_SRC_HTTP_HOST) ?
					  res.host_source : DPI_SRC_AUDIT_SNI;
				out_cos = DPI_COS_AUDIT;
				out_grp = DPI_AUDIT_GRP_OTHER;
				finalize_done = true;
				fe->cos = DPI_COS_AUDIT;
				fe->source = out_src;
				fe->audit_grp = out_grp;
				fe->flags |= DPI_FFLAG_DONE;
			} else if (!is_exempt && eleph_bytes > 0 &&
				   total_bytes >= eleph_bytes) {
				out_src = DPI_SRC_ELEPHANT;
				out_grp = DPI_AUDIT_GRP_ELEPHANT;
				out_blocked = !!(block_grp_mask & BIT(DPI_AUDIT_GRP_ELEPHANT));
				if (out_blocked) {
					out_cos = DPI_COS_BLOCK;
					out_cos_valid = false;
					finalize_done = false;
					fe->cos = DPI_COS_BLOCK;
					fe->source = out_src;
					fe->audit_grp = out_grp;
					fe->flags |= DPI_FFLAG_BLOCKED;
					fe->flags &= ~DPI_FFLAG_DONE;
				} else {
					out_cos = READ_ONCE(dpi_cfg.elephant_cos);
					out_cos_valid = true;
					finalize_done = true;
					fe->cos = out_cos;
					fe->source = out_src;
					fe->audit_grp = out_grp;
					fe->flags |= DPI_FFLAG_DONE | DPI_FFLAG_COS_VALID;
				}
				atomic64_inc(&dpi_st.elephant_hits);
			} else if (total_pkts >= max_pkts) {
				bool hold_for_elephant = (!is_exempt && eleph_bytes > 0 &&
							  total_pkts < eleph_max_pkts &&
							  total_bytes >= (u64)total_pkts * 512ULL);

				if (!hold_for_elephant && !(fe->flags & DPI_FFLAG_BLOCKED)) {
					finalize_done = true;
					fe->flags |= DPI_FFLAG_DONE;
				}
			}

			if (audit_enabled && !fe->audit_logged &&
			    (res.matched || fe->host[0] || out_blocked ||
			     out_src == DPI_SRC_ELEPHANT || out_src == DPI_SRC_PPS_GUARD)) {
				fe->audit_logged = true;
				emit_audit = true;
				emit_has_mac = fe->has_mac;
				if (fe->has_mac)
					ether_addr_copy(emit_mac, fe->lan_mac);
				strscpy(emit_host, fe->host, sizeof(emit_host));
			}
		} else {
			total_pkts = dpi_ct_total_pkts(ct, 0);
			total_bytes = dpi_ct_total_bytes(ct, skb->len);
			if (res.matched) {
				out_src = res.source;
				out_grp = res.audit_grp;
				out_app = res.app_slot;
				out_bt = res.is_bt;
				out_blocked = res.blocked ||
					(out_grp > 0 && out_grp <= DPI_AUDIT_GRP_MAX &&
					 !!(block_grp_mask & BIT(out_grp)));
				if (out_blocked) {
					out_cos = DPI_COS_BLOCK;
					out_cos_valid = false;
					finalize_done = false;
				} else {
					out_cos = (res.cos <= 7) ? res.cos : DPI_COS_AUDIT;
					out_cos_valid = qos_enabled && (res.cos <= 7);
					finalize_done = true;
				}
			} else if (res.host[0]) {
				finalize_done = true;
			} else if (!is_exempt && eleph_bytes > 0 &&
				   total_bytes >= eleph_bytes) {
				out_src = DPI_SRC_ELEPHANT;
				out_grp = DPI_AUDIT_GRP_ELEPHANT;
				out_blocked = !!(block_grp_mask & BIT(DPI_AUDIT_GRP_ELEPHANT));
				if (out_blocked) {
					out_cos = DPI_COS_BLOCK;
					out_cos_valid = false;
					finalize_done = false;
				} else {
					out_cos = READ_ONCE(dpi_cfg.elephant_cos);
					out_cos_valid = true;
					finalize_done = true;
				}
				atomic64_inc(&dpi_st.elephant_hits);
			} else if (total_pkts >= max_pkts) {
				finalize_done = true;
			}
		}
	}
	spin_unlock_bh(&dpi_flow_lock);

	if (res.matched) {
		atomic64_inc(&dpi_st.flows_classified);
		switch (res.source) {
		case DPI_SRC_TLS_SNI:	atomic64_inc(&dpi_st.sni_hits); break;
		case DPI_SRC_QUIC_SNI:	atomic64_inc(&dpi_st.quic_hits); break;
		case DPI_SRC_HTTP_HOST:	atomic64_inc(&dpi_st.http_hits); break;
		case DPI_SRC_OAF_BYTES:	atomic64_inc(&dpi_st.oaf_hits); break;
		case DPI_SRC_BT_DPI:	atomic64_inc(&dpi_st.bt_hits); break;
		case DPI_SRC_PORT_SIG:	atomic64_inc(&dpi_st.port_hits); break;
		default: break;
		}
		if (out_app)
			dpi_record_app_hit(out_app, total_bytes);
	} else if (res.host_source == DPI_SRC_QUIC_SNI) {
		atomic64_inc(&dpi_st.quic_hits);
	}

	if (emit_audit)
		dpi_audit_emit(&key, emit_mac, emit_has_mac, out_cos, out_src,
			       out_grp, out_app, emit_host, total_bytes);

	if (out_blocked) {
		dpi_record_block(out_app, out_grp, skb->len, true);
		if (mark & DPI_MARK_DONE)
			dpi_ct_mark_update(ct, 0, DPI_MARK_DONE);
		return NF_DROP;
	}

	if (finalize_done && qos_enabled && !out_cos_valid) {
		out_cos = READ_ONCE(dpi_cfg.default_cos);
		out_cos_valid = true;
	}

	if (finalize_done || out_cos_valid || is_exempt) {
		u32 set_bits = 0, clear_bits = 0;

		if (finalize_done)
			set_bits |= DPI_MARK_DONE;
		if (qos_enabled && out_bt)
			set_bits |= DPI_MARK_BT;
		if (qos_enabled && is_exempt)
			set_bits |= DPI_MARK_EXEMPT;
		if (out_cos_valid) {
			set_bits |= DPI_MARK_COS_VALID | ((u32)(out_cos & 0x7) << DPI_MARK_COS_SHIFT);
			clear_bits |= DPI_MARK_COS_MASK;
			skb->priority = 8 | (out_cos & 0x7);
		}
		if (set_bits || clear_bits)
			dpi_ct_mark_update(ct, set_bits, clear_bits);
	}

	return NF_ACCEPT;
}

static const struct nf_hook_ops dpi_nf_hooks[] = {
	{
		.hook = dpi_forward_hook,
		.pf = NFPROTO_INET,
		.hooknum = NF_INET_FORWARD,
		.priority = NF_IP_PRI_MANGLE + 4,
	},
	{
		.hook = dpi_dns_local_in_hook,
		.pf = NFPROTO_INET,
		.hooknum = NF_INET_LOCAL_IN,
		.priority = NF_IP_PRI_MANGLE + 4,
	},
};

static void dpi_gc_fn(struct work_struct *work)
{
	unsigned long cutoff = jiffies - msecs_to_jiffies(DPI_FLOW_IDLE_SEC * 1000);
	u32 bkt;

	spin_lock_bh(&dpi_flow_lock);
	for (bkt = 0; bkt < DPI_FLOW_HASH_BUCKETS; bkt++) {
		struct dpi_flow_entry *fe;
		struct hlist_node *tmp;

		hlist_for_each_entry_safe(fe, tmp, &dpi_flow_ht[bkt], hnode) {
			if (time_before(fe->last_jiffies, cutoff)) {
				hlist_del(&fe->hnode);
				kfree(fe);
				if (dpi_flow_count > 0)
					dpi_flow_count--;
			}
		}
	}
	spin_unlock_bh(&dpi_flow_lock);

	schedule_delayed_work(&dpi_gc_work, msecs_to_jiffies(DPI_GC_INTERVAL_SEC * 1000));
}

static int __init airoha_dpi_init(void)
{
	u32 i;
	int ret;

	for (i = 0; i < DPI_FLOW_HASH_BUCKETS; i++)
		INIT_HLIST_HEAD(&dpi_flow_ht[i]);

	dpi_audit_ring = vzalloc(array_size(dpi_audit_capacity, sizeof(*dpi_audit_ring)));
	if (!dpi_audit_ring)
		return -ENOMEM;

	ret = dpi_proc_init();
	if (ret) {
		vfree(dpi_audit_ring);
		dpi_audit_ring = NULL;
		return ret;
	}

	ret = nf_register_net_hooks(&init_net, dpi_nf_hooks, ARRAY_SIZE(dpi_nf_hooks));
	if (ret) {
		dpi_proc_exit();
		vfree(dpi_audit_ring);
		dpi_audit_ring = NULL;
		return ret;
	}

	INIT_DELAYED_WORK(&dpi_gc_work, dpi_gc_fn);
	schedule_delayed_work(&dpi_gc_work, msecs_to_jiffies(DPI_GC_INTERVAL_SEC * 1000));

	pr_info("airoha-dpi: first-packet L7 DPI, QUIC SNI & software audit engine loaded\n");
	return 0;
}

static void __exit airoha_dpi_exit(void)
{
	struct dpi_ruleset *old;

	cancel_delayed_work_sync(&dpi_gc_work);
	nf_unregister_net_hooks(&init_net, dpi_nf_hooks, ARRAY_SIZE(dpi_nf_hooks));
	dpi_proc_exit();

	mutex_lock(&dpi_rules_lock);
	old = rcu_dereference_protected(dpi_active_rs,
					lockdep_is_held(&dpi_rules_lock));
	rcu_assign_pointer(dpi_active_rs, NULL);
	mutex_unlock(&dpi_rules_lock);

	synchronize_rcu();
	/* Ruleset callbacks execute code in this module. */
	rcu_barrier();
	dpi_ruleset_free(old);
	dpi_clear_all_flows();
	vfree(dpi_audit_ring);
	dpi_audit_ring = NULL;

	pr_info("airoha-dpi: unloaded\n");
}

module_init(airoha_dpi_init);
module_exit(airoha_dpi_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("crysister");
MODULE_DESCRIPTION("AN7581 first-packet L7 DPI, QUIC SNI, OAF signature & software audit engine");
MODULE_VERSION("2.2.0");
