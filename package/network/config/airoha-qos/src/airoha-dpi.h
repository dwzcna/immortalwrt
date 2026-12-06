/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _AN7581_DPI_H
#define _AN7581_DPI_H

#include <linux/types.h>
#include <linux/atomic.h>
#include <linux/list.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/in.h>
#include <linux/in6.h>

struct nf_conn;

/*
 * Upper 8 bits of ct->mark are reserved for airoha-qos-v2 classification,
 * leaving lower 24 bits (0x00ffffff) untouched for OpenClash/mwan3/policy routing.
 */
#define DPI_MARK_MASK		0xff000000U
#define DPI_MARK_DONE		0x80000000U	/* Ready for hardware flow offload */
#define DPI_MARK_BT		0x40000000U	/* BitTorrent / DHT / uTP / Bulk P2P */
#define DPI_MARK_EXEMPT		0x20000000U	/* Allowlisted from bulk demotion */
#define DPI_MARK_MANUAL		0x10000000U	/* Pinned manually via cockpit */
#define DPI_MARK_COS_VALID	0x08000000U	/* CoS nibble [26:24] carries override */
#define DPI_MARK_COS_SHIFT	24U
#define DPI_MARK_COS_MASK	0x07000000U

enum dpi_source_kind {
	DPI_SRC_NONE = 0,
	DPI_SRC_TLS_SNI,
	DPI_SRC_HTTP_HOST,
	DPI_SRC_OAF_BYTES,
	DPI_SRC_BT_DPI,
	DPI_SRC_PORT_SIG,
	DPI_SRC_ELEPHANT,
	DPI_SRC_PPS_GUARD,
	DPI_SRC_MANUAL,
	DPI_SRC_EXEMPT,
	DPI_SRC_NFT_RULE,
	DPI_SRC_QUIC_SNI,
	DPI_SRC_AUDIT_SNI,
	DPI_SRC_AUDIT_DNS,
};

#define DPI_APP_ID_LEN		32
#define DPI_APP_NAME_LEN	48
#define DPI_HOST_LEN		96
#define DPI_DOM_HASH_BITS	10
#define DPI_DOM_HASH_BUCKETS	(1U << DPI_DOM_HASH_BITS)
#define DPI_FLOW_HASH_BITS	8
#define DPI_FLOW_HASH_BUCKETS	(1U << DPI_FLOW_HASH_BITS)
#define DPI_MAX_FLOWS		4096U
#define DPI_MAX_DUMP_FLOWS	512U
#define DPI_MAX_SIG_RULES	512U
#define DPI_MAX_DOM_RULES	4096U
#define DPI_MAX_APPS		1024U
#define DPI_MAX_EXEMPT		64U
#define DPI_MAX_BYTE_CHECKS	8U
#define DPI_MAX_LITERAL_LEN	48U
#define DPI_PAYLOAD_CAP		1500U

/* Reserved software classification groups (1..31; 0 = unassigned) */
#define DPI_AUDIT_GRP_MAX	31U
#define DPI_AUDIT_GRP_BT	25U
#define DPI_AUDIT_GRP_ELEPHANT	26U
#define DPI_AUDIT_GRP_PPS	27U
#define DPI_AUDIT_GRP_MANUAL	28U
#define DPI_AUDIT_GRP_OTHER	31U

#define DPI_COS_AUDIT		255U
#define DPI_COS_BLOCK		254U

static inline int dpi_cos_to_user(u8 cos)
{
	if (cos <= 7)
		return (int)cos;
	if (cos == DPI_COS_BLOCK)
		return -2;
	return -1;
}

#define DPI_AUDIT_RING_DEFAULT	4096U
#define DPI_AUDIT_RING_MAX	16384U
#define DPI_DNS_DEDUP_SLOTS	256U
#define DPI_DNS_DEDUP_SEC	60U

struct dpi_config {
	bool enabled;
	bool anti_bt;
	bool audit_enabled;
	bool audit_quic;
	bool audit_dns;
	u8 bt_cos;
	u8 elephant_cos;
	u8 pps_guard_cos;
	u8 default_cos;
	u16 dpi_max_pkts;
	u16 elephant_max_pkts;
	u32 elephant_bytes;
	u32 pps_guard_pps;
};

struct dpi_stats {
	atomic64_t pkts_inspected;
	atomic64_t flows_classified;
	atomic64_t sni_hits;
	atomic64_t quic_hits;
	atomic64_t http_hits;
	atomic64_t oaf_hits;
	atomic64_t bt_hits;
	atomic64_t port_hits;
	atomic64_t elephant_hits;
	atomic64_t pps_guard_hits;
	atomic64_t manual_overrides;
	atomic64_t audit_events;
	atomic64_t blocked_flows;
	atomic64_t blocked_pkts;
	atomic64_t blocked_bytes;
	atomic64_t blocked_grp_pkts[DPI_AUDIT_GRP_MAX + 1];
	atomic64_t blocked_grp_bytes[DPI_AUDIT_GRP_MAX + 1];
};

struct dpi_app_stat {
	u16 slot;
	u8 cos;
	u8 source;
	u8 audit_grp;
	u8 blocked;
	char app_id[DPI_APP_ID_LEN];
	char app_name[DPI_APP_NAME_LEN];
	atomic64_t hits;
	atomic64_t bytes;
	atomic64_t blocked_pkts;
	atomic64_t blocked_bytes;
};

struct dpi_dom_rule {
	struct hlist_node hnode;
	u32 hash;
	u16 app_slot;
	u8 cos;
	u8 audit_grp;
	u8 blocked;
	u8 dom_len;
	char domain[DPI_HOST_LEN];
};

struct dpi_byte_check {
	u16 offset;
	u8 value;
};

struct dpi_sig_rule {
	u16 app_slot;
	u8 cos;
	u8 audit_grp;
	u8 blocked;
	u8 proto;	/* 0 = any, IPPROTO_TCP, IPPROTO_UDP */
	u16 port_min;
	u16 port_max;
	u16 min_len;
	u16 max_len;
	u8 n_bytes;
	u8 lit_len;
	struct dpi_byte_check bytes[DPI_MAX_BYTE_CHECKS];
	u8 literal[DPI_MAX_LITERAL_LEN];
};

struct dpi_exempt_rule {
	u8 family;	/* AF_INET or AF_INET6 */
	u8 prefix_len;
	union {
		__be32 v4;
		struct in6_addr v6;
	} addr;
};

struct dpi_ruleset {
	struct rcu_head rcu;
	struct hlist_head dom_ht[DPI_DOM_HASH_BUCKETS];
	struct dpi_dom_rule *doms;
	u32 n_doms;
	struct dpi_sig_rule *sigs;
	u32 n_sigs;
	struct dpi_exempt_rule *exempts;
	u32 n_exempts;
	u32 block_grp_mask;
	u32 n_blocked_doms;
	u32 n_blocked_sigs;
};

struct dpi_tuple_key {
	u8 family;	/* AF_INET or AF_INET6 */
	u8 proto;	/* IPPROTO_TCP or IPPROTO_UDP */
	__be16 sport;
	__be16 dport;
	u16 pad;
	union {
		struct {
			__be32 src;
			__be32 dst;
		} v4;
		struct {
			struct in6_addr src;
			struct in6_addr dst;
		} v6;
	} ip;
};

struct dpi_flow_entry {
	struct hlist_node hnode;
	struct dpi_tuple_key key;
	u32 hash;
	u16 app_slot;
	u8 cos;
	u8 source;
	u8 audit_grp;
	u8 flags;	/* bit0=done, bit1=bt, bit2=manual, bit3=exempt, bit4=cos_valid */
	u8 lan_mac[6];
	bool has_mac;
	bool audit_logged;
	u32 pkts;
	u64 bytes;
	unsigned long last_jiffies;
	unsigned long pps_window_start;
	u32 pps_window_pkts;
	u32 peak_pps;
	char host[DPI_HOST_LEN];
};

#define DPI_FFLAG_DONE		BIT(0)
#define DPI_FFLAG_BT		BIT(1)
#define DPI_FFLAG_MANUAL	BIT(2)
#define DPI_FFLAG_EXEMPT	BIT(3)
#define DPI_FFLAG_COS_VALID	BIT(4)
#define DPI_FFLAG_BLOCKED	BIT(5)

struct dpi_match_result {
	bool matched;
	bool is_bt;
	bool blocked;
	u8 cos;
	u8 source;
	u8 host_source;	/* source of extracted host even if no QoS rule matched */
	u8 audit_grp;
	u16 app_slot;
	char host[DPI_HOST_LEN];
};

struct dpi_audit_event {
	u64 seq;
	s64 ts_sec;
	u8 family;
	u8 proto;
	u8 cos;
	u8 source;
	u8 audit_grp;
	u8 has_mac;
	u8 lan_mac[6];
	__be16 sport;
	__be16 dport;
	union {
		struct {
			__be32 src;
			__be32 dst;
		} v4;
		struct {
			struct in6_addr src;
			struct in6_addr dst;
		} v6;
	} ip;
	u64 bytes;
	char app_id[DPI_APP_ID_LEN];
	char app_name[DPI_APP_NAME_LEN];
	char host[DPI_HOST_LEN];
};

/* Shared globals (defined in dpi_main.c) */
extern struct dpi_config dpi_cfg;
extern struct dpi_stats dpi_st;
extern struct dpi_ruleset __rcu *dpi_active_rs;
extern struct mutex dpi_rules_lock;

extern spinlock_t dpi_apps_lock;
extern struct dpi_app_stat dpi_apps[DPI_MAX_APPS];
extern u32 dpi_app_count;

extern spinlock_t dpi_flow_lock;
extern struct hlist_head dpi_flow_ht[DPI_FLOW_HASH_BUCKETS];
extern u32 dpi_flow_count;

extern spinlock_t dpi_audit_lock;
extern u32 dpi_audit_count;
extern u32 dpi_audit_capacity;

/* dpi_main.c helpers */
const char *dpi_source_name(u8 src);
u16 dpi_find_or_add_app(const char *app_id, const char *app_name, u8 cos,
			u8 src, u8 audit_grp);
void dpi_record_app_hit(u16 app_slot, u64 bytes);
void dpi_record_block(u16 app_slot, u8 audit_grp, u64 bytes, bool new_flow);
void dpi_reset_block_stats(void);
void dpi_reset_stats_all(void);
void dpi_clear_all_flows(void);
void dpi_rebind_flows_ruleset(const struct dpi_ruleset *rs);
void dpi_clear_audit_ring(void);
void dpi_copy_audit_events(struct dpi_audit_event *items, u32 count);
int dpi_resize_audit_ring(u32 capacity);
void dpi_audit_emit(const struct dpi_tuple_key *key, const u8 *lan_mac,
		    bool has_mac, u8 cos, u8 source, u8 audit_grp,
		    u16 app_slot, const char *host, u64 bytes);
struct dpi_flow_entry *dpi_flow_lookup_locked(const struct dpi_tuple_key *key, u32 hash);
struct dpi_flow_entry *dpi_flow_upsert_locked(const struct dpi_tuple_key *key, u32 hash);
u32 dpi_tuple_hash(const struct dpi_tuple_key *key);
void dpi_ct_mark_update(struct nf_conn *ct, u32 set_bits, u32 clear_bits);

/* dpi_parse.c helpers */
u32 dpi_domain_hash(const char *s, size_t len);
const struct dpi_dom_rule *dpi_lookup_domain_suffix(const struct dpi_ruleset *rs,
						    const char *host, size_t len);
bool dpi_is_exempt_rcu(const struct dpi_ruleset *rs, const struct dpi_tuple_key *key);
size_t dpi_extract_dns_qname(const u8 *data, size_t len, char *out, size_t out_cap);
void dpi_inspect_payload(const struct dpi_ruleset *rs,
			 u8 proto, u16 sport, u16 dport,
			 const u8 *payload, size_t len,
			 u8 *quic_work_buf, size_t quic_work_cap,
			 bool anti_bt, u8 bt_cos, bool allow_quic,
			 struct dpi_match_result *res);

/* dpi_proc.c helpers */
int dpi_proc_init(void);
void dpi_proc_exit(void);
void dpi_ruleset_free(struct dpi_ruleset *rs);

#endif /* _AN7581_DPI_H */
