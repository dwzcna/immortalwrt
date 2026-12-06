// SPDX-License-Identifier: GPL-2.0-or-later
// Compile and validate the complete configuration before changing live state.
import { cursor } from 'uci';
import { writefile, readfile } from 'fs';

const config = cursor();
const global = config.get_all('airoha_qos', 'global') || {};
const output = ARGV[0];
let domains = [], signatures = [], port_rules = [], nft = [];
const seen_domains = {}, seen_ports = {}, app_ids = {};
let preferred_port_rules = 0;
const max_domains = 4096, max_signatures = 512, max_apps = 1024, max_rule_bytes = 262144;

function integer(value, minimum, maximum, name) {
	let text = '' + value;
	if (!match(text, /^\d+$/) || +text < minimum || +text > maximum)
		die(`Invalid ${name}\n`);
	return +text;
}

function queue(value) {
	return integer(value, 0, 7, 'queue');
}

function token(value, name) {
	if (!match('' + value, /^[A-Za-z0-9_.-]{1,31}$/))
		die(`Invalid ${name}\n`);
	return value;
}

function domain(value) {
	value = lc('' + value);
	if (length(value) < 3 || length(value) > 95 ||
	    !match(value, /^[a-z0-9][a-z0-9.-]*[a-z0-9]$/) || index(value, '..') >= 0)
		die('Invalid domain\n');
	return value;
}

function port_range(value) {
	let parts = split('' + value, /[-:]/);
	if (length(parts) > 2)
		die('Invalid port range\n');
	let first = integer(parts[0], 1, 65535, 'port');
	let last = length(parts) == 2 ? integer(parts[1], first, 65535, 'port') : first;
	return [ first, last ];
}

function domain_rule(id, name, host, cos, blocked, group) {
	return `${blocked ? 'bdom' : 'dom ' + cos} ${id} ${name} ${host} ${group}`;
}

function add_domain(id, name, value, cos, blocked, group) {
	const host = domain(value);
	seen_domains[host] = true;
	app_ids[id] = true;
	push(domains, domain_rule(id, name, host, cos, blocked, group));
}

function signature_rule(id, name, proto, low, high, bytes, literal, cos, blocked, group) {
	return `${blocked ? 'bsig' : 'sig ' + cos} ${id} ${name} ${proto} ${low} ${high} 0 65535 ${bytes} ${literal} ${group}`;
}

function add_port(id, name, value, proto, cos, override, group) {
	const [ low, high ] = port_range(value);
	const key = `${proto}:${low}:${high}`;
	// Identical port checks already use the first matching legacy entry.
	if (seen_ports[key])
		return;
	seen_ports[key] = true;
	app_ids[id] = true;
	push(port_rules, signature_rule(id, name, proto, low, high, '-', '-', cos, override?.block == '1', group));
	// Keep existing port precedence for user overrides.
	if (override)
		preferred_port_rules = length(port_rules);
}

function validate_feature_signature(sig) {
	const proto = integer(sig.proto, 6, 17, 'signature protocol');
	const low = integer(sig.low, 0, 65535, 'signature port');
	const high = integer(sig.high, low, 65535, 'signature port');
	if ((proto != 6 && proto != 17) || !match(sig.bytes, /^(-|[a-f0-9]{1,3}:[a-f0-9]{2}(,[a-f0-9]{1,3}:[a-f0-9]{2}){0,7})$/) ||
	    !match(sig.literal, /^(-|([a-f0-9]{2}){1,48})$/) || (!high && sig.bytes == '-' && sig.literal == '-'))
		die('Invalid feature signature\n');
	return [ proto, low, high ];
}

const default_cos = queue(global.default_cos ?? 2);
const shaping = ARGV[1] != 'audit';
const upload = shaping ? integer(global.upload_kbps ?? 100000, 64, 10000000, 'upload rate') : 0;
const audit = global.audit == '1';
const inspect = audit || (shaping && global.dpi != '0');
const classify = shaping && global.dpi != '0';
let dpi_config = [
	`audit_capacity=${integer(global.audit_capacity ?? 4096, 1, 16384, 'retained audit events')}`,
	`anti_bt=${classify && global.anti_bt == '1' ? 1 : 0}`,
	`audit_enabled=${audit ? 1 : 0}`,
	`audit_quic=${inspect && global.audit_quic != '0' ? 1 : 0}`,
	`audit_dns=${audit && global.audit_dns == '1' ? 1 : 0}`,
	`default_cos=${default_cos}`,
	`bt_cos=${queue(global.bt_cos ?? 0)}`,
	`dpi_max_pkts=${inspect ? integer(global.dpi_max_pkts ?? 16, 2, 256, 'DPI packet window') : 0}`,
	`elephant_bytes=${classify ? integer(global.elephant_mb ?? 2, 0, 256, 'bulk threshold') * 1048576 : 0}`,
	`elephant_cos=${queue(global.elephant_cos ?? 1)}`,
	`pps_guard_pps=${classify ? integer(global.pps_guard_pps ?? 450, 0, 1000000, 'PPS threshold') : 0}`,
	`pps_guard_cos=${queue(global.pps_guard_cos ?? 2)}`,
	`enabled=${shaping ? 1 : 0}`
];

let overrides = {};
config.foreach('airoha_qos', 'application', (s) => {
	if (!classify || s.enabled == '0')
		return;
	overrides[token(s.app_id, 'application ID')] = s;
});

const groups = {
	mobile_game: 1, pc_game: 2, voice_meeting: 3, remote_desk: 4, education: 5,
	im_chat: 6, video_live: 7, finance: 8, download_bulk: 9, custom: 10
};
const use_catalog = inspect && global.catalog != '0';
const categories = {};
if (use_catalog) {
	const catalog = json(readfile('/usr/share/airoha-qos/app_signatures.json') || '{}');
	for (let category in catalog.categories || [])
		categories[category.id] = category.default_cos;
	for (let app in catalog.apps || []) {
		let override = overrides[app.id];
		let cos = classify ? queue(override?.cos ?? categories[app.cat] ?? default_cos) : 255;
		let id = token('' + app.id, 'catalogue ID');
		let group = groups[app.cat] || 31;
		// Proc rules use whitespace-delimited tokens. Names remain in the UI catalogue.
		let name = id;
		for (let host in app.domains || [])
			add_domain(id, name, host, cos, override?.block == '1', group);
		for (let port in app.tcp || [])
			add_port(id, name, port, 6, cos, override, group);
		for (let port in app.udp || [])
			add_port(id, name, port, 17, cos, override, group);
	}
}

config.foreach('airoha_qos', 'domain', (s) => {
	if (inspect && s.enabled != '0')
		add_domain(token(s['.name'], 'rule ID'), 'custom', s.domain,
			classify ? queue(s.cos ?? 2) : 255, classify && s.block == '1', 28);
});

function read_feature() {
	if (ARGV[2])
		return json(readfile(ARGV[2]));
	try {
		const saved = json(readfile('/etc/airoha-qos/feature-library.json') || 'null');
		if (saved && type(saved.apps) == 'array')
			return saved;
	} catch (e) {
		// A damaged persistent file can fall back to the packaged library.
	}
	return json(readfile('/usr/share/airoha-qos/openappfilter-default.json') || '{}');
}

if (use_catalog) {
	const feature = read_feature();
	let used_bytes = length('begin\n\ncommit\n') + length(join('\n', [ ...domains, ...port_rules ]));
	let app_count = length(keys(app_ids));
	for (let app in feature.apps || []) {
		const id = token(app.id, 'feature application ID');
		if (app_count >= max_apps && !app_ids[id])
			break;
		const override = overrides[id];
		const blocked = override?.block == '1';
		const cos = classify ? queue(override?.cos ?? categories[app.cat] ?? default_cos) : 255;
		const group = groups[app.cat] || 31;
		let added = false;
		for (let value in app.domains || []) {
			const host = domain(value);
			if (seen_domains[host] || length(domains) >= max_domains)
				continue;
			const rule = domain_rule(id, id, host, cos, blocked, group);
			if (used_bytes + length(rule) + 1 > max_rule_bytes)
				continue;
			seen_domains[host] = true;
			push(domains, rule);
			used_bytes += length(rule) + 1;
			added = true;
		}
		for (let sig in app.signatures || []) {
			if (length(signatures) + length(port_rules) >= max_signatures)
				break;
			const [ proto, low, high ] = validate_feature_signature(sig);
			const port_only = sig.bytes == '-' && sig.literal == '-';
			const key = `${proto}:${low}:${high}`;
			if (port_only && seen_ports[key])
				continue;
			const rule = signature_rule(id, id, proto, low, high, sig.bytes, sig.literal, cos, blocked, group);
			if (used_bytes + length(rule) + 1 > max_rule_bytes)
				continue;
			if (port_only) {
				seen_ports[key] = true;
				push(port_rules, rule);
			} else {
				push(signatures, rule);
			}
			used_bytes += length(rule) + 1;
			added = true;
		}
		if (added && !app_ids[id]) {
			app_ids[id] = true;
			app_count++;
		}
	}
}

function manual_rule(expression, cos) {
	let mark = 0x98000000 | (cos << 24);
	push(nft, sprintf('add rule inet airoha_qos classify ct mark & 0x10000000 == 0 %s ct mark set ct mark & 0x00ffffff | 0x%08x counter meta priority set %d', expression, mark, 8 + cos));
}

config.foreach('airoha_qos', 'host', (s) => {
	if (!shaping || s.enabled == '0')
		return;
	let cos = queue(s.cos ?? 2);
	if (match(s.address || '', /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/)) {
		manual_rule(`ether saddr ${s.address}`, cos);
		return;
	}
	let parts = split(s.address || '', '/');
	if (length(parts) > 2)
		die('Invalid host prefix\n');
	let family;
	if (index(parts[0], ':') >= 0) {
		if (!match(parts[0], /^[0-9a-fA-F:]+$/))
			die('Invalid IPv6 address\n');
		family = 'ip6';
		if (length(parts) == 2)
			integer(parts[1], 0, 128, 'IPv6 prefix');
	} else {
		let octets = split(parts[0], '.');
		if (length(octets) != 4)
			die('Invalid IPv4 address\n');
		for (let octet in octets)
			integer(octet, 0, 255, 'IPv4 octet');
		family = 'ip';
		if (length(parts) == 2)
			integer(parts[1], 0, 32, 'IPv4 prefix');
	}
	manual_rule(`${family} saddr ${s.address}`, cos);
	manual_rule(`${family} daddr ${s.address}`, cos);
});

config.foreach('airoha_qos', 'port', (s) => {
	if (!shaping || s.enabled == '0')
		return;
	if (s.protocol != 'tcp' && s.protocol != 'udp')
		die('Invalid protocol\n');
	let ports = port_range(s.port);
	let range = ports[0] == ports[1] ? ports[0] : join('-', ports);
	manual_rule(`meta l4proto ${s.protocol} ct original proto-dst ${range}`, queue(s.cos ?? 2));
});

if (length(domains) > max_domains || length(signatures) + length(port_rules) > max_signatures)
	die('DPI rule capacity exceeded\n');
const rules = 'begin\n' + join('\n', [ ...domains, ...slice(port_rules, 0, preferred_port_rules),
	...signatures, ...slice(port_rules, preferred_port_rules) ]) + '\ncommit\n';
if (length(rules) > max_rule_bytes)
	die('DPI rules exceed transaction size\n');

for (let file, contents in {
	'rate': '' + upload,
	'config': join('\n', dpi_config) + '\n',
	'rules': rules,
	'nft': join('\n', [
		'add table inet airoha_qos',
		'delete table inet airoha_qos',
		'add table inet airoha_qos',
		'add chain inet airoha_qos classify { type filter hook forward priority -151; policy accept; }',
		...nft
	]) + '\n'
}) {
	if (!writefile(`${output}/${file}`, contents))
		die(`Cannot write ${file}\n`);
}
