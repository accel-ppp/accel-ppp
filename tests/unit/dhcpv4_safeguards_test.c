/* Exercise the configuration reader and DHCPv4 reply builder without sockets. */
#include <assert.h>
#include <linux/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include "triton_p.h"
#undef DEFINE_INIT
#define DEFINE_INIT(o, f)

static ssize_t capture_send(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static int mock_ioctl(int, unsigned long, struct ifreq *);
#define ioctl mock_ioctl
#define sendto capture_send
#include "../../accel-pppd/ctrl/ipoe/dhcpv4.c"
#undef sendto
#undef ioctl
#include "radius/radius_p.h"

static uint8_t response[BUF_SIZE];
static const uint8_t *option[256];
static size_t response_len;
static int errors, sent;
static int link_mtu = 1500;
static int radius_loaded;

int triton_module_loaded(const char *name)
{
	return radius_loaded && !strcmp(name, "radius");
}

void *mempool_alloc(mempool_t *pool) { return calloc(1, (size_t)pool); }
void mempool_free(void *ptr) { free(ptr); }
void log_emerg(const char *fmt, ...) { abort(); }
void log_error(const char *fmt, ...) { errors++; }
void log_warn(const char *fmt, ...) {}
void log_ppp_warn(const char *fmt, ...) {}
void log_info2(const char *fmt, ...) {}
void log_ppp_info2(const char *fmt, ...) {}

static void configure(const char *settings)
{
	char path[] = "/tmp/ipoe-dhcpv4-XXXXXX";
	int fd = mkstemp(path);

	assert(fd >= 0);
	assert(dprintf(fd, "[ipoe]\n%s\n", settings) > 0);
	assert(!close(fd));
	assert(!conf_reload(path));
	assert(!unlink(path));
	errors = 0;
	load_config();
}

static int mock_ioctl(int fd, unsigned long cmd, struct ifreq *ifr)
{
	if (cmd == SIOCGIFNAME) {
		strcpy(ifr->ifr_name, "test0");
		return 0;
	}
	assert(cmd == SIOCGIFMTU && !strcmp(ifr->ifr_name, "test0"));
	ifr->ifr_mtu = link_mtu;
	return link_mtu ? 0 : -1;
}

static ssize_t capture_send(int fd, const void *buf, size_t len, int flags,
			    const struct sockaddr *addr, socklen_t addrlen)
{
	size_t offset = 0;

	if (addr->sa_family == AF_PACKET)
		offset = sizeof(struct ether_header) + sizeof(struct iphdr) + sizeof(struct udphdr);
	assert(len >= offset && len - offset <= sizeof(response));
	response_len = len - offset;
	memcpy(response, (const uint8_t *)buf + offset, response_len);
	sent++;
	return len;
}

static void reply(int type, struct dhcpv4_packet *req, struct dhcpv4_packet *relay)
{
	struct dhcpv4_serv serv = { 0 };
	size_t pos = sizeof(struct dhcpv4_hdr);
	int r;

	sent = 0;
	if (type == DHCPNAK)
		r = dhcpv4_send_nak(&serv, req, NULL);
	else
		r = dhcpv4_send_reply(type, &serv, req, inet_addr("192.0.2.2"), inet_addr("192.0.2.1"),
				      inet_addr("192.0.2.1"), 24, 600, 300, 525, relay);
	assert(!r && sent == 1);

	/* Decode wire options independently and check for duplicates and truncation. */
	memset(option, 0, sizeof(option));
	while (pos < response_len && response[pos] != 255) {
		uint8_t code = response[pos++];

		if (!code)
			continue;
		assert(!option[code] && pos < response_len);
		option[code] = &response[pos];
		pos += 1 + response[pos];
	}
	assert(pos < response_len && response[pos] == 255);
	if (req->relay_agent) {
		assert(option[82] && option[82][0] == req->relay_agent->len);
		assert(!memcmp(option[82] + 1, req->relay_agent->data, req->relay_agent->len));
		assert(option[82] + 1 + option[82][0] == response + pos);
	}
}

static void expect(int code, const void *data, size_t len)
{
	assert(option[code] && option[code][0] == len);
	assert(!memcmp(option[code] + 1, data, len));
}

static void check_invalid(void)
{
	const char *invalid[] = {
		"", "42", "42,ipaddr", "-1,string,x", "256,string,x", "1x,string,x",
		"0,hex,01", "255,hex,01", "53,hex,01", "59,hex,00000002", "82,hex,010101",
		"42,hex,010203", "42,ipaddr,192.0.2.1,", "42,ipaddr,192.0.2.256",
		"42,ipaddr,192.0.2.1,foo", "224,unknown,x", "224,string,", "224,hex,",
		"224,hex,abc", "224,hex,aZ", "224,hex,+1", "108,hex,01", NULL
	};
	char line[550];
	uint8_t code, data[255];
	int i;

	for (i = 0; invalid[i]; i++)
		assert(dhcpv4_parse_option(invalid[i], &code, data) < 0);
	snprintf(line, sizeof(line), "224,hex,%0510d", 0);
	assert(dhcpv4_parse_option(line, &code, data) == 255);
	snprintf(line, sizeof(line), "224,string,%0256d", 0);
	assert(dhcpv4_parse_option(line, &code, data) < 0);
	snprintf(line, sizeof(line), "224,hex,%0512d", 0);
	assert(dhcpv4_parse_option(line, &code, data) < 0);
	strcpy(line, "42,ipaddr,1.2.3.4");
	for (i = 1; i < 63; i++)
		strcat(line, ",1.2.3.4");
	assert(dhcpv4_parse_option(line, &code, data) == 252);
	strcat(line, ",1.2.3.4");
	assert(dhcpv4_parse_option(line, &code, data) < 0);
}

static void check_defaults(struct dhcpv4_packet *req)
{
	struct dhcpv4_packet *relay = dhcpv4_packet_alloc();
	const char url[] = "https://wifi.example.org/api?a=1,2";
	uint32_t ntp[] = { inet_addr("192.0.2.10"), inet_addr("192.0.2.11") };
	uint8_t bytes[] = { 0x00, 0xab, 0xcd, 0xff }, prl[] = { 42, 108 };

	configure("dhcp-option=114,string,https://wifi.example.org/api?a=1,2\n"
		  "dhcp-option=42,ipaddr,192.0.2.10,192.0.2.11\n"
		  "dhcp-option=224,hex,00abCDff\n"
		  "dhcp-option=108,hex,0000012c");
	assert(!errors);
	reply(DHCPOFFER, req, NULL);
	expect(114, url, strlen(url));
	expect(42, ntp, sizeof(ntp));
	expect(224, bytes, sizeof(bytes));
	assert(!option[108]);
	assert(!dhcpv4_packet_add_opt(req, 55, prl, sizeof(prl)));
	reply(DHCPACK, req, NULL);
	expect(114, url, strlen(url));
	expect(108, "\x00\x00\x01\x2c", 4);
	reply(DHCPNAK, req, NULL);
	assert(!option[114] && !option[42] && !option[224] && !option[108]);

	/* The same code supplied by the relay or RADIUS takes precedence. */
	assert(!dhcpv4_packet_add_opt(relay, 114, "upstream", 8));
	assert(!dhcpv4_packet_add_opt_u32(relay, 59, 525));
	reply(DHCPOFFER, req, relay);
	expect(114, "upstream", 8);
	expect(59, "\x00\x00\x02\x0d", 4);
	expect(42, ntp, sizeof(ntp));
	dhcpv4_packet_free(relay);

	req->hdr->ciaddr = inet_addr("192.0.2.2");
	configure("dhcp-option=114,string,new\ndhcp-option=114,string,duplicate\n"
		  "dhcp-option=42,ipaddr,invalid\ndhcp-option");
	assert(errors == 3);
	reply(DHCPACK, req, NULL);
	expect(114, "new", 3);
	assert(!option[42] && !option[224]);
	configure("");
	reply(DHCPACK, req, NULL);
	assert(!option[114]);
}

static void check_space(struct dhcpv4_packet *req)
{
	char value[256], line[400];
	uint8_t agent[] = { 1, 1, 42 };
	uint16_t size = htons(577);

	req->hdr->giaddr = inet_addr("192.0.2.254");
	assert(!dhcpv4_packet_add_opt(req, 82, agent, sizeof(agent)));
	memset(value, 'x', 255);
	value[255] = 0;
	snprintf(line, sizeof(line), "dhcp-option=224,string,%s\ndhcp-option=42,ipaddr,192.0.2.1", value);
	configure(line);
	reply(DHCPACK, req, NULL);
	assert(response_len + sizeof(struct iphdr) + sizeof(struct udphdr) == 576);
	expect(224, value, 255);

	/* The requested five-byte value leaves the first option one byte short. */
	snprintf(line, sizeof(line), "dhcp-option=224,string,%s\ndhcp-option=225,string,small", value);
	configure(line);
	assert(!dhcpv4_packet_add_opt(req, 55, "\xe1", 1));
	reply(DHCPACK, req, NULL);
	assert(!option[224]);
	expect(225, "small", 5);
	assert(!dhcpv4_packet_add_opt(req, 57, &size, sizeof(size)));
	reply(DHCPACK, req, NULL);
	expect(224, value, 255);
	expect(225, "small", 5);

	/* A smaller interface MTU, or a failed lookup, must limit the reply
	 * even when the client can accept a larger packet. */
	link_mtu = 576;
	reply(DHCPACK, req, NULL);
	assert(!option[224]);
	expect(225, "small", 5);
	link_mtu = 0;
	reply(DHCPACK, req, NULL);
	assert(!option[224]);
	link_mtu = 1500;
}

static void check_named(struct dhcpv4_packet *req)
{
	const char *invalid[] = {
		"DHCP-URL", "DHCP-URL,", "DHCP-URL,0x", "DHCP-Vendor,0xabc",
		"DHCP-Missing,x", "dhcp-url,x", "User-Name,x", "DHCP-Agent-Circuit-Id,x",
		"DHCP-Your-IP-Address,192.0.2.1", "DHCP-Subnet-Mask,255.255.255.0",
		"DHCP-Etherboot,x", "DHCP-Relay-Agent-Information,x",
		"DHCP-Swap-Server,192.0.2.1,192.0.2.2", "DHCP-NTP-Servers,192.0.2.256",
		"DHCP-Default-TCP-TTL,256", "DHCP-Interface-MTU-Size,65536",
		"DHCP-ARP-Cache-Timeout,4294967296", "DHCP-Interface-MTU-Size,1,2",
		"DHCP-Path-MTU-Plateau-Table,1,", "DHCP-Default-TCP-TTL,-1", NULL
	};
	const char url[] = "https://wifi.example.org/api?a=1,2";
	struct rad_packet_t rad = { .code = CODE_ACCESS_ACCEPT };
	struct rad_attr_t attr = { .raw = "upstream", .len = 8 };
	struct dhcpv4_packet *upstream;
	char line[320] = "DHCP-Path-MTU-Plateau-Table,1";
	uint8_t code, data[255];
	int i;

	/* Numeric options still work when the module or DHCP vendor is missing. */
	assert(dhcpv4_parse_option("DHCP-URL,x", &code, data) == -ENOSYS);
	configure("dhcp-option=DHCP-URL,ignored\ndhcp-option=114,string,local");
	assert(errors == 1);
	reply(DHCPOFFER, req, NULL);
	expect(114, "local", 5);
	assert(!rad_dict_load("accel-pppd/radius/dict/dictionary.rfc2865"));
	radius_loaded = 1;
	assert(dhcpv4_parse_option("DHCP-URL,x", &code, data) == -ENOENT);
	assert(!rad_dict_load("accel-pppd/radius/dict/dictionary.dhcp"));
	for (i = 0; invalid[i]; i++)
		assert(dhcpv4_parse_option(invalid[i], &code, data) < 0);
	for (i = 1; i < 127; i++)
		strcat(line, ",1");
	assert(dhcpv4_parse_option(line, &code, data) == 254);
	strcat(line, ",1");
	assert(dhcpv4_parse_option(line, &code, data) < 0);

	configure("dhcp-option=DHCP-URL,https://wifi.example.org/api?a=1,2\n"
		  "dhcp-option=DHCP-Domain-Name,0x1234\n"
		  "dhcp-option=DHCP-Vendor,0x0103414243\n"
		  "dhcp-option=DHCP-NTP-Servers,192.0.2.10,192.0.2.11\n"
		  "dhcp-option=DHCP-Interface-MTU-Size,1450\n"
		  "dhcp-option=DHCP-Path-MTU-Plateau-Table,576,1500\n"
		  "dhcp-option=DHCP-Default-TCP-TTL,255\n"
		  "dhcp-option=DHCP-ARP-Cache-Timeout,16909060\n"
		  "dhcp-option=224,hex,ff\n"
		  "dhcp-option=114,string,duplicate");
	assert(errors == 1);
	reply(DHCPOFFER, req, NULL);
	expect(114, url, strlen(url));
	expect(15, "0x1234", 6);
	expect(43, "\x01\x03" "ABC", 5);
	expect(42, "\xc0\x00\x02\x0a\xc0\x00\x02\x0b", 8);
	expect(26, "\x05\xaa", 2);
	expect(25, "\x02\x40\x05\xdc", 4);
	expect(37, "\xff", 1);
	expect(35, "\x01\x02\x03\x04", 4);
	expect(224, "\xff", 1);

	/* An Access-Accept overrides only the corresponding local default. */
	INIT_LIST_HEAD(&rad.attrs);
	attr.vendor = rad_dict_find_vendor_id(VENDOR_DHCP);
	attr.attr = rad_dict_find_vendor_attr(attr.vendor, "DHCP-URL");
	list_add_tail(&attr.entry, &rad.attrs);
	upstream = dhcpv4_clone_radius(&rad);
	assert(upstream);
	reply(DHCPACK, req, upstream);
	expect(114, "upstream", 8);
	expect(26, "\x05\xaa", 2);
	dhcpv4_packet_free(upstream);

	/* A reload may switch forms. The first valid entry for a code wins. */
	configure("dhcp-option=114,string,reloaded\ndhcp-option=DHCP-URL,duplicate\n"
		  "dhcp-option=42,ipaddr,invalid\ndhcp-option=DHCP-NTP-Servers,192.0.2.1");
	assert(errors == 2);
	reply(DHCPACK, req, NULL);
	expect(114, "reloaded", 8);
	expect(42, "\xc0\x00\x02\x01", 4);
	assert(!option[26] && !option[224]);
}

static void check_dns_wins(struct dhcpv4_packet *req)
{
	configure("[dns]\ndns1=192.0.2.5\ndns2=192.0.2.6\n[wins]\nwins1=192.0.2.7\nwins2=192.0.2.8");
	reply(DHCPOFFER, req, NULL);
	expect(6, "\xc0\x00\x02\x05\xc0\x00\x02\x06", 8);
	expect(44, "\xc0\x00\x02\x07\xc0\x00\x02\x08", 8);

	configure("dhcp-option=6,ipaddr,192.0.2.3\ndhcp-option=44,ipaddr,192.0.2.4\n"
		  "[dns]\ndns1=192.0.2.1\n[wins]\nwins1=192.0.2.2");
	assert(!errors);
	reply(DHCPOFFER, req, NULL);
	expect(6, "\xc0\x00\x02\x01", 4);
	expect(44, "\xc0\x00\x02\x02", 4);

	configure("dhcp-option=6,ipaddr,192.0.2.3\ndhcp-option=44,ipaddr,192.0.2.4");
	reply(DHCPACK, req, NULL);
	expect(6, "\xc0\x00\x02\x03", 4);
	expect(44, "\xc0\x00\x02\x04", 4);
	configure("");
	reply(DHCPACK, req, NULL);
	assert(!option[6] && !option[44]);
}

int main(void)
{
	struct dhcpv4_packet *req;

	pack_pool = (void *)(sizeof(struct dhcpv4_packet) + BUF_SIZE);
	opt_pool = (void *)sizeof(struct dhcpv4_option);
	req = dhcpv4_packet_alloc();
	check_invalid();
	check_defaults(req);
	dhcpv4_packet_free(req);
	req = dhcpv4_packet_alloc();
	check_space(req);
	dhcpv4_packet_free(req);
	req = dhcpv4_packet_alloc();
	check_named(req);
	check_dns_wins(req);
	dhcpv4_packet_free(req);
	puts("DHCPv4 safeguards: PASS");
	return 0;
}
