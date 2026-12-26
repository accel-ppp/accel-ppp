/* Standalone tests of the production DHCPv4 reply builder. See run_safeguards.sh. */
#include <assert.h>
#include <sys/socket.h>
#include "triton.h"
#undef DEFINE_INIT
#define DEFINE_INIT(o, f)

static ssize_t capture_send(int fd, const void *buf, size_t len, int flags,
			   const struct sockaddr *addr, socklen_t addrlen);
#define sendto capture_send
#include "../../accel-pppd/ctrl/ipoe/dhcpv4.c"
#undef sendto
#include "../../accel-pppd/ctrl/ipoe/dhcpv4_options.c"

static mempool_t test_pack_pool, test_opt_pool;
static char *configured_url;
static uint8_t response[BUF_SIZE];
static size_t response_len;
static int sent, errors, warnings;

void *mempool_alloc(mempool_t *pool)
{
	assert(pool == pack_pool || pool == opt_pool);
	return malloc(pool == pack_pool ? sizeof(struct dhcpv4_packet) + BUF_SIZE :
					 sizeof(struct dhcpv4_option));
}

void mempool_free(void *ptr) { free(ptr); }
void log_error(const char *fmt, ...) { errors++; }
void log_warn(const char *fmt, ...) {}
void log_emerg(const char *fmt, ...) { abort(); }
void log_ppp_warn(const char *fmt, ...) { warnings++; }
void log_info2(const char *fmt, ...) {}
void log_ppp_info2(const char *fmt, ...) {}

char *conf_get_opt(const char *sect, const char *name)
{
	if (!strcmp(sect, "ipoe") && !strcmp(name, "captive-portal-url"))
		return configured_url;
	return NULL;
}

static ssize_t capture_send(int fd, const void *buf, size_t len, int flags,
			   const struct sockaddr *addr, socklen_t addrlen)
{
	size_t offset = 0;

	if (addr->sa_family == AF_PACKET)
		offset = sizeof(struct ether_header) + sizeof(struct iphdr) + sizeof(struct udphdr);

	assert(len >= offset && len - offset <= sizeof(response));
	memcpy(response, (const uint8_t *)buf + offset, len - offset);
	response_len = len - offset;
	sent++;
	return len;
}

static void reload_url(char *url)
{
	configured_url = url;
	load_config();
}

static void check_reply(struct dhcpv4_packet *req, struct dhcpv4_packet *relay,
			int msg_type, const char *expected)
{
	struct dhcpv4_serv serv = {0};
	const struct dhcpv4_hdr *hdr = (const void *)response;
	const uint8_t *ptr = response + sizeof(*hdr), *end;
	int count = 0, agent_count = 0;

	sent = 0;
	if (msg_type == DHCPNAK)
		dhcpv4_send_nak(&serv, req, NULL);
	else
		dhcpv4_send_reply(msg_type, &serv, req, inet_addr("192.0.2.2"),
				  inet_addr("192.0.2.1"), inet_addr("192.0.2.1"),
				  24, 600, 300, 525, relay);
	assert(sent == 1);
	assert(response_len >= sizeof(*hdr));
	assert(hdr->giaddr == req->hdr->giaddr);
	end = response + response_len;

	/* Decode the wire TLVs independently of the production parser. */
	while (ptr < end && *ptr != 255) {
		uint8_t type = *ptr++;
		size_t len;

		if (!type)
			continue;
		assert(ptr < end);
		len = *ptr++;
		assert(len <= (size_t)(end - ptr));
		if (type == 53 && msg_type != DHCPNAK)
			assert(len == 1 && *ptr == msg_type);
		if (type == 114) {
			assert(expected && len == strlen(expected));
			assert(!memcmp(ptr, expected, len));
			count++;
		}
		if (type == 82) {
			assert(req->relay_agent && len == req->relay_agent->len);
			assert(!memcmp(ptr, req->relay_agent->data, len));
			assert(ptr + len < end && ptr[len] == 255);
			agent_count++;
		}
		ptr += len;
	}
	assert(ptr < end && *ptr == 255);
	assert(count == (expected != NULL));
	assert(agent_count == (req->relay_agent != NULL));
}

int main(void)
{
	char url[] = "https://wifi.example.org/api/captive";
	char relay_url[] = "https://relay.example.org/api";
	char unrestricted[] = "urn:ietf:params:capport:unrestricted";
	char long_url[257];
	uint8_t agent[] = {1, 1, 42}, prl[] = {1, 3, 6, 114}, data[255] = {0};
	struct dhcpv4_packet *req, *relay;
	int i;

	pack_pool = &test_pack_pool;
	opt_pool = &test_opt_pool;
	req = dhcpv4_packet_alloc();
	req->hdr->htype = 1;
	req->hdr->hlen = 6;

	/* No PRL, local OFFER/ACK, NAK, and renewal on the UDP path. */
	check_reply(req, NULL, DHCPOFFER, NULL);
	reload_url(url);
	check_reply(req, NULL, DHCPOFFER, url);
	assert(dhcpv4_packet_add_opt(req, 55, prl, sizeof(prl)) == 0);
	check_reply(req, NULL, DHCPACK, url);
	check_reply(req, NULL, DHCPNAK, NULL);
	req->hdr->ciaddr = inet_addr("192.0.2.2");
	check_reply(req, NULL, DHCPACK, url);
	req->hdr->ciaddr = 0;

	/* Relay option passthrough, local precedence, and Option 82 preservation. */
	req->hdr->giaddr = inet_addr("192.0.2.1");
	assert(dhcpv4_packet_add_opt(req, 82, agent, sizeof(agent)) == 0);
	relay = dhcpv4_packet_alloc();
	assert(dhcpv4_packet_add_opt(relay, 114, relay_url, strlen(relay_url)) == 0);
	reload_url(NULL);
	check_reply(req, relay, DHCPOFFER, relay_url);
	reload_url(url);
	assert(dhcpv4_packet_add_opt(relay, 114, relay_url, strlen(relay_url)) == 0);
	check_reply(req, relay, DHCPOFFER, url);
	check_reply(req, relay, DHCPACK, url);

	reload_url(unrestricted);
	check_reply(req, NULL, DHCPACK, unrestricted);
	reload_url("");
	check_reply(req, NULL, DHCPACK, NULL);
	reload_url(url);
	reload_url("http://wifi.example.org/api");
	check_reply(req, NULL, DHCPACK, NULL);
	reload_url("https://");
	reload_url("https://wifi.example.org/a b");
	reload_url("https://wifi.example.org/api/%");
	reload_url("https://wifi.example.org/api/%zz");
	assert(errors == 5);
	reload_url("https://wifi.example.org/api/a%20b");
	check_reply(req, NULL, DHCPACK, "https://wifi.example.org/api/a%20b");

	/* RFC 8910 length boundary, with no terminating NUL on the wire. */
	memset(long_url, 'a', sizeof(long_url));
	memcpy(long_url, url, strlen(url));
	long_url[255] = 0;
	reload_url(long_url);
	check_reply(req, NULL, DHCPACK, long_url);
	long_url[255] = 'a';
	long_url[256] = 0;
	reload_url(long_url);
	assert(errors == 6);
	check_reply(req, NULL, DHCPACK, NULL);
	long_url[255] = 0;
	reload_url(long_url);

	/* A nearly full relay response must still contain Option 82 and END. */
	for (i = 0; i < 14; i++)
		assert(dhcpv4_packet_add_opt(relay, 224, data, sizeof(data)) == 0);
	check_reply(req, relay, DHCPACK, NULL);
	assert(warnings == 1);
	dhcpv4_packet_free(relay);
	dhcpv4_packet_free(req);
	return 0;
}
