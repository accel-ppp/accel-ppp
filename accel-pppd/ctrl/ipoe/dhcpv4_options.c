#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <arpa/inet.h>

#include "dhcpv4.h"
#include "dhcp_attr_defs.h"
#include "memdebug.h"
#include "radius.h"
#include "utils.h"

struct known_option
{
	int type;
	int min_len;
	int max_len;
	int elem_size;
	const char *name;
	void (*print)(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
};

static void print_int(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_uint(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_ip(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_str(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_hex(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_route(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_classless_route(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_message_type(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_request_list(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));
static void print_relay_agent(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...));

static struct known_option options[] = {
	{   1,  4,   4,  4, "Subnet", print_ip },
	{   2,  4,   4,  4, "Time-Offset", print_int },
	{   3,  4, 255,  4, "Router", print_ip },
	{   4,  4, 255,  4, "Time-Server", print_ip },
	{   5,  4, 255,  4, "Name-Server", print_ip },
	{   6,  4, 255,  4, "DNS", print_ip },
	//{   7,  4, 255,  4, "log-server", print_ip },
	//{   8,  4, 255,  4, "cookie-server", print_ip },
	//{   9,  4, 255,  4, "lpr-server", print_ip },
	//{  10,  4, 255,  4, "impress-server", print_ip },
	//{  11,  4, 255,  4, "resourse-location", print_ip },
	{  12,  1, 255,  1, "Host-Name", print_str },
	//{  13,  4, 255,  4, "impress-server", print_ip },
	{  15,  1, 255,  1, "Domain-Name", print_str },
	{  26,  2,   2,  2, "MTU", print_int },
	{  28,  4,   4,  4, "Broadcast", print_ip },
	{  33,  8, 255,  8, "Route", print_route },
	{  42,  4, 255,  4, "NTP", print_ip },
	{  43,  1, 255,  1, "Vendor-Specific", print_hex },
	{  50,  4,   4,  4, "Request-IP", print_ip },
	{  51,  4,   4,  4, "Lease-Time", print_uint },
	{  53,  1,   1,  1, "Message-Type", print_message_type },
	{  54,  4,   4,  4, "Server-ID", print_ip },
	{  55,  1, 255,  1, "Request-List", print_request_list },
	{  56,  1, 255,  1, "Message", print_str },
	{  57,  2,   2,  2, "Max-Message-Size", print_uint },
	{  58,  4,   4,  4, "T1", print_uint },
	{  59,  4,   4,  4, "T2", print_uint },
	{  60,  1, 255,  1, "Vendor-Class", print_hex },
	{  61,  2, 255,  1, "Client-ID", print_hex },
	{  82,  3, 255,  1, "Relay-Agent", print_relay_agent },
	{ 121,  5, 255,  1, "Classless-Route", print_classless_route },
  { 0 },
};

static int valid_option_length(int code, int len)
{
	const struct known_option *opt;

	for (opt = options; opt->type; opt++) {
		if (opt->type == code)
			return len >= opt->min_len && len <= opt->max_len && !(len % opt->elem_size);
	}

	return 1;
}

int dhcpv4_check_options(struct dhcpv4_packet *pack)
{
	struct dhcpv4_option *opt;

	list_for_each_entry(opt, &pack->options, entry) {
		if (!valid_option_length(opt->type, opt->len))
			return -1;
	}

	return 0;
}

static int parse_string(const char *value, uint8_t *data)
{
	size_t len = strlen(value);

	if (len > UINT8_MAX)
		return -1;
	memcpy(data, value, len);
	return len;
}

static int parse_hex(const char *value, uint8_t *data)
{
	size_t i, len = strlen(value);

	if (len > 2 * UINT8_MAX || len % 2 || strspn(value, "0123456789abcdefABCDEF") != len)
		return -1;

	for (i = 0; i < len / 2; i++) {
		char pair[] = { value[2 * i], value[2 * i + 1], 0 };

		data[i] = strtoul(pair, NULL, 16);
	}
	return len / 2;
}

static int parse_ipaddr(const char *value, uint8_t *data)
{
	struct in_addr addr;
	size_t n, len = 0;

	for (;;) {
		n = u_parse_ip4addr(value, &addr);
		if (!n || len + sizeof(addr) > UINT8_MAX)
			return -1;
		memcpy(data + len, &addr, sizeof(addr));
		len += sizeof(addr);
		value += n;
		if (!*value)
			return len;
		if (*value++ != ',')
			return -1;
	}
}

/* Only supplemental reply options can be set by the administrator. */
static int configurable_option(uint8_t code)
{
	switch (code) {
	case 0:
	case DHCP_Subnet_Mask:
	case DHCP_Router_Address:
	case DHCP_Requested_IP_Address:
	case DHCP_IP_Address_Lease_Time:
	case DHCP_Overload:
	case DHCP_Message_Type:
	case DHCP_DHCP_Server_Identifier:
	case DHCP_Parameter_Request_List:
	case DHCP_DHCP_Maximum_Msg_Size:
	case DHCP_Renewal_Time:
	case DHCP_Rebinding_Time:
	case DHCP_Client_Identifier:
	case DHCP_Rapid_Commit:
	case DHCP_Relay_Agent_Information:
	case DHCP_End_Of_Options:
		return 0;
	default:
		return 1;
	}
}

static int parse_numeric_option(const char *str, uint8_t *code, uint8_t *data)
{
	size_t n = u_parse_u8(str, code);

	if (!n || str[n] != ',')
		return -1;

	str += n + 1;
	if (!strncmp(str, "string,", 7))
		return parse_string(str + 7, data);
	if (!strncmp(str, "ipaddr,", 7))
		return parse_ipaddr(str + 7, data);
	if (!strncmp(str, "hex,", 4))
		return parse_hex(str + 4, data);
	return -1;
}

#ifdef RADIUS
static int parse_integer(const char *value, uint8_t *data, size_t size)
{
	uint32_t val;
	size_t n, len = 0;

	for (;;) {
		n = u_parse_u32(value, &val);
		if (!n || len + size > UINT8_MAX)
			return -1;
		if (size == 1 && val <= UINT8_MAX)
			data[len] = val;
		else if (size == 2 && val <= UINT16_MAX)
			u_write_be16(data + len, val);
		else if (size == 4)
			u_write_be32(data + len, val);
		else
			return -1;
		len += size;
		value += n;
		if (!*value)
			return len;
		if (*value++ != ',')
			return -1;
	}
}
#endif

static int parse_named_option(const char *str, uint8_t *code, uint8_t *data)
{
#ifdef RADIUS
	struct rad_dict_vendor_t *vendor;
	const struct rad_dict_attr_t *attr;
	const char *value = strchr(str, ',');
	char *name;

	if (!value || value == str || !value[1])
		return -1;
	if (!triton_module_loaded("radius"))
		return -ENOSYS;
	vendor = rad_dict_find_vendor_id(VENDOR_DHCP);
	if (!vendor)
		return -ENOENT;

	name = _strndup(str, value - str);
	if (!name)
		return -ENOMEM;
	attr = rad_dict_find_vendor_attr(vendor, name);
	_free(name);
	if (!attr)
		return -ENOENT;
	/* The DHCP dictionary also contains packet header fields above 255. */
	if (attr->id < 1 || attr->id >= DHCP_End_Of_Options)
		return -1;
	*code = attr->id;
	value++;

	switch (attr->type) {
	case ATTR_TYPE_STRING:
		return parse_string(value, data);
	case ATTR_TYPE_OCTETS:
		if (!strncasecmp(value, "0x", 2))
			return parse_hex(value + 2, data);
		return parse_string(value, data);
	case ATTR_TYPE_IPADDR:
	case ATTR_TYPE_INTEGER:
		if (!attr->array && strchr(value, ','))
			return -1;
		if (attr->type == ATTR_TYPE_IPADDR)
			return parse_ipaddr(value, data);
		return parse_integer(value, data, attr->size);
	default:
		return -1;
	}
#else
	return -ENOSYS;
#endif
}

/* Decode code,type,value or name,value once at configuration load. */
int dhcpv4_parse_option(const char *str, uint8_t *code, uint8_t data[UINT8_MAX])
{
	int len;

	if (!*str)
		return -1;
	if (isdigit((unsigned char)*str))
		len = parse_numeric_option(str, code, data);
	else
		len = parse_named_option(str, code, data);

	if (len < 0)
		return len;
	if (!len || !configurable_option(*code) || !valid_option_length(*code, len))
		return -1;
	if (*code == DHCP_IPV6_ONLY_PREFERRED && len != 4)
		return -1;
	return len;
}

void dhcpv4_print_options(struct dhcpv4_packet *pack, void (*print)(const char *fmt, ...))
{
	struct dhcpv4_option *opt;
	struct known_option *kopt;
	int n = 0;

	list_for_each_entry(opt, &pack->options, entry) {
		if (n)
			print(" <");
		else
			print("<");
		n++;
		for (kopt = options; kopt->type && kopt->type != opt->type; kopt++);
		if (kopt->type) {
			print("%s ", kopt->name);
			kopt->print(opt, kopt->elem_size, print);
		} else {
			print("Option-%i ", opt->type);
			print_hex(opt, 1, print);
		}
		print(">");
	}
}


static void print_int(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	if (opt->len == 2) {
		int16_t val;
		memcpy(&val, opt->data, sizeof(val));
		print("%i", ntohs(val));
	} else {
		int32_t val;
		memcpy(&val, opt->data, sizeof(val));
		print("%i", ntohl(val));
	}
}

static void print_uint(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	if (opt->len == 2) {
		uint16_t val;
		memcpy(&val, opt->data, sizeof(val));
		print("%u", ntohs(val));
	} else {
		uint32_t val;
		memcpy(&val, opt->data, sizeof(val));
		print("%u", ntohl(val));
	}
}

static void print_ip(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	int i, n = opt->len / elem_size;
	uint32_t ip;

	for (i = 0; i < n; i++) {
		memcpy(&ip, opt->data + i*elem_size, sizeof(ip));
		ip = ntohl(ip);

		if (i)
			print(",");

		print("%i.%i.%i.%i",
				(ip >> 24) & 0xff,
				(ip >> 16) & 0xff,
				(ip >> 8) & 0xff,
				ip & 0xff);
	}
}

static void print_str(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	const char *ptr = (const char *)opt->data;
	const char *endptr = ptr + opt->len;

	for(; ptr < endptr; ptr++)
		print("%c", *ptr);
}

static void print_hex(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	const uint8_t *ptr = opt->data;
	const uint8_t *endptr = ptr + opt->len;

	for(; ptr < endptr; ptr++)
		print("%02x", *ptr);
}

static void print_route(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	int i, n = opt->len / 8;
	uint32_t ip, gw;

	for (i = 0; i < n; i++) {
		memcpy(&ip, opt->data + i*8, sizeof(ip));
		memcpy(&gw, opt->data + i*8 + 4, sizeof(gw));
		ip = ntohl(ip);
		gw = ntohl(gw);

		if (i)
			print(",");

		print("%i.%i.%i.%i via %i.%i.%i.%i",
				(ip >> 24) & 0xff,
				(ip >> 16) & 0xff,
				(ip >> 8) & 0xff,
				ip & 0xff,
				(gw >> 24) & 0xff,
				(gw >> 16) & 0xff,
				(gw >> 8) & 0xff,
				gw & 0xff);
	}
}

static void print_message_type(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	const char *msg_name[] = {"", "Discover", "Offer", "Request", "Decline", "Ack", "Nak", "Release", "Inform"};

	if (opt->data[0] < sizeof(msg_name) / sizeof(msg_name[0]))
		print("%s", msg_name[opt->data[0]]);
	else
		print("%u", opt->data[0]);
}

static void print_request_list(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	int i;
	struct known_option *kopt;

	for (i = 0; i < opt->len; i++) {
		if (i)
			print(",");
		for (kopt = options; kopt->type && kopt->type != opt->data[i]; kopt++);
		if (kopt->type)
			print("%s", kopt->name);
		else
			print("%i", opt->data[i]);
	}
}

static void print_relay_agent(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	const uint8_t *ptr = opt->data;
	const uint8_t *endptr = ptr + opt->len;
	const uint8_t *endptr1;
	int type, len;

	while (ptr < endptr) {
		if (endptr - ptr < 2) {
			print("invalid");
			return;
		}

		if (ptr != opt->data)
			print(" ");
		type = *ptr++;
		len = *ptr++;
		if (endptr - ptr < len) {
			print(" invalid");
			return;
		}
		if (type == 1)
			print("{Agent-Circuit-ID ");
		else if (type == 2)
			print("{Agent-Remote-ID ");
		else
			print("{Option-%i ", type);

		endptr1 = ptr + len;
		for (;ptr < endptr1; ptr++) {
			if (!isprint(*ptr)) {
				print("_");
				break;
			}
			print("%c", *ptr);
		}
		for (;ptr < endptr1; ptr++)
			print("%02x", *ptr);
		print("}");
	}
}

static void print_classless_route(const struct dhcpv4_option *opt, int elem_size, void (*print)(const char *fmt, ...))
{
	const uint8_t *ptr = opt->data;
	const uint8_t *endptr = ptr + opt->len;
	unsigned int prefix_len, i;
	int mask;
	uint32_t mask1;
	uint32_t ip;
	uint32_t gw;

	while (ptr < endptr) {
		if (ptr != opt->data)
			print(",");

		mask = *ptr++;
		if (mask > 32)
			return;

		prefix_len = (mask + 7) / 8;
		if ((size_t)(endptr - ptr) < prefix_len + sizeof(gw))
			return;

		ip = 0;
		for (i = 0; i < prefix_len; i++)
			ip |= (uint32_t)ptr[i] << (24 - i * 8);
		mask1 = mask ? UINT32_MAX << (32 - mask) : 0;
		ip &= mask1;
		ptr += prefix_len;

		memcpy(&gw, ptr, sizeof(gw));
		gw = ntohl(gw);
		ptr += sizeof(gw);

		print("%i.%i.%i.%i/%i via %i.%i.%i.%i",
				(ip >> 24) & 0xff,
				(ip >> 16) & 0xff,
				(ip >> 8) & 0xff,
				ip & 0xff,
				mask,
				(gw >> 24) & 0xff,
				(gw >> 16) & 0xff,
				(gw >> 8) & 0xff,
				gw & 0xff);
	}
}
