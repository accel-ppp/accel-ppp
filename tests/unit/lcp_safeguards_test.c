/* Exercise LCP echo timing and Echo-Reply handling at the negotiated MTU. */
#include <assert.h>
#include "triton.h"
#undef DEFINE_INIT
#define DEFINE_INIT(o, f)
static time_t now;
#define _time() now
#include "../../accel-pppd/ppp/ppp_lcp.c"
#undef _time

int conf_ppp_verbose;
static int sent, sent_len, expected_code = ECHOREP;
void log_ppp_debug(const char *fmt, ...) {}
void log_ppp_warn(const char *fmt, ...) {}

int ap_session_read_stats(struct ap_session *ses, struct rtnl_link_stats64 *stats)
{
	if (ses->ifindex == -1) {
		/* Make an unchecked read deterministic even on failure. */
		stats->rx_packets = 0;
		return -1;
	}
	stats->rx_packets = ses->acct_rx_packets;
	return 0;
}

void ap_session_terminate(struct ap_session *ses, int cause, int hard)
{
	assert(hard);
	ses->terminate_cause = cause;
}

int ppp_chan_send(struct ppp_t *ppp, void *buf, int size)
{
	const struct lcp_hdr_t *hdr = buf;
	assert(size == ntohs(hdr->len) + 2);
	assert(hdr->code == expected_code);
	sent++;
	sent_len = size;
	return 0;
}

static void test_echo_timeout(void)
{
	struct ppp_t ppp = { .ses = { .ifindex = 1, .acct_rx_packets = 42 } };
	struct ppp_lcp_t lcp = { .ppp = &ppp, .echo_sent = 1 };

	conf_echo_timeout = 70;
	conf_echo_failure = 0;
	expected_code = ECHOREQ;
	sent = 0;

	/* A valid change clears the outstanding probe and starts the idle period. */
	now = 100;
	send_echo_request(&lcp.echo_timer);
	assert(lcp.last_ipackets == 42 && lcp.last_echo_ts == 100);
	assert(!lcp.echo_sent && !sent && !ppp.ses.terminate_cause);

	/* Losing statistics must neither shorten nor restart the idle period. */
	ppp.ses.ifindex = -1;
	now = 169;
	send_echo_request(&lcp.echo_timer);
	assert(lcp.last_ipackets == 42 && lcp.last_echo_ts == 100);
	assert(!lcp.echo_sent && !sent && !ppp.ses.terminate_cause);

	now = 170;
	send_echo_request(&lcp.echo_timer);
	assert(sent == 1 && lcp.echo_sent == 1 && !ppp.ses.terminate_cause);

	now = 180;
	send_echo_request(&lcp.echo_timer);
	assert(sent == 1 && ppp.ses.terminate_cause == TERM_LOST_CARRIER);
}

int main(void)
{
	unsigned char buf[1502] = {0};
	struct ppp_t ppp = {.buf = buf, .buf_size = sizeof(buf), .mtu = 1492};
	struct ppp_lcp_t lcp = {.ppp = &ppp, .magic = 0x12345678};
	struct lcp_hdr_t *hdr = (void *)buf;

	hdr->len = htons(1493);
	hdr->code = ECHOREQ;
	send_echo_reply(&lcp);
	assert(!sent && hdr->code == ECHOREQ);
	hdr->len = htons(1492);
	send_echo_reply(&lcp);
	assert(sent == 1 && sent_len == 1494);
	assert(u_read_be32(hdr + 1) == lcp.magic);
	hdr->len = htons(8);
	send_echo_reply(&lcp);
	assert(sent == 2 && sent_len == 10);
	test_echo_timeout();
	puts("LCP safeguards: PASS");
	return 0;
}
