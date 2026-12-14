/* Drive the RADIUS queue and Triton's default context in a fixed order. */
#include "triton.h"
#undef DEFINE_INIT
#define DEFINE_INIT(o, f)
#include "../../accel-pppd/radius/serv.c"
#include "../../accel-pppd/triton/triton.c"

void *mempool_alloc(mempool_t *pool) { return malloc((size_t)pool); }
void mempool_free(void *ptr) { free(ptr); }
void log_ppp_debug(const char *fmt, ...) {}
void log_ppp_warn(const char *fmt, ...) {}
void log_warn(const char *fmt, ...) {}
void triton_log_error(const char *fmt, ...) { abort(); }
void log_switch(struct triton_context_t *ctx, void *arg) {}
int triton_md_disable_handler(struct triton_md_handler_t *h, int mode) { abort(); }
void triton_md_unregister_handler(struct triton_md_handler_t *h, int close_fd) { abort(); }
void triton_timer_del(struct triton_timer_t *t) { abort(); }
void md_rearm(struct _triton_md_handler_t *h) { abort(); }

struct request {
	struct rad_req_t req;
	int sends;
	int failures;
};

static int record_send(struct rad_req_t *req, int async)
{
	struct request *r = container_of(req, struct request, req);

	if (async < 0)
		r->failures++;
	else
		r->sends++;
	return 0;
}

static void test_limit_changes(struct rad_server_t *s, struct _triton_context_t *ctx)
{
	struct request a = { .req = { .serv = s, .send = record_send } };
	struct request b = { .req = { .serv = s, .send = record_send, .prio = 1 } };
	struct request c = { .req = { .serv = s, .send = record_send } };

	/* Raising the limit admits the high priority waiter first. */
	update_req_limit(s, 1);
	assert(!rad_server_req_enter(&a.req));
	assert(!rad_server_req_enter(&b.req));
	assert(!rad_server_req_enter(&c.req));
	update_req_limit(s, 2);
	assert(s->req_cnt == 2 && s->queue_cnt == 1);
	assert(c.req.active && !b.req.active);

	/* Lowering it preserves reservations. Switching to unlimited drains
	 * the backlog even when no further reply arrives. */
	update_req_limit(s, 1);
	rad_server_req_exit(&a.req);
	assert(s->req_cnt == 1 && s->queue_cnt == 1);
	update_req_limit(s, 0);
	assert(s->req_cnt == 2 && s->queue_cnt == 0);
	ctx_thread(ctx);
	assert(a.sends == 1 && b.sends == 1 && c.sends == 1);
	assert(!rad_server_req_enter(&a.req));
	assert(!a.req.active && a.sends == 2);

	/* A reply to an uncounted send can arrive after limiting resumes. */
	update_req_limit(s, 1);
	rad_server_req_exit(&a.req);
	assert(s->req_cnt == 2);
	rad_server_req_exit(&b.req);
	rad_server_req_exit(&c.req);
	assert(s->req_cnt == 0);
}

static void count_call(void *arg)
{
	++*(int *)arg;
}

static void test_triton_calls(struct _triton_context_t *ctx)
{
	int count = 0;
	struct triton_context_t session = {0};
	struct _triton_context_t *session_ctx;
	struct triton_call_t call = { .func = count_call, .arg = &count };

	assert(!triton_context_call(NULL, count_call, &count));
	triton_call_queue(NULL, &call);
	triton_call_cancel(NULL, &call);
	ctx_thread(ctx);
	assert(count == 1);

	/* Function-wide cancellation must also support mixed ownership. */
	triton_call_queue(NULL, &call);
	assert(!triton_context_call(NULL, count_call, &count));
	triton_cancel_call(NULL, count_call);
	ctx_thread(ctx);
	assert(count == 1 && !call.entry.next);
	triton_call_queue(NULL, &call);
	ctx_thread(ctx);
	assert(count == 2);

	/* Unregistering a session must also unlink caller-owned storage. */
	ctx_pool = (void *)sizeof(*session_ctx);
	spinlock_init(&ctx_list_lock);
	assert(!triton_context_register(&session, NULL));
	session_ctx = (struct _triton_context_t *)session.tpd;
	triton_call_queue(&session, &call);
	assert(!triton_context_call(&session, count_call, &count));
	triton_context_unregister(&session);
	assert(!call.entry.next && list_empty(&session_ctx->pending_calls));
	triton_context_release(session_ctx);
}

int main(void)
{
	struct _triton_context_t ctx = { .init = 1, .ud = &default_ctx };
	struct rad_server_t serv = { .req_limit = 2 };
	struct triton_call_t *call;
	struct rad_req_t holders[2] = { { .serv = &serv }, { .serv = &serv } };
	struct request a = { .req = { .serv = &serv, .send = record_send } };
	struct request b = { .req = { .serv = &serv, .send = record_send } };
	struct request c = { .req = { .serv = &serv, .send = record_send } };
	struct request d = { .req = { .serv = &serv, .send = record_send } };

	call_pool = (void *)sizeof(struct triton_call_t);
	default_ctx.tpd = &ctx;
	assert(!pthread_mutex_init(&serv.lock, NULL));
	spinlock_init(&threads_lock);
	spinlock_init(&ctx.lock);
	INIT_LIST_HEAD(&ctx.pending_calls);
	INIT_LIST_HEAD(&ctx.pending_timers);
	INIT_LIST_HEAD(&ctx.pending_handlers);
	INIT_LIST_HEAD(&serv.req_queue[0]);
	INIT_LIST_HEAD(&serv.req_queue[1]);

	assert(!rad_server_req_enter(&holders[0]));
	assert(!rad_server_req_enter(&holders[1]));
	assert(!rad_server_req_enter(&a.req));
	assert(!rad_server_req_enter(&b.req));
	assert(!rad_server_req_enter(&c.req));
	rad_server_req_exit(&holders[0]);
	rad_server_req_exit(&holders[1]);
	assert(serv.req_cnt == 2 && serv.queue_cnt == 1);

	/* A queued request completes while two other wakeups are pending. */
	rad_server_req_exit(&c.req);
	ctx_thread(&ctx);
	assert(a.sends == 1 && b.sends == 1 && c.sends == 0);

	/* A reply beats its own reserved wakeup. Hand the slot to the next
	 * request and still dispatch the neighbouring wakeup. */
	assert(!rad_server_req_enter(&c.req));
	rad_server_req_exit(&a.req);
	assert(!rad_server_req_enter(&a.req));
	rad_server_req_exit(&b.req);
	assert(!rad_server_req_enter(&b.req));
	rad_server_req_exit(&c.req);
	list_for_each_entry(call, &ctx.pending_calls, entry)
		assert(call->arg != &c.req);
	ctx_thread(&ctx);
	assert(a.sends == 2 && b.sends == 2 && c.sends == 0);
	assert(serv.req_cnt == 2 && serv.queue_cnt == 0);

	/* Cancelling one failed-server wakeup leaves the other retry intact. */
	assert(!rad_server_req_enter(&c.req));
	assert(!rad_server_req_enter(&d.req));
	rad_server_fail(&serv);
	rad_server_req_cancel(&d.req);
	ctx_thread(&ctx);
	assert(c.failures == 1 && d.failures == 0);
	rad_server_req_exit(&a.req);
	rad_server_req_exit(&b.req);
	assert(serv.req_cnt == 0 && serv.queue_cnt == 0);
	assert(list_empty(&ctx.pending_calls));
	test_limit_changes(&serv, &ctx);
	test_triton_calls(&ctx);
	puts("RADIUS queue safeguards: PASS");
	return 0;
}
