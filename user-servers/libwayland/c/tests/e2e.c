/*
 * End to end, in C, against the stock headers and wayland-scanner
 * output: a compositor (wl_compositor + wl_shm) and a client in one
 * thread over the host kernel model. Called from the Rust test
 * `c_end_to_end`; returns 0, or the number of the failed check.
 */
#include <errno.h>
#include <stdint.h>
#include <string.h>

#include "wayland-server.h"
#include "wayland-server-protocol.h"
#include "wayland-client.h"
#include "wayland-client-protocol.h"
#include "wayland-nomad.h"

/* Host-test hooks (src/lib.rs, `host`). */
struct wl_display *wl_nomad_host_connect(struct wl_display *server);
int wl_nomad_host_frame(struct wl_display *client, unsigned order, void **data);

#include <stdio.h>
#define CHECK(n, cond) do { if (!(cond)) { fprintf(stderr, "e2e: check %d failed: %s\n", (n), #cond); return (n); } } while (0)

/* ---- compositor ---- */

struct comp {
	int surfaces;
	int commits;
	uint32_t seen_pixel;
	int32_t seen_width;
	struct wl_resource *attached;
	int client_destroyed;
	struct wl_listener client_destroy;
	struct wl_listener client_created;
};

static void surface_destroy(struct wl_client *c, struct wl_resource *r) {
	wl_resource_destroy(r);
}

static void surface_attach(struct wl_client *c, struct wl_resource *r,
		struct wl_resource *buffer, int32_t x, int32_t y) {
	struct comp *comp = wl_resource_get_user_data(r);
	comp->attached = buffer;
}

static void surface_damage(struct wl_client *c, struct wl_resource *r,
		int32_t x, int32_t y, int32_t w, int32_t h) {}

static void surface_frame(struct wl_client *c, struct wl_resource *r, uint32_t id) {
	struct wl_resource *cb = wl_resource_create(c, &wl_callback_interface, 1, id);
	wl_callback_send_done(cb, 1234);
	wl_resource_destroy(cb);
}

static void surface_commit(struct wl_client *c, struct wl_resource *r) {
	struct comp *comp = wl_resource_get_user_data(r);
	struct wl_shm_buffer *b = wl_shm_buffer_get(comp->attached);
	if (b) {
		wl_shm_buffer_begin_access(b);
		comp->seen_pixel = ((uint32_t *)wl_shm_buffer_get_data(b))[17];
		comp->seen_width = wl_shm_buffer_get_width(b);
		wl_shm_buffer_end_access(b);
		wl_buffer_send_release(comp->attached);
	}
	comp->commits++;
}

static void surface_set_buffer_scale(struct wl_client *c, struct wl_resource *r, int32_t scale) {
	if (scale < 1)
		wl_resource_post_error(r, WL_SURFACE_ERROR_INVALID_SCALE, "scale %d is not positive", scale);
}

static const struct wl_surface_interface surface_impl = {
	.destroy = surface_destroy,
	.attach = surface_attach,
	.damage = surface_damage,
	.frame = surface_frame,
	.commit = surface_commit,
	.set_buffer_scale = surface_set_buffer_scale,
};

static void compositor_create_surface(struct wl_client *c, struct wl_resource *r, uint32_t id) {
	struct comp *comp = wl_resource_get_user_data(r);
	struct wl_resource *s = wl_resource_create(c, &wl_surface_interface, wl_resource_get_version(r), id);
	wl_resource_set_implementation(s, &surface_impl, comp, NULL);
	comp->surfaces++;
}

static const struct wl_compositor_interface compositor_impl = {
	.create_surface = compositor_create_surface,
};

static void bind_compositor(struct wl_client *c, void *data, uint32_t version, uint32_t id) {
	struct wl_resource *r = wl_resource_create(c, &wl_compositor_interface, version, id);
	wl_resource_set_implementation(r, &compositor_impl, data, NULL);
}

static void on_client_destroy(struct wl_listener *l, void *data) {
	struct comp *comp = wl_container_of(l, comp, client_destroy);
	comp->client_destroyed++;
}

static void on_client_created(struct wl_listener *l, void *data) {
	struct comp *comp = wl_container_of(l, comp, client_created);
	comp->client_destroy.notify = on_client_destroy;
	wl_client_add_destroy_listener(data, &comp->client_destroy);
}

/* ---- client ---- */

struct app {
	struct wl_compositor *compositor;
	struct wl_shm *shm;
	int formats;
	int frame_done;
	uint32_t frame_time;
	int released;
};

static void registry_global(void *data, struct wl_registry *reg, uint32_t name,
		const char *iface, uint32_t version) {
	struct app *app = data;
	if (strcmp(iface, wl_compositor_interface.name) == 0)
		app->compositor = wl_registry_bind(reg, name, &wl_compositor_interface, 4);
	else if (strcmp(iface, wl_shm_interface.name) == 0)
		app->shm = wl_registry_bind(reg, name, &wl_shm_interface, 1);
}

static void registry_global_remove(void *data, struct wl_registry *reg, uint32_t name) {}

static const struct wl_registry_listener registry_listener = {
	registry_global, registry_global_remove,
};

static void shm_format(void *data, struct wl_shm *shm, uint32_t format) {
	((struct app *)data)->formats++;
}

static const struct wl_shm_listener shm_listener = { shm_format };

static void frame_done(void *data, struct wl_callback *cb, uint32_t time) {
	struct app *app = data;
	app->frame_done++;
	app->frame_time = time;
	wl_callback_destroy(cb);
}

static const struct wl_callback_listener frame_listener = { frame_done };

static void buffer_release(void *data, struct wl_buffer *b) {
	((struct app *)data)->released++;
}

static const struct wl_buffer_listener buffer_listener = { buffer_release };

int wl_nomad_c_end_to_end(void) {
	struct comp comp = {0};
	struct app app = {0};

	struct wl_display *server = wl_display_create();
	CHECK(1, server != NULL);
	CHECK(2, wl_display_init_shm(server) == 0);
	CHECK(3, wl_global_create(server, &wl_compositor_interface, 6, &comp, bind_compositor) != NULL);
	comp.client_created.notify = on_client_created;
	wl_display_add_client_created_listener(server, &comp.client_created);

	struct wl_display *display = wl_nomad_host_connect(server);
	CHECK(4, display != NULL);
	struct wl_registry *registry = wl_display_get_registry(display);
	wl_registry_add_listener(registry, &registry_listener, &app);
	int rt = wl_display_roundtrip(display);
	if (rt < 0) fprintf(stderr, "e2e: roundtrip error %d\n", wl_display_get_error(display));
	CHECK(5, rt >= 0);
	CHECK(6, app.compositor != NULL && app.shm != NULL);
	CHECK(7, wl_proxy_get_version((struct wl_proxy *)app.compositor) == 4);
	wl_shm_add_listener(app.shm, &shm_listener, &app);

	struct wl_surface *surface = wl_compositor_create_surface(app.compositor);
	CHECK(8, surface != NULL);

	void *pixels;
	int fd = wl_nomad_host_frame(display, 1, &pixels); /* 2 pages */
	CHECK(9, fd >= 0x40000000);
	((uint32_t *)pixels)[17] = 0x00abcdef;
	struct wl_shm_pool *pool = wl_shm_create_pool(app.shm, fd, 8192);
	struct wl_buffer *buffer = wl_shm_pool_create_buffer(pool, 0, 16, 16, 64, WL_SHM_FORMAT_XRGB8888);
	wl_buffer_add_listener(buffer, &buffer_listener, &app);
	wl_shm_pool_destroy(pool);
	CHECK(10, wl_nomad_fd_close(fd) == 0);

	wl_surface_attach(surface, buffer, 0, 0);
	struct wl_callback *cb = wl_surface_frame(surface);
	wl_callback_add_listener(cb, &frame_listener, &app);
	wl_surface_commit(surface);
	CHECK(11, wl_display_roundtrip(display) >= 0);

	CHECK(12, app.formats == 2);
	CHECK(13, comp.surfaces == 1 && comp.commits == 1);
	CHECK(14, comp.seen_pixel == 0x00abcdef && comp.seen_width == 16);
	CHECK(15, app.frame_done == 1 && app.frame_time == 1234);
	CHECK(16, app.released == 1);

	struct wl_callback *sync = wl_display_sync(display);
	CHECK(22, sync != NULL);
	wl_callback_add_listener(sync, &frame_listener, &app);
	CHECK(23, wl_display_prepare_read(display) == 0);
	CHECK(24, wl_display_read_events(display) == 0);
	errno = 0;
	CHECK(25, wl_display_prepare_read(display) == -1 && errno == EAGAIN);
	CHECK(26, wl_display_dispatch_pending(display) > 0 && app.frame_done == 2);

	/* A protocol error kills the connection with the right details. */
	wl_surface_set_buffer_scale(surface, 0);
	errno = 0;
	CHECK(17, wl_display_roundtrip(display) == -1);
	CHECK(18, errno == EPROTO && wl_display_get_error(display) == EPROTO);
	const struct wl_interface *iface = NULL;
	uint32_t id = 0;
	CHECK(19, wl_display_get_protocol_error(display, &iface, &id) == WL_SURFACE_ERROR_INVALID_SCALE);
	CHECK(20, iface == &wl_surface_interface && id == wl_proxy_get_id((struct wl_proxy *)surface));
	CHECK(21, comp.client_destroyed == 1);

	wl_buffer_destroy(buffer);
	wl_surface_destroy(surface);
	wl_display_disconnect(display);
	wl_display_destroy(server);
	return 0;
}
