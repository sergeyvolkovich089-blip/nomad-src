/*
 * wayland-c: the parts of libwayland's C ABI that are C by nature —
 * variadic entry points, wl_list, wl_array, wl_signal_emit_mutable and
 * the log handlers. Everything else is Rust (src/), over the core.
 *
 * wl_list and wl_array follow upstream wayland-util.c (MIT,
 * Copyright © 2008-2011 Kristian Høgsberg, © 2011 Intel Corporation);
 * written here against the headers' documented semantics.
 */

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wayland-util.h"
#include "wayland-client-core.h"
#include "wayland-server-core.h"
#include "wayland-nomad.h"

/* A released array (libwayland's wayland-private.h value). */
#define WL_ARRAY_POISON_PTR ((void *)4)

/* libwayland's WL_CLOSURE_MAX_ARGS. */
#define WL_NOMAD_MAX_ARGS 20

void wl_nomad_set_errno(int value) {
	errno = value;
}

/* ------------------------------------------------------------------ */
/* wl_list                                                             */

WL_EXPORT void wl_list_init(struct wl_list *list) {
	list->prev = list;
	list->next = list;
}

WL_EXPORT void wl_list_insert(struct wl_list *list, struct wl_list *elm) {
	elm->prev = list;
	elm->next = list->next;
	list->next = elm;
	elm->next->prev = elm;
}

WL_EXPORT void wl_list_remove(struct wl_list *elm) {
	elm->prev->next = elm->next;
	elm->next->prev = elm->prev;
	elm->next = NULL;
	elm->prev = NULL;
}

WL_EXPORT int wl_list_length(const struct wl_list *list) {
	int count = 0;
	for (const struct wl_list *e = list->next; e != list; e = e->next)
		count++;
	return count;
}

WL_EXPORT int wl_list_empty(const struct wl_list *list) {
	return list->next == list;
}

WL_EXPORT void wl_list_insert_list(struct wl_list *list, struct wl_list *other) {
	if (wl_list_empty(other))
		return;
	other->next->prev = list;
	other->prev->next = list->next;
	list->next->prev = other->prev;
	list->next = other->next;
}

/* ------------------------------------------------------------------ */
/* wl_array                                                            */

WL_EXPORT void wl_array_init(struct wl_array *array) {
	memset(array, 0, sizeof *array);
}

WL_EXPORT void wl_array_release(struct wl_array *array) {
	free(array->data);
	array->data = WL_ARRAY_POISON_PTR;
}

WL_EXPORT void *wl_array_add(struct wl_array *array, size_t size) {
	size_t alloc = array->alloc > 0 ? array->alloc : 16;
	while (alloc < array->size + size) {
		if (alloc > SIZE_MAX / 2)
			return NULL;
		alloc *= 2;
	}
	if (array->alloc < alloc) {
		void *data = array->alloc > 0 ? realloc(array->data, alloc) : malloc(alloc);
		if (data == NULL)
			return NULL;
		array->data = data;
		array->alloc = alloc;
	}
	void *p = (char *)array->data + array->size;
	array->size += size;
	return p;
}

WL_EXPORT int wl_array_copy(struct wl_array *array, struct wl_array *source) {
	if (array->size < source->size) {
		if (!wl_array_add(array, source->size - array->size))
			return -1;
	} else {
		array->size = source->size;
	}
	if (source->size > 0)
		memcpy(array->data, source->data, source->size);
	return 0;
}

/* ------------------------------------------------------------------ */
/* wl_signal_emit_mutable: listeners may remove themselves, or others, */
/* while the signal runs (libwayland's cursor scheme).                 */

static void notify_noop(struct wl_listener *listener, void *data) {
	(void)listener;
	(void)data;
}

WL_EXPORT void wl_signal_emit_mutable(struct wl_signal *signal, void *data) {
	struct wl_listener cursor, end;
	wl_list_insert(&signal->listener_list, &cursor.link);
	cursor.notify = notify_noop;
	wl_list_insert(signal->listener_list.prev, &end.link);
	end.notify = notify_noop;
	while (cursor.link.next != &end.link) {
		struct wl_list *pos = cursor.link.next;
		struct wl_listener *l = wl_container_of(pos, l, link);
		wl_list_remove(&cursor.link);
		wl_list_insert(pos, &cursor.link);
		l->notify(l, data);
	}
	wl_list_remove(&cursor.link);
	wl_list_remove(&end.link);
}

/* ------------------------------------------------------------------ */
/* Logging                                                             */

static void log_stderr(const char *fmt, va_list ap) {
	vfprintf(stderr, fmt, ap);
}

static wl_log_func_t client_log = log_stderr;
static wl_log_func_t server_log = log_stderr;
/* The side whose call is running (set by the Rust layer). */
int wl_nomad_log_server_side;

WL_EXPORT void wl_log_set_handler_client(wl_log_func_t handler) {
	client_log = handler;
}

WL_EXPORT void wl_log_set_handler_server(wl_log_func_t handler) {
	server_log = handler;
}

static void call_log(wl_log_func_t f, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	f(fmt, ap);
	va_end(ap);
}

void wl_nomad_log(size_t len, const char *msg) {
	call_log(wl_nomad_log_server_side ? server_log : client_log, "%.*s\n", (int)len, msg);
}

/* ------------------------------------------------------------------ */
/* Variadic arguments → union wl_argument, by signature                */

/* Collects the arguments of `signature` (libwayland's format: an
 * optional leading version, '?' nullable marks, one letter each). */
static int collect(const char *signature, union wl_argument *args, va_list ap) {
	int n = 0;
	for (const char *c = signature; *c; c++) {
		switch (*c) {
		case 'i': args[n++].i = va_arg(ap, int32_t); break;
		case 'u': args[n++].u = va_arg(ap, uint32_t); break;
		case 'f': args[n++].f = va_arg(ap, wl_fixed_t); break;
		case 'h': args[n++].h = va_arg(ap, int32_t); break;
		case 's': args[n++].s = va_arg(ap, const char *); break;
		case 'o': args[n++].o = va_arg(ap, struct wl_object *); break;
		case 'n': args[n++].o = va_arg(ap, struct wl_object *); break;
		case 'a': args[n++].a = va_arg(ap, struct wl_array *); break;
		default: break; /* version digits, '?' */
		}
		if (n == WL_NOMAD_MAX_ARGS)
			break;
	}
	return n;
}

/* The interface of a proxy/resource: its wl_object comes first. */
struct object_head {
	const struct wl_interface *interface;
	const void *implementation;
	uint32_t id;
};

static const struct wl_interface *iface_of(void *object) {
	return ((struct object_head *)object)->interface;
}

WL_EXPORT struct wl_proxy *wl_proxy_marshal_flags(struct wl_proxy *proxy, uint32_t opcode,
		const struct wl_interface *interface, uint32_t version, uint32_t flags, ...) {
	union wl_argument args[WL_NOMAD_MAX_ARGS];
	va_list ap;
	va_start(ap, flags);
	collect(iface_of(proxy)->methods[opcode].signature, args, ap);
	va_end(ap);
	return wl_proxy_marshal_array_flags(proxy, opcode, interface, version, flags, args);
}

WL_EXPORT void wl_proxy_marshal(struct wl_proxy *proxy, uint32_t opcode, ...) {
	union wl_argument args[WL_NOMAD_MAX_ARGS];
	va_list ap;
	va_start(ap, opcode);
	collect(iface_of(proxy)->methods[opcode].signature, args, ap);
	va_end(ap);
	wl_proxy_marshal_array(proxy, opcode, args);
}

WL_EXPORT struct wl_proxy *wl_proxy_marshal_constructor(struct wl_proxy *proxy, uint32_t opcode,
		const struct wl_interface *interface, ...) {
	union wl_argument args[WL_NOMAD_MAX_ARGS];
	va_list ap;
	va_start(ap, interface);
	collect(iface_of(proxy)->methods[opcode].signature, args, ap);
	va_end(ap);
	return wl_proxy_marshal_array_constructor(proxy, opcode, args, interface);
}

WL_EXPORT struct wl_proxy *wl_proxy_marshal_constructor_versioned(struct wl_proxy *proxy, uint32_t opcode,
		const struct wl_interface *interface, uint32_t version, ...) {
	union wl_argument args[WL_NOMAD_MAX_ARGS];
	va_list ap;
	va_start(ap, version);
	collect(iface_of(proxy)->methods[opcode].signature, args, ap);
	va_end(ap);
	return wl_proxy_marshal_array_constructor_versioned(proxy, opcode, args, interface, version);
}

WL_EXPORT void wl_resource_post_event(struct wl_resource *resource, uint32_t opcode, ...) {
	union wl_argument args[WL_NOMAD_MAX_ARGS];
	va_list ap;
	va_start(ap, opcode);
	collect(iface_of(resource)->events[opcode].signature, args, ap);
	va_end(ap);
	wl_resource_post_event_array(resource, opcode, args);
}

WL_EXPORT void wl_resource_queue_event(struct wl_resource *resource, uint32_t opcode, ...) {
	union wl_argument args[WL_NOMAD_MAX_ARGS];
	va_list ap;
	va_start(ap, opcode);
	collect(iface_of(resource)->events[opcode].signature, args, ap);
	va_end(ap);
	wl_resource_queue_event_array(resource, opcode, args);
}

/* Rust: posts an already formatted message. */
void wl_nomad_resource_post_error(struct wl_resource *resource, uint32_t code, const char *msg);

WL_EXPORT void wl_resource_post_error_vargs(struct wl_resource *resource, uint32_t code,
		const char *msg, va_list argp) {
	char buffer[128];
	vsnprintf(buffer, sizeof buffer, msg, argp);
	wl_nomad_resource_post_error(resource, code, buffer);
}

WL_EXPORT void wl_resource_post_error(struct wl_resource *resource, uint32_t code, const char *msg, ...) {
	va_list ap;
	va_start(ap, msg);
	wl_resource_post_error_vargs(resource, code, msg, ap);
	va_end(ap);
}

/* Rust: posts wl_display.error(implementation) on the client's display. */
void wl_nomad_client_post_implementation_error(struct wl_client *client, const char *msg);

WL_EXPORT void wl_client_post_implementation_error(struct wl_client *client, const char *msg, ...) {
	char buffer[128];
	va_list ap;
	va_start(ap, msg);
	vsnprintf(buffer, sizeof buffer, msg, ap);
	va_end(ap);
	wl_nomad_client_post_implementation_error(client, buffer);
}
