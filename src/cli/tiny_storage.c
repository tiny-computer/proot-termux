/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * This file is part of PRoot (Tiny Container fork).
 *
 * TinyStorage: listen on a Unix domain socket for dynamic
 * external-storage bind/unbind requests sent by the Android
 * TinyStorage service, and apply them from the main event loop.
 *
 * Protocol (binary, fixed-size struct), kept in sync with
 * app/src/main/cpp/tiny_storage_jni.c:
 *
 *   struct storage_msg {
 *       uint8_t action;             // 'A' = add, 'R' = remove
 *       char    path[SM_PATH_MAX];  // host device path
 *       char    name[SM_NAME_MAX];  // mount name under /mnt/
 *   };
 */

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include "cli/note.h"
#include "cli/tiny_storage.h"
#include "path/binding.h"
#include "path/path.h"
#include "path/temp.h"

#define SM_PATH_MAX 512
#define SM_NAME_MAX 128

typedef struct {
	uint8_t action;
	char    path[SM_PATH_MAX];
	char    name[SM_NAME_MAX];
} storage_msg_t;

typedef char storage_msg_size_check[sizeof(storage_msg_t) == 1 + SM_PATH_MAX + SM_NAME_MAX ? 1 : -1];

#define STORAGE_QUEUE_CAPACITY 16

static bool enabled;
static bool listener_started;
static Tracee *main_tracee;
static pthread_t main_thread;
static char storage_socket_path[PATH_MAX];

static pthread_mutex_t queue_lock = PTHREAD_MUTEX_INITIALIZER;
static storage_msg_t queue[STORAGE_QUEUE_CAPACITY];
static size_t queue_head;
static size_t queue_count;

/**
 * Queue a message and wake up the main event loop.  Runs in the
 * listener thread, so it must not call talloc or touch tracee state.
 */
static void storage_enqueue_and_wake(const storage_msg_t *msg)
{
	pthread_mutex_lock(&queue_lock);
	if (queue_count >= STORAGE_QUEUE_CAPACITY) {
		pthread_mutex_unlock(&queue_lock);
		return;
	}
	queue[(queue_head + queue_count) % STORAGE_QUEUE_CAPACITY] = *msg;
	queue_count++;
	pthread_mutex_unlock(&queue_lock);

	/* The event loop installs SIGALRM without SA_RESTART to wake up
	 * from waitpid(2).  A signal sent just before waitpid(2) is
	 * entered could be consumed too early, so keep waking it up
	 * while the message is still queued. */
	while (1) {
		pthread_mutex_lock(&queue_lock);
		if (queue_count == 0) {
			pthread_mutex_unlock(&queue_lock);
			break;
		}
		pthread_mutex_unlock(&queue_lock);

		pthread_kill(main_thread, SIGALRM);

		struct timespec delay = { .tv_sec = 0, .tv_nsec = 100 * 1000 * 1000 };
		nanosleep(&delay, NULL);
	}
}

static void *storage_listen_thread(void *arg UNUSED)
{
	const char *socket_path = storage_socket_path;
	struct sockaddr_un addr;
	int server;

	server = socket(AF_UNIX, SOCK_STREAM, 0);
	if (server < 0)
		return NULL;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	if (strlen(socket_path) >= sizeof(addr.sun_path)) {
		close(server);
		return NULL;
	}
	strcpy(addr.sun_path, socket_path);

	unlink(socket_path);
	if (bind(server, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
		close(server);
		return NULL;
	}
	chmod(socket_path, 0666);

	if (listen(server, 5) < 0) {
		unlink(socket_path);
		close(server);
		return NULL;
	}

	for (;;) {
		int client = accept(server, NULL, NULL);
		if (client < 0) {
			if (errno == EINTR)
				continue;
			break;
		}

		for (;;) {
			storage_msg_t msg;
			size_t received = 0;

			while (received < sizeof(msg)) {
				ssize_t n = read(client, (char *) &msg + received,
						sizeof(msg) - received);
				if (n < 0) {
					if (errno == EINTR)
						continue;
					received = 0;
					break;
				}
				if (n == 0) {
					received = 0;
					break;
				}
				received += (size_t) n;
			}

			if (received < sizeof(msg))
				break;

			storage_enqueue_and_wake(&msg);
		}

		close(client);
	}

	close(server);
	unlink(socket_path);
	return NULL;
}

static void storage_apply(const storage_msg_t *msg)
{
	char name[SM_NAME_MAX];
	char path[SM_PATH_MAX];
	char guest[PATH_MAX];
	char host[PATH_MAX];
	char placeholder[PATH_MAX];
	const char *root;

	if (memchr(msg->name, '\0', sizeof(msg->name)) == NULL
	    || memchr(msg->path, '\0', sizeof(msg->path)) == NULL)
		return;
	strcpy(name, msg->name);
	strcpy(path, msg->path);

	if (name[0] == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0
	    || strchr(name, '/') != NULL)
		return;
	if (snprintf(guest, sizeof(guest), "/mnt/%s", name) >= (int) sizeof(guest))
		return;

	if (main_tracee == NULL || main_tracee->fs == NULL)
		return;

	root = get_root(main_tracee);
	if (root == NULL)
		return;
	if (snprintf(placeholder, sizeof(placeholder), "%s%s", root, guest)
	    >= (int) sizeof(placeholder))
		return;

	if (msg->action == 'A') {
		Binding *binding;

		if (realpath(path, host) == NULL) {
			note(main_tracee, WARNING, SYSTEM,
				"storage: realpath(%s) failed", path);
			return;
		}

		/* Create a placeholder directory in the guest rootfs so
		 * the mount point shows up in directory listings.  */
		if (mkdir(placeholder, 0) < 0 && errno != EEXIST)
			note(main_tracee, WARNING, SYSTEM,
				"storage: can't create %s", placeholder);

		binding = insort_binding3(main_tracee,
			(TALLOC_CTX *) (main_tracee->life_context != NULL
				? main_tracee->life_context : main_tracee->fs),
			host, guest);
		if (binding == NULL) {
			note(main_tracee, WARNING, SYSTEM,
				"storage: can't bind %s", path);
			return;
		}

		note(main_tracee, INFO, USER, "storage: bind %s -> %s", host, guest);
	}
	else if (msg->action == 'R') {
		Binding *binding;
		Binding *found = NULL;

		if (main_tracee->fs->bindings.guest != NULL) {
			for (binding = CIRCLEQ_FIRST(main_tracee->fs->bindings.guest);
			     binding != (void *) main_tracee->fs->bindings.guest;
			     binding = CIRCLEQ_NEXT(binding, link.guest)) {
				if (strcmp(binding->guest.path, guest) == 0) {
					found = binding;
					break;
				}
			}
		}

		if (found != NULL) {
			free_binding(main_tracee, found);
			note(main_tracee, INFO, USER, "storage: unbind %s", guest);
		}
		rmdir(placeholder);
	}
}

void tiny_storage_enable(Tracee *tracee)
{
	main_tracee = tracee;
	enabled = true;
	note(tracee, INFO, USER, "--tiny-storage requested");
}

bool tiny_storage_is_enabled(void)
{
	return enabled;
}

void tiny_storage_start_listener(void)
{
	pthread_t thread;

	if (!enabled || listener_started)
		return;

	/* Resolve the temporary directory here, on the main thread: it
	 * may allocate with talloc, which isn't thread-safe.  */
	if (snprintf(storage_socket_path, sizeof(storage_socket_path),
		     "%s/.tiny.storage", get_temp_directory()) >= (int) sizeof(storage_socket_path)) {
		note(main_tracee, WARNING, SYSTEM,
			"--tiny-storage: socket path too long");
		return;
	}

	listener_started = true;
	main_thread = pthread_self();

	if (pthread_create(&thread, NULL, storage_listen_thread, NULL) != 0) {
		listener_started = false;
		note(main_tracee, WARNING, SYSTEM,
			"--tiny-storage: pthread_create() failed");
		return;
	}
	pthread_detach(thread);
	note(main_tracee, INFO, USER, "--tiny-storage: socket listener started");
}

void tiny_storage_process_pending(void)
{
	if (!enabled || !listener_started)
		return;

	for (;;) {
		storage_msg_t msg;

		pthread_mutex_lock(&queue_lock);
		if (queue_count == 0) {
			pthread_mutex_unlock(&queue_lock);
			return;
		}
		msg = queue[queue_head];
		queue_head = (queue_head + 1) % STORAGE_QUEUE_CAPACITY;
		queue_count--;
		pthread_mutex_unlock(&queue_lock);

		storage_apply(&msg);
	}
}
