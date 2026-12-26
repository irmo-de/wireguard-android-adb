/* SPDX-License-Identifier: Apache-2.0
 *
 * Exposes the local adbd on the address(es) of a WireGuard tunnel, and nowhere else.
 *
 *     wg-adb-listener LISTEN_PORT ADBD_PORT RECEIVER ADDRESS...
 *
 * adbd itself can only listen on all interfaces or on loopback. So it is told to use loopback, and
 * this daemon relays ADDRESS:LISTEN_PORT to 127.0.0.1:ADBD_PORT. The bytes are not interpreted;
 * authentication remains entirely between the adb client and adbd.
 *
 * A listener only exists while a point-to-point interface (tun or wireguard) owns the address, and it
 * is bound to that interface as well as to the address. Without the former, Linux would also accept
 * packets for the tunnel address that arrive over Wi-Fi or mobile data. Address changes arrive over
 * netlink, so there is no polling while idle. The daemon exits once the addresses have been gone for a while.
 *
 * Whenever the set of connected computers changes, their IP addresses are sent to the broadcast receiver
 * RECEIVER of the app (package/class), which works even if the app's process is gone by then.
 */

#include <android/log.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <linux/capability.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TAG "WireGuard/AdbListener"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

enum {
	MAX_ADDRESSES = 16,
	MAX_CONNECTIONS = 32,
	RELAY_BUFFER = 64 * 1024,
	EXIT_AFTER_ABSENT_SEC = 60,
	ADBD_CONNECT_ATTEMPTS = 20,
	ADBD_CONNECT_DELAY_US = 250 * 1000,
	REPORT_DELAY_US = 500 * 1000,
	SHELL_UID = 2000, /* AID_SHELL, the user adbd runs as */
	INET_GID = 3003, /* AID_INET */
};

struct listener {
	int family;
	union {
		struct in_addr v4;
		struct in6_addr v6;
	} addr;
	const char *text;
	unsigned int ifindex;
	int fd;
};

struct connection {
	bool used;
	int client;
	int listener;
	char peer[INET6_ADDRSTRLEN];
};

struct pipe_state {
	char *buf;
	size_t start, end;
	bool eof, done;
};

static struct listener listeners[MAX_ADDRESSES];
static int num_listeners;
static struct connection connections[MAX_CONNECTIONS];
static pthread_mutex_t connections_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t connections_changed = PTHREAD_COND_INITIALIZER;
static unsigned int connections_generation = 1;
static const char *receiver;
static uint16_t listen_port, adbd_port;

static time_t now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_BOOTTIME, &ts);
	return ts.tv_sec;
}

static void write_file(const char *path, const char *value)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	if (fd < 0)
		return;
	if (write(fd, value, strlen(value)) < 0)
		LOGI("Unable to write %s: %s", path, strerror(errno));
	close(fd);
}

/* Android kills or freezes the whole cgroup of an app together with the app, so leave it. */
static void detach_from_app(void)
{
	static const char *const cgroups[] = { "/sys/fs/cgroup/cgroup.procs", "/dev/cg2_bpf/cgroup.procs", "/acct/cgroup.procs" };
	char pid[16];

	snprintf(pid, sizeof(pid), "%d", getpid());
	for (size_t i = 0; i < sizeof(cgroups) / sizeof(cgroups[0]); ++i)
		write_file(cgroups[i], pid);
	write_file("/proc/self/oom_score_adj", "-900");
}

/* Root is not needed beyond this point, apart from CAP_NET_RAW for SO_BINDTODEVICE on older kernels. */
static bool drop_privileges(void)
{
	struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct data[2] = { 0 };
	const gid_t groups[] = { INET_GID };

	if (getuid() != 0)
		return true;
	data[0].permitted = data[0].effective = 1U << CAP_NET_RAW;
	if (prctl(PR_SET_KEEPCAPS, 1) || setgroups(1, groups) || setresgid(SHELL_UID, SHELL_UID, SHELL_UID) ||
	    setresuid(SHELL_UID, SHELL_UID, SHELL_UID) || syscall(__NR_capset, &header, data)) {
		LOGE("Unable to drop privileges: %s", strerror(errno));
		return false;
	}
	return true;
}

static bool matches(const struct listener *l, const struct ifaddrs *ifa)
{
	if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != l->family)
		return false;
	if (!(ifa->ifa_flags & IFF_UP) || !(ifa->ifa_flags & IFF_POINTOPOINT))
		return false;
	if (l->family == AF_INET)
		return !memcmp(&((struct sockaddr_in *)ifa->ifa_addr)->sin_addr, &l->addr.v4, sizeof(l->addr.v4));
	return !memcmp(&((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr, &l->addr.v6, sizeof(l->addr.v6));
}

static int open_listener(const struct listener *l, const struct ifaddrs *ifa)
{
	const int one = 1;
	struct sockaddr_storage ss = { 0 };
	socklen_t len;
	int fd;

	if (l->family == AF_INET) {
		len = sizeof(struct sockaddr_in);
		memcpy(&ss, ifa->ifa_addr, len);
		((struct sockaddr_in *)&ss)->sin_port = htons(listen_port);
	} else {
		len = sizeof(struct sockaddr_in6);
		memcpy(&ss, ifa->ifa_addr, len);
		((struct sockaddr_in6 *)&ss)->sin6_port = htons(listen_port);
	}

	fd = socket(l->family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return -1;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    (l->family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one))) ||
	    setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifa->ifa_name, strlen(ifa->ifa_name) + 1) ||
	    bind(fd, (struct sockaddr *)&ss, len) || listen(fd, 8)) {
		const int saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

static void close_listener(const int index)
{
	struct listener *l = &listeners[index];

	if (l->fd < 0)
		return;
	LOGI("No longer listening on %s port %u", l->text, listen_port);
	close(l->fd);
	l->fd = -1;
	pthread_mutex_lock(&connections_lock);
	for (int i = 0; i < MAX_CONNECTIONS; ++i) {
		if (connections[i].used && connections[i].listener == index)
			shutdown(connections[i].client, SHUT_RDWR);
	}
	pthread_mutex_unlock(&connections_lock);
}

/* Makes the listeners match the current interfaces. */
static void sync_listeners(bool *any_present, bool *all_listening)
{
	struct ifaddrs *ifaddrs = NULL;

	*any_present = false;
	*all_listening = true;
	if (getifaddrs(&ifaddrs)) {
		LOGE("getifaddrs: %s", strerror(errno));
		*any_present = true;
		*all_listening = false;
		return;
	}
	for (int i = 0; i < num_listeners; ++i) {
		struct listener *l = &listeners[i];
		const struct ifaddrs *ifa = ifaddrs;
		unsigned int ifindex;

		while (ifa && !matches(l, ifa))
			ifa = ifa->ifa_next;
		ifindex = ifa ? if_nametoindex(ifa->ifa_name) : 0;
		if (!ifindex) {
			close_listener(i);
			continue;
		}
		*any_present = true;
		if (l->fd >= 0 && l->ifindex == ifindex)
			continue;
		close_listener(i);
		l->fd = open_listener(l, ifa);
		if (l->fd < 0) {
			LOGE("Unable to listen on %s port %u: %s", l->text, listen_port, strerror(errno));
			*all_listening = false;
			continue;
		}
		l->ifindex = ifindex;
		LOGI("Listening on %s port %u (%s)", l->text, listen_port, ifa->ifa_name);
	}
	freeifaddrs(ifaddrs);
}

static int connect_adbd(void)
{
	const struct sockaddr_in sin = {
		.sin_family = AF_INET,
		.sin_port = htons(adbd_port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};

	/* adbd may be in the middle of a restart. */
	for (int i = 0; i < ADBD_CONNECT_ATTEMPTS; ++i) {
		const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

		if (fd < 0)
			break;
		if (!connect(fd, (const struct sockaddr *)&sin, sizeof(sin)))
			return fd;
		close(fd);
		usleep(ADBD_CONNECT_DELAY_US);
	}
	return -1;
}

static bool would_block(void)
{
	return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

/* Moves what can be moved from one socket to the other. Returns false on a connection error. */
static bool pump(struct pipe_state *p, const int from, const int to)
{
	ssize_t n;

	if (p->done)
		return true;
	if (p->start == p->end && !p->eof) {
		n = recv(from, p->buf, RELAY_BUFFER, 0);
		if (n < 0)
			return would_block();
		p->start = 0;
		p->end = n;
		p->eof = !n;
	}
	if (p->start < p->end) {
		n = send(to, p->buf + p->start, p->end - p->start, MSG_NOSIGNAL);
		if (n < 0)
			return would_block();
		p->start += n;
	}
	if (p->start == p->end && p->eof) {
		shutdown(to, SHUT_WR);
		p->done = true;
	}
	return true;
}

static short events_for(const struct pipe_state *in, const struct pipe_state *out)
{
	short events = 0;

	if (!in->eof && in->start == in->end)
		events |= POLLIN;
	if (out->start < out->end)
		events |= POLLOUT;
	return events;
}

static void relay(const int client, const int adbd)
{
	struct pipe_state up = { .buf = malloc(RELAY_BUFFER) }, down = { .buf = malloc(RELAY_BUFFER) };

	if (!up.buf || !down.buf)
		goto out;
	fcntl(client, F_SETFL, O_NONBLOCK);
	fcntl(adbd, F_SETFL, O_NONBLOCK);
	while (!up.done || !down.done) {
		struct pollfd fds[2] = {
			{ .fd = client, .events = events_for(&up, &down) },
			{ .fd = adbd, .events = events_for(&down, &up) },
		};

		if (poll(fds, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if ((fds[0].revents | fds[1].revents) & (POLLERR | POLLHUP | POLLNVAL)) {
			/* Both directions of one side are gone. Deliver what is still readable, then give up. */
			while (pump(&up, client, adbd) && up.start == up.end && !up.done && up.end)
				up.start = up.end = 0;
			while (pump(&down, adbd, client) && down.start == down.end && !down.done && down.end)
				down.start = down.end = 0;
			break;
		}
		if (!pump(&up, client, adbd) || !pump(&down, adbd, client))
			break;
	}
out:
	free(up.buf);
	free(down.buf);
}

static void *serve(void *arg)
{
	struct connection *c = arg;
	const int one = 1, idle = 120, interval = 15, count = 4;
	const int adbd = connect_adbd();

	if (adbd < 0) {
		LOGE("adbd is not reachable on 127.0.0.1:%u; is USB debugging enabled?", adbd_port);
	} else {
		setsockopt(adbd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		setsockopt(c->client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		/* Get rid of peers that vanished, without waking up the radio all the time. */
		setsockopt(c->client, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
		setsockopt(c->client, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
		setsockopt(c->client, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
		setsockopt(c->client, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count));
		relay(c->client, adbd);
		close(adbd);
	}
	pthread_mutex_lock(&connections_lock);
	close(c->client);
	c->used = false;
	++connections_generation;
	pthread_cond_signal(&connections_changed);
	pthread_mutex_unlock(&connections_lock);
	return NULL;
}

/* Lists the distinct addresses of the connected computers, separated by commas. */
static void list_peers(char *out, const size_t len)
{
	size_t used = 0;

	out[0] = '\0';
	for (int i = 0; i < MAX_CONNECTIONS; ++i) {
		bool seen = !connections[i].used;

		for (int j = 0; j < i && !seen; ++j)
			seen = connections[j].used && !strcmp(connections[i].peer, connections[j].peer);
		if (!seen)
			used += snprintf(out + used, len - used, "%s%s", used ? "," : "", connections[i].peer);
	}
}

static void send_report(const char *peers)
{
	/* An empty argument would be lost on the way. */
	const char *const args[] = { "cmd", "activity", "broadcast", "--user", "0", "--include-stopped-packages", "-n", receiver,
				     "--es", "clients", *peers ? peers : "none", NULL };
	const pid_t pid = fork();
	int status = -1;

	if (!pid) {
		execv("/system/bin/cmd", (char *const *)args);
		_exit(127);
	}
	if (pid < 0 || waitpid(pid, &status, 0) < 0 || status)
		LOGE("Unable to report the connections to the app (status %d)", status);
}

static void *report_connections(void *arg)
{
	char last[MAX_CONNECTIONS * (INET6_ADDRSTRLEN + 1)] = "unknown", peers[sizeof(last)];
	unsigned int reported = 0;

	(void)arg;
	for (;;) {
		pthread_mutex_lock(&connections_lock);
		while (reported == connections_generation)
			pthread_cond_wait(&connections_changed, &connections_lock);
		pthread_mutex_unlock(&connections_lock);
		usleep(REPORT_DELAY_US);
		pthread_mutex_lock(&connections_lock);
		reported = connections_generation;
		list_peers(peers, sizeof(peers));
		pthread_mutex_unlock(&connections_lock);
		if (!strcmp(peers, last))
			continue;
		strcpy(last, peers);
		send_report(peers);
	}
	return NULL;
}

static void accept_connection(const int index)
{
	struct connection *c = NULL;
	pthread_t thread;
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);
	const int client = accept4(listeners[index].fd, (struct sockaddr *)&ss, &len, SOCK_CLOEXEC);

	if (client < 0) {
		if (!would_block() && errno != ECONNABORTED) {
			LOGE("accept: %s", strerror(errno));
			usleep(100 * 1000);
		}
		return;
	}
	pthread_mutex_lock(&connections_lock);
	for (int i = 0; i < MAX_CONNECTIONS && !c; ++i) {
		if (!connections[i].used)
			c = &connections[i];
	}
	if (c) {
		*c = (struct connection){ .used = true, .client = client, .listener = index };
		inet_ntop(ss.ss_family, ss.ss_family == AF_INET ? (void *)&((struct sockaddr_in *)&ss)->sin_addr :
			  (void *)&((struct sockaddr_in6 *)&ss)->sin6_addr, c->peer, sizeof(c->peer));
		++connections_generation;
		pthread_cond_signal(&connections_changed);
	}
	pthread_mutex_unlock(&connections_lock);
	if (!c) {
		LOGE("Too many connections");
		close(client);
		return;
	}
	if (pthread_create(&thread, NULL, serve, c)) {
		pthread_mutex_lock(&connections_lock);
		c->used = false;
		++connections_generation;
		close(client);
		pthread_mutex_unlock(&connections_lock);
		return;
	}
	pthread_detach(thread);
}

static int open_netlink(void)
{
	const struct sockaddr_nl snl = {
		.nl_family = AF_NETLINK,
		.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
	};
	const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);

	if (fd >= 0 && bind(fd, (const struct sockaddr *)&snl, sizeof(snl))) {
		close(fd);
		return -1;
	}
	return fd;
}

static bool parse_port(const char *text, uint16_t *port)
{
	char *end;
	const long value = strtol(text, &end, 10);

	if (*end || value < 1 || value > 65535)
		return false;
	*port = value;
	return true;
}

int main(int argc, char *argv[])
{
	time_t absent_since;
	pthread_t reporter;
	int netlink, retry_ms = 1000;

	if (argc < 5 || argc - 4 > MAX_ADDRESSES || !parse_port(argv[1], &listen_port) || !parse_port(argv[2], &adbd_port)) {
		fprintf(stderr, "Usage: %s LISTEN_PORT ADBD_PORT RECEIVER ADDRESS...\n", argv[0]);
		return 1;
	}
	receiver = argv[3];
	for (int i = 4; i < argc; ++i) {
		struct listener *l = &listeners[num_listeners++];

		l->fd = -1;
		l->text = argv[i];
		l->family = strchr(argv[i], ':') ? AF_INET6 : AF_INET;
		if (inet_pton(l->family, argv[i], &l->addr) != 1) {
			fprintf(stderr, "Invalid address: %s\n", argv[i]);
			return 1;
		}
	}
	netlink = open_netlink();
	if (netlink < 0) {
		perror("netlink");
		return 1;
	}
	if (daemon(0, 0)) {
		perror("daemon");
		return 1;
	}
	signal(SIGPIPE, SIG_IGN);
	detach_from_app();
	if (!drop_privileges())
		return 1;
	if (pthread_create(&reporter, NULL, report_connections, NULL))
		LOGE("Unable to start the reporter");

	absent_since = now();
	for (;;) {
		struct pollfd fds[MAX_ADDRESSES + 1];
		bool any_present, all_listening;
		int timeout = -1;

		sync_listeners(&any_present, &all_listening);
		if (any_present)
			absent_since = 0;
		else if (!absent_since)
			absent_since = now();
		if (absent_since) {
			const time_t left = absent_since + EXIT_AFTER_ABSENT_SEC - now();

			if (left <= 0) {
				LOGI("Tunnel is gone, exiting");
				return 0;
			}
			timeout = left * 1000;
		}
		if (!all_listening) {
			timeout = retry_ms;
			retry_ms = retry_ms < 30000 ? retry_ms * 2 : 60000;
		} else {
			retry_ms = 1000;
		}

		fds[0] = (struct pollfd){ .fd = netlink, .events = POLLIN };
		for (int i = 0; i < num_listeners; ++i)
			fds[i + 1] = (struct pollfd){ .fd = listeners[i].fd, .events = POLLIN };
		if (poll(fds, num_listeners + 1, timeout) <= 0)
			continue;
		if (fds[0].revents) {
			char buf[8192];

			/* Only the fact that something changed matters. ENOBUFS means that too. */
			while (recv(netlink, buf, sizeof(buf), 0) > 0)
				;
		}
		for (int i = 0; i < num_listeners; ++i) {
			if (fds[i + 1].revents & (POLLERR | POLLHUP | POLLNVAL))
				close_listener(i); /* netd destroyed the socket; reopened by the next sync. */
			else if (fds[i + 1].revents & POLLIN)
				accept_connection(i);
		}
	}
}
