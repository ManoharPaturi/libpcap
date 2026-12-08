/*
 * Copyright (c) 2026
 *	The Tcpdump Group and contributors.  All rights reserved.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <config.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <pcap.h>
#include "pcap/funcattrs.h"
#include "fdio.h"
#include "portability-exec.h"
#include "test-util.h"

static const char *program_name;

static void PCAP_NORETURN
usage(int status)
{
	(void)fprintf(status == EX_OK ? stdout : stderr,
	    "Usage: %s [-h] [-r savefile]\n",
	    program_name);
	exit(status);
}

#ifndef _WIN32
static void
verify_cloexec_flag(int fd, const char *label)
{
	int flags = fcntl(fd, F_GETFD);
	if (flags == -1)
		error(EX_OSERR, "%s: fcntl(%d, F_GETFD) failed: %s",
		    label, fd, strerror(errno));
	if ((flags & FD_CLOEXEC) == 0)
		error(EX_SOFTWARE, "%s: fd %d does not have FD_CLOEXEC set",
		    label, fd);
}

static int
run_child_check(int argc, char **argv, int start_idx)
{
	for (int i = start_idx; i < argc; i++) {
		char *end = NULL;
		long val;

		errno = 0;
		val = strtol(argv[i], &end, 10);
		if (errno != 0 || end == argv[i] || *end != '\0' || val < 0)
			error(EX_USAGE, "invalid fd argument: %s", argv[i]);

		int fd = (int)val;
		errno = 0;
		int flags = fcntl(fd, F_GETFD);
		if (flags != -1 || errno != EBADF) {
			error(EX_SOFTWARE,
			    "fd %d survived exec() (F_GETFD=%d, errno=%d)",
			    fd, flags, errno);
		}
	}
	return EX_OK;
}

static void
verify_closed_across_exec(const char *self_path, const int *fds, size_t nfds)
{
	char fd_strs[16][32];
	char *child_argv[20];
	size_t argc = 0;

	if (nfds > 16)
		error(EX_SOFTWARE, "too many descriptors to check");

	child_argv[argc++] = (char *)self_path;
	child_argv[argc++] = (char *)"-C";
	for (size_t i = 0; i < nfds; i++) {
		(void)snprintf(fd_strs[i], sizeof(fd_strs[i]), "%d", fds[i]);
		child_argv[argc++] = fd_strs[i];
	}
	child_argv[argc] = NULL;

	pid_t pid = fork();
	if (pid == -1)
		error(EX_OSERR, "fork() failed: %s", strerror(errno));

	if (pid == 0) {
		execvp(self_path, child_argv);
		(void)fprintf(stderr, "%s: execvp(%s) failed: %s\n",
		    program_name, self_path, strerror(errno));
		_exit(EX_OSERR);
	}

	int status = 0;
	while (waitpid(pid, &status, 0) == -1) {
		if (errno == EINTR)
			continue;
		error(EX_OSERR, "waitpid() failed: %s", strerror(errno));
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != EX_OK) {
		error(EX_SOFTWARE,
		    "child exec check failed (status=%d)", status);
	}
}
#endif /* !_WIN32 */

int
main(int argc, char **argv)
{
	int op;
	const char *savefile = NULL;
#ifndef _WIN32
	int child_mode = 0;
#endif

	program_name = set_program_name(argv[0]);

	opterr = 0;
	while ((op = getopt(argc, argv, "Chr:")) != -1) {
		switch (op) {
		case 'C':
#ifndef _WIN32
			child_mode = 1;
			break;
#else
			usage(EX_USAGE);
#endif
		case 'h':
			usage(EX_OK);
		case 'r':
			savefile = optarg;
			break;
		default:
			usage(EX_USAGE);
		}
	}

#ifdef _WIN32
	(void)savefile;
	(void)printf("SKIP: close-on-exec is not applicable on Windows\n");
	return EX_OK;
#else
	if (child_mode)
		return run_child_check(argc, argv, optind);

	int fds_to_check[16];
	size_t nfds = 0;

	pcap_t *offline = NULL;
	pcap_t *dead = NULL;
	pcap_dumper_t *dumper = NULL;
	int open_fd = -1;
	int udp_fd = -1;
	int listen_fd = -1;
	int client_fd = -1;
	int accept_fd = -1;

	/* 1. Savefile reader opened via pcap_open_offline(). */
	if (savefile != NULL) {
		char errbuf[PCAP_ERRBUF_SIZE];
		FILE *fp;
		int sf_fd;

		offline = pcap_open_offline(savefile, errbuf);
		if (offline == NULL)
			error(EX_NOINPUT, "pcap_open_offline(%s) failed: %s",
			    savefile, errbuf);
		fp = pcap_file(offline);
		if (fp == NULL)
			error(EX_SOFTWARE, "pcap_file() returned NULL");
		sf_fd = fileno(fp);
		if (sf_fd < 0)
			error(EX_OSERR, "fileno() failed");
		verify_cloexec_flag(sf_fd, "pcap_open_offline");
		fds_to_check[nfds++] = sf_fd;
	}

	/* 2. Savefile writer opened via pcap_dump_open(). */
	dead = pcap_open_dead(DLT_EN10MB, 65535);
	if (dead == NULL)
		error(EX_SOFTWARE, "pcap_open_dead() failed");
	dumper = pcap_dump_open(dead, DEV_NULL);
	if (dumper == NULL)
		error(EX_OSERR, "pcap_dump_open(%s) failed: %s",
		    DEV_NULL, pcap_geterr(dead));
	{
		int dump_fd = fileno(pcap_dump_file(dumper));
		if (dump_fd < 0)
			error(EX_OSERR, "fileno(pcap_dump_file) failed");
		verify_cloexec_flag(dump_fd, "pcap_dump_open");
		fds_to_check[nfds++] = dump_fd;
	}

	/* 2b. Direct stream via pcapint_fopen_cloexec() and invalid mode checks. */
	{
		FILE *fp = pcapint_fopen_cloexec(DEV_NULL, "r");
		if (fp == NULL)
			error(EX_OSERR, "pcapint_fopen_cloexec(%s, \"r\") failed: %s",
			    DEV_NULL, strerror(errno));
		int fp_fd = fileno(fp);
		if (fp_fd < 0)
			error(EX_OSERR, "fileno(pcapint_fopen_cloexec) failed");
		verify_cloexec_flag(fp_fd, "pcapint_fopen_cloexec");
		fclose(fp);

		errno = 0;
		if (pcapint_fopen_cloexec(DEV_NULL, "") != NULL || errno != EINVAL)
			error(EX_SOFTWARE, "pcapint_fopen_cloexec accepted empty mode");
		errno = 0;
		if (pcapint_fopen_cloexec(DEV_NULL, "rx") != NULL || errno != EINVAL)
			error(EX_SOFTWARE, "pcapint_fopen_cloexec accepted invalid mode rx");
	}

	/* 3. Direct file descriptor via pcapint_open_cloexec(). */
	open_fd = pcapint_open_cloexec(DEV_NULL, O_RDONLY);
	if (open_fd == -1)
		error(EX_OSERR, "pcapint_open_cloexec(%s) failed: %s",
		    DEV_NULL, strerror(errno));
	verify_cloexec_flag(open_fd, "pcapint_open_cloexec");
	fds_to_check[nfds++] = open_fd;

	/* 4. UDP socket via pcapint_socket_cloexec(). */
	udp_fd = pcapint_socket_cloexec(AF_INET, SOCK_DGRAM, 0);
	if (udp_fd == INVALID_SOCKET)
		error(EX_OSERR, "pcapint_socket_cloexec(UDP) failed: %s",
		    strerror(errno));
	verify_cloexec_flag(udp_fd, "pcapint_socket_cloexec(UDP)");
	fds_to_check[nfds++] = udp_fd;

	/* 5. Listening, client, and accepted TCP sockets on loopback. */
	listen_fd = pcapint_socket_cloexec(AF_INET, SOCK_STREAM, 0);
	if (listen_fd == INVALID_SOCKET)
		error(EX_OSERR, "pcapint_socket_cloexec(TCP listen) failed: %s",
		    strerror(errno));
	verify_cloexec_flag(listen_fd, "pcapint_socket_cloexec(TCP listen)");
	fds_to_check[nfds++] = listen_fd;

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
	    listen(listen_fd, 1) == 0) {
		socklen_t addrlen = sizeof(addr);
		if (getsockname(listen_fd, (struct sockaddr *)&addr,
		    &addrlen) == 0) {
			client_fd = pcapint_socket_cloexec(AF_INET,
			    SOCK_STREAM, 0);
			if (client_fd == INVALID_SOCKET)
				error(EX_OSERR,
				    "pcapint_socket_cloexec(TCP client) failed: %s",
				    strerror(errno));
			verify_cloexec_flag(client_fd,
			    "pcapint_socket_cloexec(TCP client)");
			fds_to_check[nfds++] = client_fd;

			if (connect(client_fd, (struct sockaddr *)&addr,
			    addrlen) == 0) {
				struct sockaddr_in peer;
				socklen_t peerlen = sizeof(peer);
				accept_fd = pcapint_accept_cloexec(listen_fd,
				    (struct sockaddr *)&peer, &peerlen);
				if (accept_fd == INVALID_SOCKET)
					error(EX_OSERR,
					    "pcapint_accept_cloexec() failed: %s",
					    strerror(errno));
				verify_cloexec_flag(accept_fd,
				    "pcapint_accept_cloexec");
				fds_to_check[nfds++] = accept_fd;
			}
		}
	}

	/* 6. Fork and exec self to verify every descriptor is closed by kernel. */
	verify_closed_across_exec(argv[0], fds_to_check, nfds);

	if (accept_fd != -1)
		close(accept_fd);
	if (client_fd != -1)
		close(client_fd);
	if (listen_fd != -1)
		close(listen_fd);
	if (udp_fd != -1)
		close(udp_fd);
	if (open_fd != -1)
		close(open_fd);
	if (dumper != NULL)
		pcap_dump_close(dumper);
	if (dead != NULL)
		pcap_close(dead);
	if (offline != NULL)
		pcap_close(offline);

	(void)printf("OK: cloexec\n");
	return EX_OK;
#endif /* !_WIN32 */
}
