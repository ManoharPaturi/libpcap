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

#include "ftmacros.h"

#include <errno.h>
#include <stdio.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "fdio.h"

#ifndef _WIN32
int
pcapint_set_cloexec(int fd)
{
	int flags;

	flags = fcntl(fd, F_GETFD);
	if (flags == -1)
		return (-1);
	if ((flags & FD_CLOEXEC) != 0)
		return (0);
	if (fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == -1)
		return (-1);
	return (0);
}

int
pcapint_open_cloexec(const char *path, int flags)
{
#ifdef O_CLOEXEC
	return (open(path, flags | O_CLOEXEC));
#else
	int fd;

	fd = open(path, flags);
	if (fd == -1)
		return (-1);
	if (pcapint_set_cloexec(fd) == -1) {
		int save_errno = errno;

		(void)close(fd);
		errno = save_errno;
		return (-1);
	}
	return (fd);
#endif
}

int
pcapint_open_cloexec_mode(const char *path, int flags, mode_t mode)
{
#ifdef O_CLOEXEC
	return (open(path, flags | O_CLOEXEC, mode));
#else
	int fd;

	fd = open(path, flags, mode);
	if (fd == -1)
		return (-1);
	if (pcapint_set_cloexec(fd) == -1) {
		int save_errno = errno;

		(void)close(fd);
		errno = save_errno;
		return (-1);
	}
	return (fd);
#endif
}
#endif /* !_WIN32 */

PCAP_SOCKET
pcapint_socket_cloexec(int domain, int type, int protocol)
{
#ifdef _WIN32
	return (socket(domain, type, protocol));
#else
	int fd;

#ifdef SOCK_CLOEXEC
	fd = socket(domain, type | SOCK_CLOEXEC, protocol);
	if (fd != -1 || errno != EINVAL)
		return (fd);
#endif
	fd = socket(domain, type, protocol);
	if (fd == -1)
		return (INVALID_SOCKET);
	if (pcapint_set_cloexec(fd) == -1) {
		int save_errno = errno;

		(void)close(fd);
		errno = save_errno;
		return (INVALID_SOCKET);
	}
	return (fd);
#endif
}

#if defined(_WIN32) || defined(HAVE_SOCKLEN_T)
PCAP_SOCKET
pcapint_accept_cloexec(PCAP_SOCKET sock, struct sockaddr *addr,
    socklen_t *addrlen)
#else
PCAP_SOCKET
pcapint_accept_cloexec(PCAP_SOCKET sock, struct sockaddr *addr,
    int *addrlen)
#endif
{
#ifdef _WIN32
	return (accept(sock, addr, addrlen));
#else
	int fd;

#if defined(HAVE_ACCEPT4) && defined(SOCK_CLOEXEC)
	fd = accept4(sock, addr, addrlen, SOCK_CLOEXEC);
	if (fd != -1 || (errno != ENOSYS && errno != EINVAL))
		return (fd);
#endif
	fd = accept(sock, addr, addrlen);
	if (fd == -1)
		return (INVALID_SOCKET);
	if (pcapint_set_cloexec(fd) == -1) {
		int save_errno = errno;

		(void)close(fd);
		errno = save_errno;
		return (INVALID_SOCKET);
	}
	return (fd);
#endif
}

FILE *
pcapint_fopen_cloexec(const char *path, const char *mode)
{
#ifdef _WIN32
	return (fopen(path, mode));
#else
	int accmode;
	int extra = 0;
	int oflags;
	int fd;
	FILE *fp;
	const char *p;
	char fdmode[8];
	size_t fdmode_len = 0;

	if (mode == NULL || mode[0] == '\0') {
		errno = EINVAL;
		return (NULL);
	}

	switch (mode[0]) {
	case 'r':
		accmode = O_RDONLY;
		break;
	case 'w':
		accmode = O_WRONLY;
		extra = O_CREAT | O_TRUNC;
		break;
	case 'a':
		accmode = O_WRONLY;
		extra = O_CREAT | O_APPEND;
		break;
	default:
		errno = EINVAL;
		return (NULL);
	}
	fdmode[fdmode_len++] = mode[0];

	for (p = mode + 1; *p != '\0'; p++) {
		switch (*p) {
		case '+':
			accmode = O_RDWR;
			if (fdmode_len + 1 >= sizeof(fdmode)) {
				errno = EINVAL;
				return (NULL);
			}
			fdmode[fdmode_len++] = *p;
			break;
		case 'b':
			if (fdmode_len + 1 >= sizeof(fdmode)) {
				errno = EINVAL;
				return (NULL);
			}
			fdmode[fdmode_len++] = *p;
			break;
		case 'e':
			/* Close-on-exec is already applied below. */
			break;
		case 'x':
			if ((extra & O_CREAT) == 0) {
				errno = EINVAL;
				return (NULL);
			}
			extra |= O_EXCL;
			break;
		default:
			errno = EINVAL;
			return (NULL);
		}
	}
	fdmode[fdmode_len] = '\0';

	oflags = accmode | extra;
	if ((extra & O_CREAT) != 0) {
		fd = pcapint_open_cloexec_mode(path, oflags,
		    S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH);
	} else {
		fd = pcapint_open_cloexec(path, oflags);
	}
	if (fd == -1)
		return (NULL);

	fp = fdopen(fd, fdmode);
	if (fp == NULL) {
		int save_errno = errno;

		(void)close(fd);
		errno = save_errno;
		return (NULL);
	}
	return (fp);
#endif
}
