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

#ifndef fdio_h
#define fdio_h

#include <config.h> // HAVE_xxx

#include <stdio.h>
#include "pcap/socket.h"

#ifndef _WIN32
#include <sys/types.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Internal close-on-exec file descriptor and socket creation helpers.
 *
 * On UN*X, descriptors created by libpcap and rpcapd must not survive
 * exec() in child processes.  Where the OS supports atomic close-on-exec
 * creation flags (O_CLOEXEC, SOCK_CLOEXEC, accept4()), these helpers use
 * them directly; otherwise they fall back to fcntl(fd, F_SETFD, FD_CLOEXEC)
 * and close the descriptor on failure.
 *
 * On Windows, FD_CLOEXEC does not apply, so these wrappers pass through to
 * the underlying socket()/accept()/fopen() calls.
 */
#ifndef _WIN32
int	pcapint_set_cloexec(int fd);
int	pcapint_open_cloexec(const char *path, int flags);
int	pcapint_open_cloexec_mode(const char *path, int flags, mode_t mode);
#endif

PCAP_SOCKET pcapint_socket_cloexec(int domain, int type, int protocol);

#if defined(_WIN32) || defined(HAVE_SOCKLEN_T)
PCAP_SOCKET pcapint_accept_cloexec(PCAP_SOCKET sock, struct sockaddr *addr,
    socklen_t *addrlen);
#else
PCAP_SOCKET pcapint_accept_cloexec(PCAP_SOCKET sock, struct sockaddr *addr,
    int *addrlen);
#endif

FILE	*pcapint_fopen_cloexec(const char *path, const char *mode);

#ifdef __cplusplus
}
#endif

#endif /* fdio_h */
