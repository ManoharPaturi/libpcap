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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HAVE_OPENSSL
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <sys/socket.h>
#ifdef HAVE_PTHREAD
#include <pthread.h>
#endif
#include "sslutils.h"
#endif

#include "pcap/pcap.h"
#include "portability-exec.h"
#include "test-util.h"

static const char *program_name;

#ifdef HAVE_OPENSSL

#define NUM_INIT_THREADS 8
#define PROMOTION_ITERATIONS 16

#ifdef HAVE_PTHREAD
struct init_thread_state {
	pthread_mutex_t *gate_mutex;
	pthread_cond_t *gate_cond;
	int *ready_count;
	int *go;
	int ret1;
	int ret2;
	SSL_CTX *ctx1;
	SSL_CTX *ctx2;
	char errbuf[PCAP_ERRBUF_SIZE];
};

static void *
concurrent_init_worker(void *arg)
{
	struct init_thread_state *st = (struct init_thread_state *)arg;

	pthread_mutex_lock(st->gate_mutex);
	(*st->ready_count)++;
	pthread_cond_broadcast(st->gate_cond);
	while (!*st->go)
		pthread_cond_wait(st->gate_cond, st->gate_mutex);
	pthread_mutex_unlock(st->gate_mutex);

	st->errbuf[0] = '\0';
	st->ret1 = ssl_init_once(0, 1, st->errbuf, sizeof(st->errbuf));
	st->ctx1 = ssl_get_ctx();
	st->ret2 = ssl_init_once(0, 0, st->errbuf, sizeof(st->errbuf));
	st->ctx2 = ssl_get_ctx();
	return NULL;
}
#endif

static int
test_concurrent_init(void)
{
	SSL_CTX *expected_ctx = NULL;

	unsetenv("RPCAP_SSL_ROOTFILE");
	ssl_set_rootfile("");

#ifdef HAVE_PTHREAD
	pthread_t threads[NUM_INIT_THREADS];
	struct init_thread_state states[NUM_INIT_THREADS];
	pthread_mutex_t gate_mutex = PTHREAD_MUTEX_INITIALIZER;
	pthread_cond_t gate_cond = PTHREAD_COND_INITIALIZER;
	int ready_count = 0;
	int go = 0;

	for (int i = 0; i < NUM_INIT_THREADS; i++) {
		memset(&states[i], 0, sizeof(states[i]));
		states[i].gate_mutex = &gate_mutex;
		states[i].gate_cond = &gate_cond;
		states[i].ready_count = &ready_count;
		states[i].go = &go;
		if (pthread_create(&threads[i], NULL, concurrent_init_worker,
		    &states[i]) != 0) {
			fprintf(stderr, "ERROR: pthread_create() failed\n");
			return EX_SOFTWARE;
		}
	}

	pthread_mutex_lock(&gate_mutex);
	while (ready_count < NUM_INIT_THREADS)
		pthread_cond_wait(&gate_cond, &gate_mutex);
	go = 1;
	pthread_cond_broadcast(&gate_cond);
	pthread_mutex_unlock(&gate_mutex);

	for (int i = 0; i < NUM_INIT_THREADS; i++) {
		if (pthread_join(threads[i], NULL) != 0) {
			fprintf(stderr, "ERROR: pthread_join() failed\n");
			return EX_SOFTWARE;
		}
	}

	for (int i = 0; i < NUM_INIT_THREADS; i++) {
		if (states[i].ret1 != 0 || states[i].ret2 != 0) {
			fprintf(stderr,
			    "ERROR: thread %d ssl_init_once() failed (%d, %d): %s\n",
			    i, states[i].ret1, states[i].ret2, states[i].errbuf);
			return EX_SOFTWARE;
		}
		if (states[i].ctx1 == NULL || states[i].ctx2 == NULL) {
			fprintf(stderr, "ERROR: thread %d observed NULL SSL_CTX\n", i);
			return EX_SOFTWARE;
		}
		if (expected_ctx == NULL)
			expected_ctx = states[i].ctx1;
		if (states[i].ctx1 != expected_ctx || states[i].ctx2 != expected_ctx) {
			fprintf(stderr, "ERROR: thread %d observed inconsistent SSL_CTX\n", i);
			return EX_SOFTWARE;
		}
	}
#else
	char errbuf[PCAP_ERRBUF_SIZE];
	errbuf[0] = '\0';
	if (ssl_init_once(0, 1, errbuf, sizeof(errbuf)) != 0) {
		fprintf(stderr, "ERROR: first ssl_init_once() failed: %s\n", errbuf);
		return EX_SOFTWARE;
	}
	expected_ctx = ssl_get_ctx();
	if (expected_ctx == NULL) {
		fprintf(stderr, "ERROR: SSL_CTX is NULL after init\n");
		return EX_SOFTWARE;
	}
	if (ssl_init_once(0, 0, errbuf, sizeof(errbuf)) != 0 ||
	    ssl_get_ctx() != expected_ctx) {
		fprintf(stderr, "ERROR: second ssl_init_once() failed or changed ctx\n");
		return EX_SOFTWARE;
	}
#endif

#ifdef SSL_OP_NO_COMPRESSION
	if ((SSL_CTX_get_options(expected_ctx) & SSL_OP_NO_COMPRESSION) == 0) {
		fprintf(stderr, "ERROR: SSL_OP_NO_COMPRESSION is not set\n");
		return EX_SOFTWARE;
	}
#endif

	printf("OK: concurrent_init\n");
	return EX_OK;
}

static int
test_retry_after_failure(void)
{
	char errbuf[PCAP_ERRBUF_SIZE];

	if (ssl_get_ctx() != NULL) {
		fprintf(stderr, "ERROR: expected NULL SSL_CTX before init\n");
		return EX_SOFTWARE;
	}

	ssl_set_rootfile("");
	if (setenv("RPCAP_SSL_ROOTFILE",
	    "/nonexistent/libpcap-sslutilstest-ca.pem", 1) != 0) {
		fprintf(stderr, "ERROR: setenv() failed\n");
		return EX_SOFTWARE;
	}

	errbuf[0] = '\0';
	if (ssl_init_once(0, 0, errbuf, sizeof(errbuf)) == 0) {
		fprintf(stderr, "ERROR: ssl_init_once() unexpectedly succeeded with bad CA file\n");
		return EX_SOFTWARE;
	}
	if (errbuf[0] == '\0') {
		fprintf(stderr, "ERROR: ssl_init_once() failed with empty errbuf\n");
		return EX_SOFTWARE;
	}
	if (ssl_get_ctx() != NULL) {
		fprintf(stderr, "ERROR: SSL_CTX not cleared after failed ssl_init_once()\n");
		return EX_SOFTWARE;
	}

	unsetenv("RPCAP_SSL_ROOTFILE");
	errbuf[0] = '\0';
	if (ssl_init_once(0, 0, errbuf, sizeof(errbuf)) != 0) {
		fprintf(stderr, "ERROR: retry ssl_init_once() failed: %s\n", errbuf);
		return EX_SOFTWARE;
	}

	SSL_CTX *cur_ctx = ssl_get_ctx();
	if (cur_ctx == NULL) {
		fprintf(stderr, "ERROR: SSL_CTX is NULL after retry\n");
		return EX_SOFTWARE;
	}
	if (SSL_CTX_get_verify_mode(cur_ctx) != SSL_VERIFY_NONE) {
		fprintf(stderr, "ERROR: expected SSL_VERIFY_NONE without rootfile\n");
		return EX_SOFTWARE;
	}

	printf("OK: retry_after_failure\n");
	return EX_OK;
}

static int
test_promotion_fail(void)
{
	static const char garbage[] = "not-a-tls-handshake\r\n";

	signal(SIGPIPE, SIG_IGN);
	unsetenv("RPCAP_SSL_ROOTFILE");
	ssl_set_rootfile("");

	for (int i = 0; i < PROMOTION_ITERATIONS; i++) {
		int sv[2];
		char errbuf[PCAP_ERRBUF_SIZE];

		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
			fprintf(stderr, "ERROR: socketpair() failed: %s\n",
			    strerror(errno));
			return EX_SOFTWARE;
		}
		if (write(sv[1], garbage, sizeof(garbage) - 1) < 0) {
			close(sv[0]);
			close(sv[1]);
			fprintf(stderr, "ERROR: write() failed: %s\n",
			    strerror(errno));
			return EX_SOFTWARE;
		}
		shutdown(sv[1], SHUT_WR);

		errbuf[0] = '\0';
		SSL *ssl = ssl_promotion(0, (PCAP_SOCKET)sv[0], errbuf, sizeof(errbuf));
		close(sv[0]);
		close(sv[1]);

		if (ssl != NULL) {
			ssl_finish(ssl);
			fprintf(stderr, "ERROR: ssl_promotion() unexpectedly succeeded\n");
			return EX_SOFTWARE;
		}
		if (errbuf[0] == '\0') {
			fprintf(stderr, "ERROR: ssl_promotion() failed with empty errbuf\n");
			return EX_SOFTWARE;
		}
	}

	printf("OK: promotion_fail\n");
	return EX_OK;
}

static int
test_rootfile_env(void)
{
	const char *rf;

	unsetenv("RPCAP_SSL_ROOTFILE");
	ssl_set_rootfile("");
	if (ssl_get_rootfile() != NULL) {
		fprintf(stderr, "ERROR: expected NULL rootfile when unset\n");
		return EX_SOFTWARE;
	}

	if (setenv("RPCAP_SSL_ROOTFILE", "/tmp/env-ca.pem", 1) != 0) {
		fprintf(stderr, "ERROR: setenv() failed\n");
		return EX_SOFTWARE;
	}
	rf = ssl_get_rootfile();
	if (rf == NULL || strcmp(rf, "/tmp/env-ca.pem") != 0) {
		fprintf(stderr, "ERROR: expected env rootfile, got %s\n",
		    rf ? rf : "(null)");
		return EX_SOFTWARE;
	}

	ssl_set_rootfile("/tmp/explicit-ca.pem");
	rf = ssl_get_rootfile();
	if (rf == NULL || strcmp(rf, "/tmp/explicit-ca.pem") != 0) {
		fprintf(stderr, "ERROR: expected explicit rootfile override, got %s\n",
		    rf ? rf : "(null)");
		return EX_SOFTWARE;
	}

	ssl_set_rootfile(NULL);
	rf = ssl_get_rootfile();
	if (rf == NULL || strcmp(rf, "/tmp/env-ca.pem") != 0) {
		fprintf(stderr, "ERROR: expected fallback to env rootfile, got %s\n",
		    rf ? rf : "(null)");
		return EX_SOFTWARE;
	}

	unsetenv("RPCAP_SSL_ROOTFILE");
	if (ssl_get_rootfile() != NULL) {
		fprintf(stderr, "ERROR: expected NULL rootfile after unsetenv\n");
		return EX_SOFTWARE;
	}

	printf("OK: rootfile_env\n");
	return EX_OK;
}

static const struct ssltest {
	const char *name;
	int (*runner)(void);
} ssltests[] = {
	{ "concurrent_init", test_concurrent_init },
	{ "retry_after_failure", test_retry_after_failure },
	{ "promotion_fail", test_promotion_fail },
	{ "rootfile_env", test_rootfile_env },
	{ NULL, NULL }
};

#endif /* HAVE_OPENSSL */

static void
usage_short(FILE *f)
{
	fprintf(f, "%s, with %s\n", program_name, pcap_lib_version());
	fprintf(f, "Usage: %s <test_name>\n", program_name);
	fprintf(f, "   or: %s -h\n", program_name);
}

static void
usage_long(FILE *f)
{
	usage_short(f);
#ifdef HAVE_OPENSSL
	fprintf(f, "\nSupported tests:\n");
	for (const struct ssltest *t = ssltests; t->runner; t++)
		fprintf(f, "       %s %s\n", program_name, t->name);
#else
	fprintf(f, "\nBuilt without OpenSSL support.\n");
#endif
	fprintf(f, "\nExit status codes:\n");
	fprintf(f, "  %3u: Success.\n", EX_OK);
	fprintf(f, "  %3u: Unexpected error in the results.\n", EX_SOFTWARE);
	fprintf(f, "  %3u: Invalid command-line argument(s).\n", EX_USAGE);
}

int
main(int argc, char **argv)
{
	program_name = set_program_name(argv[0]);

	{
		int op;
		opterr = 0;

		if ((op = getopt(argc, argv, "h")) != -1) {
			switch (op) {
			case 'h':
				usage_long(stdout);
				exit(EX_OK);
			default:
				usage_short(stderr);
				exit(EX_USAGE);
			}
		}
	}

	argc -= optind;
	argv += optind;

#ifdef HAVE_OPENSSL
	if (argc == 1) {
		for (const struct ssltest *t = ssltests; t->runner; t++) {
			if (!strcmp(t->name, argv[0]))
				exit(t->runner());
		}
	}
	usage_short(stderr);
	exit(EX_USAGE);
#else
	(void)argc;
	(void)argv;
	fprintf(stderr, "ERROR: built without OpenSSL support\n");
	exit(EX_SOFTWARE);
#endif
}
