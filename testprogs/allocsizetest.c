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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pcap/pcap.h"
#include "pcap-int.h"
#include "portability-exec.h"
#include "test-util.h"

static const char *program_name;

static void
usage(FILE *stream)
{
	(void)fprintf(stream,
	    "Usage: %s [-h] [mul_overflow|alloc_array|pcapng_many_idbs]\n",
	    program_name);
}

static void
check_mul_ok(size_t a, size_t b, size_t expected)
{
	size_t result = 0x5a5a5a5aU;

	if (pcapint_size_mul_overflows(a, b, &result) != 0)
		error(EX_SOFTWARE,
		    "pcapint_size_mul_overflows(%zu, %zu) unexpectedly overflowed",
		    a, b);
	if (result != expected)
		error(EX_SOFTWARE,
		    "pcapint_size_mul_overflows(%zu, %zu) = %zu, expected %zu",
		    a, b, result, expected);
	if (pcapint_size_mul_overflows(a, b, NULL) != 0)
		error(EX_SOFTWARE,
		    "pcapint_size_mul_overflows(%zu, %zu, NULL) unexpectedly overflowed",
		    a, b);
}

static void
check_mul_overflow(size_t a, size_t b)
{
	const size_t sentinel = 0x5a5a5a5aU;
	size_t result = sentinel;

	if (pcapint_size_mul_overflows(a, b, &result) == 0)
		error(EX_SOFTWARE,
		    "pcapint_size_mul_overflows(%zu, %zu) failed to detect overflow",
		    a, b);
	if (result != sentinel)
		error(EX_SOFTWARE,
		    "pcapint_size_mul_overflows(%zu, %zu) modified *result on overflow",
		    a, b);
	if (pcapint_size_mul_overflows(a, b, NULL) == 0)
		error(EX_SOFTWARE,
		    "pcapint_size_mul_overflows(%zu, %zu, NULL) failed to detect overflow",
		    a, b);
}

static int
test_mul_overflow(void)
{
	const size_t half_max = SIZE_MAX / 2;
	const size_t if_size = 40;
	const size_t max_ifs = SIZE_MAX / if_size;

	check_mul_ok(0, 0, 0);
	check_mul_ok(0, SIZE_MAX, 0);
	check_mul_ok(SIZE_MAX, 0, 0);
	check_mul_ok(1, 1, 1);
	check_mul_ok(1, SIZE_MAX, SIZE_MAX);
	check_mul_ok(SIZE_MAX, 1, SIZE_MAX);
	check_mul_ok(half_max, 2, half_max * 2);
	check_mul_ok(2, half_max, half_max * 2);
	check_mul_ok(max_ifs, if_size, max_ifs * if_size);
	check_mul_ok(if_size, max_ifs, max_ifs * if_size);

	check_mul_overflow(SIZE_MAX, 2);
	check_mul_overflow(2, SIZE_MAX);
	check_mul_overflow(half_max + 1, 2);
	check_mul_overflow(2, half_max + 1);
	check_mul_overflow(SIZE_MAX, SIZE_MAX);
	check_mul_overflow(max_ifs + 1, if_size);
	check_mul_overflow(if_size, max_ifs + 1);

	printf("OK: mul_overflow\n");
	return (EX_OK);
}

static void
check_alloc_overflow(size_t count, size_t elem_size)
{
	void *p;

	errno = 0;
	p = pcapint_alloc_array(count, elem_size);
	if (p != NULL) {
		free(p);
		error(EX_SOFTWARE,
		    "pcapint_alloc_array(%zu, %zu) unexpectedly succeeded",
		    count, elem_size);
	}
	if (errno != ENOMEM)
		error(EX_SOFTWARE,
		    "pcapint_alloc_array(%zu, %zu) set errno=%d, expected ENOMEM (%d)",
		    count, elem_size, errno, ENOMEM);
}

static void
check_alloc_zero(size_t count, size_t elem_size)
{
	void *p;

	/*
	 * Zero-element or zero-size requests must not report multiplication
	 * overflow.  C99 allows calloc(0, n) and calloc(n, 0) to return either
	 * NULL or a unique pointer that can be passed to free().
	 */
	errno = 0;
	p = pcapint_alloc_array(count, elem_size);
	if (p == NULL && errno == ENOMEM)
		error(EX_SOFTWARE,
		    "pcapint_alloc_array(%zu, %zu) spuriously failed with ENOMEM",
		    count, elem_size);
	free(p);
}

static int
test_alloc_array(void)
{
	const size_t half_max = SIZE_MAX / 2;
	unsigned char *buf;
	size_t i;
	const size_t n = 128;
	const size_t elem = 40;

	check_alloc_overflow(SIZE_MAX, 2);
	check_alloc_overflow(2, SIZE_MAX);
	check_alloc_overflow(half_max + 1, 2);
	check_alloc_overflow(2, half_max + 1);
	check_alloc_overflow(SIZE_MAX, SIZE_MAX);
	check_alloc_overflow((SIZE_MAX / 40) + 1, 40);

	check_alloc_zero(0, 0);
	check_alloc_zero(0, SIZE_MAX);
	check_alloc_zero(SIZE_MAX, 0);

	buf = pcapint_alloc_array(n, elem);
	if (buf == NULL)
		error(EX_SOFTWARE, "pcapint_alloc_array(%zu, %zu) returned NULL",
		    n, elem);
	for (i = 0; i < n * elem; i++) {
		if (buf[i] != 0) {
			free(buf);
			error(EX_SOFTWARE,
			    "pcapint_alloc_array() did not zero byte %zu", i);
		}
	}
	memset(buf, 0xa5, n * elem);
	free(buf);

	printf("OK: alloc_array\n");
	return (EX_OK);
}

static void
write_u16_le(FILE *fp, uint16_t v)
{
	unsigned char b[2];

	b[0] = (unsigned char)(v & 0xffU);
	b[1] = (unsigned char)((v >> 8) & 0xffU);
	if (fwrite(b, 1, sizeof(b), fp) != sizeof(b))
		error(EX_IOERR, "fwrite failed");
}

static void
write_u32_le(FILE *fp, uint32_t v)
{
	unsigned char b[4];

	b[0] = (unsigned char)(v & 0xffU);
	b[1] = (unsigned char)((v >> 8) & 0xffU);
	b[2] = (unsigned char)((v >> 16) & 0xffU);
	b[3] = (unsigned char)((v >> 24) & 0xffU);
	if (fwrite(b, 1, sizeof(b), fp) != sizeof(b))
		error(EX_IOERR, "fwrite failed");
}

static void
write_u64_le(FILE *fp, uint64_t v)
{
	write_u32_le(fp, (uint32_t)(v & 0xffffffffU));
	write_u32_le(fp, (uint32_t)(v >> 32));
}

static void
write_shb(FILE *fp)
{
	write_u32_le(fp, 0x0A0D0D0AU);	/* BT_SHB */
	write_u32_le(fp, 28U);		/* total length */
	write_u32_le(fp, 0x1A2B3C4DU);	/* byte-order magic */
	write_u16_le(fp, 1U);		/* major version */
	write_u16_le(fp, 0U);		/* minor version */
	write_u64_le(fp, UINT64_MAX);	/* unspecified section length */
	write_u32_le(fp, 28U);		/* trailing total length */
}

static void
write_idb(FILE *fp, uint16_t linktype, uint32_t snaplen)
{
	write_u32_le(fp, 0x00000001U);	/* BT_IDB */
	write_u32_le(fp, 20U);		/* total length */
	write_u16_le(fp, linktype);
	write_u16_le(fp, 0U);		/* reserved */
	write_u32_le(fp, snaplen);
	write_u32_le(fp, 20U);		/* trailing total length */
}

static void
write_epb(FILE *fp, uint32_t iface_id, const unsigned char *pkt, uint32_t len)
{
	uint32_t padded_len = (len + 3U) & ~3U;
	uint32_t total_len = 32U + padded_len;
	unsigned char pad[3] = { 0, 0, 0 };

	write_u32_le(fp, 0x00000006U);	/* BT_EPB */
	write_u32_le(fp, total_len);
	write_u32_le(fp, iface_id);
	write_u32_le(fp, 0U);		/* timestamp high */
	write_u32_le(fp, 1000U);	/* timestamp low */
	write_u32_le(fp, len);		/* caplen */
	write_u32_le(fp, len);		/* len */
	if (fwrite(pkt, 1, len, fp) != len)
		error(EX_IOERR, "fwrite failed");
	if (padded_len > len) {
		if (fwrite(pad, 1, padded_len - len, fp) != padded_len - len)
			error(EX_IOERR, "fwrite failed");
	}
	write_u32_le(fp, total_len);
}

/*
 * Exercise sf-pcapng.c add_interface() table growth across many doublings.
 *
 * On 64-bit size_t hosts, new_ifaces_size is a 32-bit unsigned integer so
 * new_ifaces_size * sizeof(struct pcap_ng_if) cannot overflow size_t; the
 * 32-bit overflow boundary itself is covered directly by test_mul_overflow().
 * Here we write 4097 IDBs (13 realloc doublings: 1 -> 2 -> ... -> 8192)
 * followed by EPBs referencing interface 0 and interface 4096, verifying that
 * realloc preserves prior entries and indexes the grown table cleanly.
 */
static int
test_pcapng_many_idbs(void)
{
	const uint32_t num_idbs = 4097U;
	const unsigned char pkt0[14] = {
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
		0x08, 0x00
	};
	const unsigned char pkt_last[14] = {
		0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
		0x86, 0xdd
	};
	char errbuf[PCAP_ERRBUF_SIZE];
	FILE *fp;
	pcap_t *p;
	struct pcap_pkthdr *hdr;
	const u_char *data;
	uint32_t i;
	int status;

	fp = tmpfile();
	if (fp == NULL)
		error(EX_OSERR, "tmpfile() failed: %s", strerror(errno));

	write_shb(fp);
	for (i = 0; i < num_idbs; i++)
		write_idb(fp, 1U, 65535U);	/* LINKTYPE_ETHERNET */
	write_epb(fp, 0U, pkt0, (uint32_t)sizeof(pkt0));
	write_epb(fp, num_idbs - 1U, pkt_last, (uint32_t)sizeof(pkt_last));

	if (fflush(fp) != 0 || fseek(fp, 0L, SEEK_SET) != 0) {
		fclose(fp);
		error(EX_IOERR, "failed to rewind synthetic pcapng file");
	}

	p = pcap_fopen_offline(fp, errbuf);
	if (p == NULL) {
		fclose(fp);
		error(EX_SOFTWARE, "pcap_fopen_offline() failed: %s", errbuf);
	}

	status = pcap_next_ex(p, &hdr, &data);
	if (status != 1 || hdr->caplen != sizeof(pkt0) ||
	    memcmp(data, pkt0, sizeof(pkt0)) != 0) {
		pcap_close(p);
		error(EX_SOFTWARE,
		    "first packet mismatch (status=%d, err=%s)",
		    status, pcap_geterr(p));
	}

	status = pcap_next_ex(p, &hdr, &data);
	if (status != 1 || hdr->caplen != sizeof(pkt_last) ||
	    memcmp(data, pkt_last, sizeof(pkt_last)) != 0) {
		pcap_close(p);
		error(EX_SOFTWARE,
		    "second packet mismatch (status=%d, err=%s)",
		    status, pcap_geterr(p));
	}

	status = pcap_next_ex(p, &hdr, &data);
	if (status != -2) {
		pcap_close(p);
		error(EX_SOFTWARE, "expected EOF (-2), got %d", status);
	}

	pcap_close(p);
	printf("OK: pcapng_many_idbs\n");
	return (EX_OK);
}

int
main(int argc, char **argv)
{
	int op;

	program_name = set_program_name(argv[0]);
	opterr = 0;
	if ((op = getopt(argc, argv, "h")) != -1) {
		switch (op) {
		case 'h':
			usage(stdout);
			return (EX_OK);
		default:
			usage(stderr);
			return (EX_USAGE);
		}
	}

	argc -= optind;
	argv += optind;

	if (argc == 0) {
		int rc;

		if ((rc = test_mul_overflow()) != EX_OK)
			return (rc);
		if ((rc = test_alloc_array()) != EX_OK)
			return (rc);
		return (test_pcapng_many_idbs());
	}

	if (argc != 1) {
		usage(stderr);
		return (EX_USAGE);
	}

	if (strcmp(argv[0], "mul_overflow") == 0)
		return (test_mul_overflow());
	if (strcmp(argv[0], "alloc_array") == 0)
		return (test_alloc_array());
	if (strcmp(argv[0], "pcapng_many_idbs") == 0)
		return (test_pcapng_many_idbs());

	fprintf(stderr, "Unknown test case '%s'\n", argv[0]);
	usage(stderr);
	return (EX_USAGE);
}
