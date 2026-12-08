/*
 * Copyright (c) 2002 - 2003
 * NetGroup, Politecnico di Torino (Italy)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the Politecnico di Torino nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include <config.h>

#ifdef HAVE_OPENSSL
#include <stdlib.h>

#include "portability.h"
#include "varattrs.h"

#include "sslutils.h"

#ifdef _WIN32
#include <windows.h>
#elif defined(HAVE_PTHREAD)
#include <pthread.h>
#endif

static const char *ssl_keyfile = "";   //!< file containing the private key in PEM format
static const char *ssl_certfile = "";  //!< file containing the server's certificate in PEM format
static const char *ssl_rootfile = "";  //!< file containing the list of CAs trusted by the client

static SSL_CTX *ctx;
static int ssl_inited = 0;

#ifdef _WIN32
static INIT_ONCE ssl_init_lock = INIT_ONCE_STATIC_INIT;
#elif defined(HAVE_PTHREAD)
static pthread_mutex_t ssl_init_lock = PTHREAD_MUTEX_INITIALIZER;
#endif

void ssl_set_certfile(const char *certfile)
{
	ssl_certfile = certfile != NULL ? certfile : "";
}

void ssl_set_keyfile(const char *keyfile)
{
	ssl_keyfile = keyfile != NULL ? keyfile : "";
}

void ssl_set_rootfile(const char *rootfile)
{
	ssl_rootfile = rootfile != NULL ? rootfile : "";
}

const char *ssl_get_rootfile(void)
{
	if (ssl_rootfile != NULL && ssl_rootfile[0] != '\0')
		return ssl_rootfile;

	const char *env_rootfile = getenv("RPCAP_SSL_ROOTFILE");
	if (env_rootfile != NULL && env_rootfile[0] != '\0')
		return env_rootfile;

	return NULL;
}

SSL_CTX *ssl_get_ctx(void)
{
#if !defined(_WIN32) && defined(HAVE_PTHREAD)
	SSL_CTX *cur;
	if (pthread_mutex_lock(&ssl_init_lock) != 0)
		return NULL;
	cur = ctx;
	pthread_mutex_unlock(&ssl_init_lock);
	return cur;
#else
	return ctx;
#endif
}

static int ssl_init_ctx(int is_server, char *errbuf, size_t errbuflen)
{
	char ssl_errbuf[256];
	SSL_CTX *new_ctx = NULL;

	SSL_library_init();
	SSL_load_error_strings();
	OpenSSL_add_ssl_algorithms();

	SSL_METHOD const *meth =
	    is_server ? SSLv23_server_method() : SSLv23_client_method();
	new_ctx = SSL_CTX_new(meth);
	if (new_ctx == NULL)
	{
		ERR_error_string_n(ERR_get_error(), ssl_errbuf, sizeof(ssl_errbuf));
		snprintf(errbuf, errbuflen, "Cannot get a new SSL context: %s", ssl_errbuf);
		goto die;
	}

	SSL_CTX_set_mode(new_ctx, SSL_MODE_AUTO_RETRY);
#ifdef SSL_OP_NO_COMPRESSION
	/*
	 * Always disable TLS-level compression to prevent CRIME-style
	 * attacks (CVE-2012-4929).
	 */
	SSL_CTX_set_options(new_ctx, SSL_OP_NO_COMPRESSION);
#endif

	if (is_server)
	{
		char const *certfile = ssl_certfile[0] ? ssl_certfile : "cert.pem";
		if (1 != SSL_CTX_use_certificate_file(new_ctx, certfile, SSL_FILETYPE_PEM))
		{
			ERR_error_string_n(ERR_get_error(), ssl_errbuf, sizeof(ssl_errbuf));
			snprintf(errbuf, errbuflen, "Cannot read certificate file %s: %s",
			    certfile, ssl_errbuf);
			goto die;
		}

		char const *keyfile = ssl_keyfile[0] ? ssl_keyfile : "key.pem";
		if (1 != SSL_CTX_use_PrivateKey_file(new_ctx, keyfile, SSL_FILETYPE_PEM))
		{
			ERR_error_string_n(ERR_get_error(), ssl_errbuf, sizeof(ssl_errbuf));
			snprintf(errbuf, errbuflen, "Cannot read private key file %s: %s",
			    keyfile, ssl_errbuf);
			goto die;
		}
	}
	else
	{
		const char *rootfile = ssl_get_rootfile();
		if (rootfile != NULL && rootfile[0] != '\0')
		{
			if (! SSL_CTX_load_verify_locations(new_ctx, rootfile, NULL))
			{
				ERR_error_string_n(ERR_get_error(), ssl_errbuf, sizeof(ssl_errbuf));
				snprintf(errbuf, errbuflen, "Cannot read CA list from %s: %s",
				    rootfile, ssl_errbuf);
				goto die;
			}
			SSL_CTX_set_verify(new_ctx, SSL_VERIFY_PEER, NULL);
		}
		else
		{
			SSL_CTX_set_verify(new_ctx, SSL_VERIFY_NONE, NULL);
		}
	}

#if 0
	if (! RAND_load_file(RANDOM, 1024*1024))
	{
		snprintf(errbuf, errbuflen, "Cannot init random");
		goto die;
	}

	if (is_server)
	{
		SSL_CTX_set_session_id_context(new_ctx, (void *)&s_server_session_id_context, sizeof(s_server_session_id_context));
	}
#endif

	ctx = new_ctx;
	return 0;

die:
	if (new_ctx != NULL)
	{
		SSL_CTX_free(new_ctx);
	}
	return -1;
}

#ifdef _WIN32
struct ssl_init_args {
	int is_server;
	char *errbuf;
	size_t errbuflen;
};

static BOOL CALLBACK ssl_init_win32_cb(PINIT_ONCE init_once _U_,
    PVOID param, PVOID *context _U_)
{
	struct ssl_init_args *args = (struct ssl_init_args *)param;
	if (ssl_init_ctx(args->is_server, args->errbuf, args->errbuflen) < 0)
		return FALSE;
	ssl_inited = 1;
	return TRUE;
}
#endif

/*
 * The enable_compression parameter is retained for internal signature
 * compatibility and ignored: TLS-level compression is always disabled
 * to prevent CRIME-style attacks (CVE-2012-4929).
 */
int ssl_init_once(int is_server, int enable_compression _U_, char *errbuf, size_t errbuflen)
{
#ifdef _WIN32
	struct ssl_init_args args;

	args.is_server = is_server;
	args.errbuf = errbuf;
	args.errbuflen = errbuflen;
	if (!InitOnceExecuteOnce(&ssl_init_lock, ssl_init_win32_cb, &args, NULL))
		return -1;
	return 0;
#elif defined(HAVE_PTHREAD)
	int ret = 0;

	if (pthread_mutex_lock(&ssl_init_lock) != 0)
	{
		snprintf(errbuf, errbuflen, "Cannot lock SSL initialization mutex");
		return -1;
	}
	if (!ssl_inited)
	{
		ret = ssl_init_ctx(is_server, errbuf, errbuflen);
		if (ret == 0)
			ssl_inited = 1;
	}
	pthread_mutex_unlock(&ssl_init_lock);
	return ret;
#else
	if (ssl_inited)
		return 0;
	if (ssl_init_ctx(is_server, errbuf, errbuflen) < 0)
		return -1;
	ssl_inited = 1;
	return 0;
#endif
}

SSL *ssl_promotion(int is_server, PCAP_SOCKET s, char *errbuf, size_t errbuflen)
{
	char ssl_errbuf[256];

	if (ssl_init_once(is_server, 0, errbuf, errbuflen) < 0) {
		return NULL;
	}

	SSL *ssl = SSL_new(ctx); // TODO: also a DTLS context
	if (ssl == NULL) {
		ERR_error_string_n(ERR_get_error(), ssl_errbuf, sizeof(ssl_errbuf));
		snprintf(errbuf, errbuflen, "SSL_new(): %s", ssl_errbuf);
		return NULL;
	}

	if (SSL_set_fd(ssl, (int)s) != 1) {
		ERR_error_string_n(ERR_get_error(), ssl_errbuf, sizeof(ssl_errbuf));
		snprintf(errbuf, errbuflen, "SSL_set_fd(): %s", ssl_errbuf);
		SSL_free(ssl);
		return NULL;
	}

	if (is_server) {
		if (SSL_accept(ssl) <= 0) {
			ERR_error_string_n(ERR_get_error(), ssl_errbuf, sizeof(ssl_errbuf));
			snprintf(errbuf, errbuflen, "SSL_accept(): %s", ssl_errbuf);
			SSL_free(ssl);
			return NULL;
		}
	} else {
		if (SSL_connect(ssl) <= 0) {
			ERR_error_string_n(ERR_get_error(), ssl_errbuf, sizeof(ssl_errbuf));
			snprintf(errbuf, errbuflen, "SSL_connect(): %s", ssl_errbuf);
			SSL_free(ssl);
			return NULL;
		}
	}

	return ssl;
}

// Finish using an SSL handle; shut down the connection and free the
// handle.
void ssl_finish(SSL *ssl)
{
	//
	// We won't be using this again, so we can just send the
	// shutdown alert and free up the handle, and have our
	// caller close the socket.
	//
	// XXX - presumably, if the connection is shut down on
	// our side, either our peer won't have a problem sending
	// their shutdown alert or will not treat such a problem
	// as an error.  If this causes errors to be reported,
	// fix that as appropriate.
	//
	SSL_shutdown(ssl);
	SSL_free(ssl);
}

// Same return value as sock_send:
// 0 on OK, -1 on error but closed connection (-2).
int ssl_send(SSL *ssl, char const *buffer, int size, char *errbuf, size_t errbuflen)
{
	int status = SSL_write(ssl, buffer, size);
	if (status > 0)
	{
		// "SSL_write() will only return with success, when the complete contents (...) has been written."
		return 0;
	}
	else
	{
		int ssl_err = SSL_get_error(ssl, status); // TODO: does it pop the error?
		if (ssl_err == SSL_ERROR_ZERO_RETURN)
		{
			return -2;
		}
		else if (ssl_err == SSL_ERROR_SYSCALL)
		{
#ifndef _WIN32
			if (errno == ECONNRESET || errno == EPIPE) return -2;
#endif
		}
		snprintf(errbuf, errbuflen, "SSL_write(): %s",
		    ERR_error_string(ERR_get_error(), NULL));
		return -1;
	}
}

// Returns the number of bytes read, or -1 on syserror, or -2 on SSL error.
int ssl_recv(SSL *ssl, char *buffer, int size, char *errbuf, size_t errbuflen)
{
	int status = SSL_read(ssl, buffer, size);
	if (status <= 0)
	{
		int ssl_err = SSL_get_error(ssl, status);
		if (ssl_err == SSL_ERROR_ZERO_RETURN)
		{
			return 0;
		}
		else if (ssl_err == SSL_ERROR_SYSCALL)
		{
			return -1;
		}
		else
		{
			// Should not happen
			snprintf(errbuf, errbuflen, "SSL_read(): %s",
			    ERR_error_string(ERR_get_error(), NULL));
			return -2;
		}
	}
	else
	{
		return status;
	}
}

#endif // HAVE_OPENSSL
