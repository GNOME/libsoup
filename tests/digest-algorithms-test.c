/* -*- Mode: C; tab-width: 8; indent-tabs-mode: t; c-basic-offset: 8 -*- */

#include "test-utils.h"
#include "soup-auth-digest-private.h"

#define REALM    "digest-algorithms-test"
#define NONCE    "dcd98b7102dd2f0e8b11d0f600bfb0c093"
#define NONCE2   "e966c932a9242554e42c8ee200cec7f6"
#define USER     "Mufasa"
#define PASSWORD "Circle of Life"

/* RFC 7616, section 3.9.1 */
#define RFC_REALM  "http-auth@example.org"
#define RFC_NONCE  "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"
#define RFC_CNONCE "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
#define RFC_URI    "/dir/index.html"

static void
do_rfc7616_test (void)
{
	static const struct {
		SoupAuthDigestAlgorithm algorithm;
		const char *response;
	} vectors[] = {
		{ SOUP_AUTH_DIGEST_ALGORITHM_MD5,
		  "8ca523f5e9506fed4657c9700eebdbec" },
		{ SOUP_AUTH_DIGEST_ALGORITHM_SHA256,
		  "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1" },
		/* not in the RFC, same input */
		{ SOUP_AUTH_DIGEST_ALGORITHM_SHA256_SESS,
		  "2fd51b3a77ad75bad6afad6003e818d767133c46d9e2749e7f5232ae1ea3efd7" },
	};

	for (guint i = 0; i < G_N_ELEMENTS (vectors); i++) {
		char hex_urp[SOUP_AUTH_DIGEST_HEX_SIZE];
		char hex_a1[SOUP_AUTH_DIGEST_HEX_SIZE];
		char response[SOUP_AUTH_DIGEST_HEX_SIZE];

		soup_auth_digest_compute_hex_urp (vectors[i].algorithm,
						  USER, RFC_REALM, PASSWORD,
						  hex_urp);
		soup_auth_digest_compute_hex_a1 (hex_urp, vectors[i].algorithm,
						 RFC_NONCE, RFC_CNONCE, hex_a1);
		soup_auth_digest_compute_response (vectors[i].algorithm,
						   "GET", RFC_URI, hex_a1,
						   SOUP_AUTH_DIGEST_QOP_AUTH,
						   RFC_NONCE, RFC_CNONCE, 1,
						   response);
		g_assert_cmpstr (response, ==, vectors[i].response);
	}
}

static void
do_parse_algorithm_test (void)
{
	static const struct {
		const char *name;
		SoupAuthDigestAlgorithm algorithm;
	} algorithms[] = {
		{ NULL, SOUP_AUTH_DIGEST_ALGORITHM_MD5 },
		{ "MD5", SOUP_AUTH_DIGEST_ALGORITHM_MD5 },
		{ "md5-sess", SOUP_AUTH_DIGEST_ALGORITHM_MD5_SESS },
		{ "SHA-256", SOUP_AUTH_DIGEST_ALGORITHM_SHA256 },
		{ "sha-256-SESS", SOUP_AUTH_DIGEST_ALGORITHM_SHA256_SESS },
		{ "SHA-512-256", SOUP_AUTH_DIGEST_ALGORITHM_NONE },
		{ "FAKE", SOUP_AUTH_DIGEST_ALGORITHM_NONE },
	};

	for (guint i = 0; i < G_N_ELEMENTS (algorithms); i++) {
		g_assert_cmpint (soup_auth_digest_parse_algorithm (algorithms[i].name), ==,
				 algorithms[i].algorithm);
	}
}

/* SoupAuthDomainDigest only does MD5, so check the requests by hand */
typedef struct {
	const char * const *offered;
	const char * const *offered_stale;
	const char *nonce;
	char *used_algorithm;
} ServerData;

static gboolean
check_authorization (ServerData        *data,
		     SoupServerMessage *msg,
		     const char        *header)
{
	GHashTable *params;
	const char *algorithm_name, *uri, *nonce, *cnonce, *nc, *response;
	SoupAuthDigestAlgorithm algorithm;
	char hex_urp[SOUP_AUTH_DIGEST_HEX_SIZE];
	char hex_a1[SOUP_AUTH_DIGEST_HEX_SIZE];
	char expected[SOUP_AUTH_DIGEST_HEX_SIZE];
	gboolean ok = FALSE;

	if (!g_str_has_prefix (header, "Digest "))
		return FALSE;

	params = soup_header_parse_param_list (header + strlen ("Digest "));
	algorithm_name = g_hash_table_lookup (params, "algorithm");
	uri = g_hash_table_lookup (params, "uri");
	nonce = g_hash_table_lookup (params, "nonce");
	cnonce = g_hash_table_lookup (params, "cnonce");
	nc = g_hash_table_lookup (params, "nc");
	response = g_hash_table_lookup (params, "response");

	if (!algorithm_name || !uri || !nonce || !cnonce || !nc || !response ||
	    !g_strv_contains (data->offered, algorithm_name) ||
	    g_strcmp0 (nonce, data->nonce) != 0 ||
	    g_strcmp0 (g_hash_table_lookup (params, "username"), USER) != 0 ||
	    g_strcmp0 (g_hash_table_lookup (params, "qop"), "auth") != 0)
		goto out;

	algorithm = soup_auth_digest_parse_algorithm (algorithm_name);
	soup_auth_digest_compute_hex_urp (algorithm, USER, REALM, PASSWORD, hex_urp);
	soup_auth_digest_compute_hex_a1 (hex_urp, algorithm, nonce, cnonce, hex_a1);
	soup_auth_digest_compute_response (algorithm,
					   soup_server_message_get_method (msg),
					   uri, hex_a1, SOUP_AUTH_DIGEST_QOP_AUTH,
					   nonce, cnonce, strtoul (nc, NULL, 16),
					   expected);
	ok = strcmp (response, expected) == 0;
	if (ok) {
		g_free (data->used_algorithm);
		data->used_algorithm = g_strdup (algorithm_name);
	}

out:
	soup_header_free_param_list (params);
	return ok;
}

static void
server_callback (SoupServer        *server,
		 SoupServerMessage *msg,
		 const char        *path,
		 GHashTable        *query,
		 gpointer           user_data)
{
	ServerData *data = user_data;
	SoupMessageHeaders *response_headers = soup_server_message_get_response_headers (msg);
	const char *authorization;
	gboolean stale = FALSE;

	authorization = soup_message_headers_get_one (soup_server_message_get_request_headers (msg),
						      "Authorization");
	if (authorization && check_authorization (data, msg, authorization)) {
		if (!data->offered_stale) {
			soup_server_message_set_status (msg, SOUP_STATUS_OK, NULL);
			return;
		}

		/* Reject the first good response with a stale nonce */
		data->offered = data->offered_stale;
		data->offered_stale = NULL;
		data->nonce = NONCE2;
		stale = TRUE;
	}

	for (guint i = 0; data->offered[i]; i++) {
		char *challenge;

		challenge = g_strdup_printf ("Digest realm=\"%s\", qop=\"auth\", "
					     "algorithm=%s, nonce=\"%s\"%s",
					     REALM, data->offered[i], data->nonce,
					     stale ? ", stale=true" : "");
		soup_message_headers_append (response_headers, "WWW-Authenticate", challenge);
		g_free (challenge);
	}
	soup_server_message_set_status (msg, SOUP_STATUS_UNAUTHORIZED, NULL);
}

typedef struct {
	int n_authenticate;
	int n_retrying;
} ClientData;

static gboolean
authenticate_cb (SoupMessage *msg,
		 SoupAuth    *auth,
		 gboolean     retrying,
		 gpointer     user_data)
{
	ClientData *client = user_data;

	client->n_authenticate++;
	if (retrying)
		client->n_retrying++;
	if (client->n_authenticate > 2)
		return FALSE;

	soup_auth_authenticate (auth, USER, PASSWORD);
	return TRUE;
}

typedef struct {
	const char * const offered[4];
	const char * const offered_stale[2];
	guint status;
	const char *algorithm;
	int n_authenticate;
} AlgorithmTest;

static const AlgorithmTest algorithm_tests[] = {
	/* the server's order of preference wins */
	{ { "SHA-256", "MD5", NULL }, { NULL }, SOUP_STATUS_OK, "SHA-256", 1 },
	{ { "MD5", "SHA-256", NULL }, { NULL }, SOUP_STATUS_OK, "MD5", 1 },
	{ { "SHA-256-sess", NULL }, { NULL }, SOUP_STATUS_OK, "SHA-256-sess", 1 },
	{ { "MD5-sess", NULL }, { NULL }, SOUP_STATUS_OK, "MD5-sess", 1 },
	{ { "SHA-512-256", "SHA-256", "MD5", NULL }, { NULL }, SOUP_STATUS_OK, "SHA-256", 1 },
	{ { "SHA-512-256", NULL }, { NULL }, SOUP_STATUS_UNAUTHORIZED, NULL, 0 },
	/* stale nonce: only ask again if the hash changed */
	{ { "SHA-256", NULL }, { "SHA-256-sess", NULL }, SOUP_STATUS_OK, "SHA-256-sess", 1 },
	{ { "SHA-256", NULL }, { "MD5", NULL }, SOUP_STATUS_OK, "MD5", 2 },
};

static void
do_algorithm_test (gconstpointer test_data)
{
	const AlgorithmTest *test = test_data;
	ServerData data = { test->offered, NULL, NONCE, NULL };
	ClientData client = { 0, 0 };
	SoupServer *server;
	SoupSession *session;
	SoupMessage *msg;
	GUri *uri;
	guint status;

	if (test->offered_stale[0])
		data.offered_stale = test->offered_stale;

	server = soup_test_server_new (SOUP_TEST_SERVER_IN_THREAD);
	soup_server_add_handler (server, NULL, server_callback, &data, NULL);
	uri = soup_test_server_get_uri (server, "http", NULL);

	session = soup_test_session_new (NULL);
	msg = soup_message_new_from_uri (SOUP_METHOD_GET, uri);
	g_signal_connect (msg, "authenticate",
			  G_CALLBACK (authenticate_cb), &client);
	status = soup_test_session_send_message (session, msg);

	g_assert_cmpuint (status, ==, test->status);
	g_assert_cmpstr (data.used_algorithm, ==, test->algorithm);
	g_assert_cmpint (client.n_authenticate, ==, test->n_authenticate);
	g_assert_cmpint (client.n_retrying, ==, test->n_authenticate > 1 ? 1 : 0);

	g_object_unref (msg);
	soup_test_session_abort_unref (session);
	g_uri_unref (uri);
	soup_test_server_quit_unref (server);
	g_free (data.used_algorithm);
}

int
main (int argc, char **argv)
{
	int ret;

	test_init (argc, argv, NULL);

	g_test_add_func ("/digest-algorithms/rfc7616", do_rfc7616_test);
	g_test_add_func ("/digest-algorithms/parse", do_parse_algorithm_test);
	for (guint i = 0; i < G_N_ELEMENTS (algorithm_tests); i++) {
		char *path = g_strdup_printf ("/digest-algorithms/negotiate/%u", i);

		g_test_add_data_func (path, &algorithm_tests[i], do_algorithm_test);
		g_free (path);
	}

	ret = g_test_run ();

	test_cleanup ();
	return ret;
}
