#include "test-utils.h"

#include <glib.h>
#include <glib/gstdio.h>

#include <stdio.h>
#include <sqlite3.h>
#include "soup-uri-utils-private.h"

#define DB_FILE "hsts-db.sqlite"

GUri *http_uri;
GUri *https_uri;

/* This server pseudo-implements the HSTS spec in order to allow us to
   test the Soup HSTS feature.
 */
static void
server_callback  (SoupServer        *server,
                  SoupServerMessage *msg,
		  const char        *path,
                  GHashTable        *query,
		  gpointer           data)
{
        SoupMessageHeaders *response_headers;
	const char *server_protocol = data;

        response_headers = soup_server_message_get_response_headers (msg);

	if (strcmp (server_protocol, "http") == 0) {
                GUri *uri = g_uri_build (SOUP_HTTP_URI_FLAGS, "https", NULL, "localhost", -1, path, NULL, NULL);
		char *uri_string = g_uri_to_string (uri);
		fprintf (stderr, "server is redirecting to HTTPS\n");
		soup_server_message_set_redirect (msg, SOUP_STATUS_MOVED_PERMANENTLY, uri_string);
		g_uri_unref (uri);
		g_free (uri_string);
	} else if (strcmp (server_protocol, "https") == 0) {
		soup_server_message_set_status (msg, SOUP_STATUS_OK, NULL);
		if (strcmp (path, "/long-lasting") == 0) {
			soup_message_headers_append (response_headers,
						     "Strict-Transport-Security",
						     "max-age=31536000");
		} else if (strcmp (path, "/two-seconds") == 0) {
			soup_message_headers_append (response_headers,
						     "Strict-Transport-Security",
						     "max-age=2");
		} else if (strcmp (path, "/delete") == 0) {
			soup_message_headers_append (response_headers,
						     "Strict-Transport-Security",
						     "max-age=0");
		} else if (strcmp (path, "/subdomains") == 0) {
			soup_message_headers_append (response_headers,
						     "Strict-Transport-Security",
						     "max-age=31536000; includeSubDomains");
		}
                else if (strcmp (path, "/very-long-lasting") == 0) {
			soup_message_headers_append (response_headers,
						     "Strict-Transport-Security",
						     "max-age=631138519");
		} else if (strcmp (path, "/century") == 0) {
			/* Expires after 2106, when Unix time no longer fits in 32 bits. */
			soup_message_headers_append (response_headers,
						     "Strict-Transport-Security",
						     "max-age=3155760000");
		} else if (strcmp (path, "/huge-max-age") == 0) {
			/* Too far in the future to be represented by a GDateTime. */
			soup_message_headers_append (response_headers,
						     "Strict-Transport-Security",
						     "max-age=999999999999");
		}
	}
}

static void
hsts_enforced_cb (SoupMessage *msg,
		  gboolean    *enforced)
{
	*enforced = TRUE;
}

static void
session_get_uri (SoupSession *session,
                 const char  *uri,
                 SoupStatus   expected_status,
                 gboolean     expected_enforced)
{
	SoupMessage *msg;
        GBytes *body;
        GError *error = NULL;
        gboolean enforced = FALSE;

	msg = soup_message_new ("GET", uri);
        g_signal_connect (msg, "hsts-enforced", G_CALLBACK (hsts_enforced_cb), &enforced);
	soup_message_add_flags (msg, SOUP_MESSAGE_NO_REDIRECT);
	body = soup_session_send_and_read (session, msg, NULL, &error);
	if (expected_status == SOUP_STATUS_NONE)
		g_assert_error (error, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE);
	else
		g_assert_no_error (error);
	soup_test_assert_message_status (msg, expected_status);
        g_assert_true (enforced == expected_enforced);
        g_clear_error (&error);
        g_bytes_unref (body);
	g_object_unref (msg);
}

/* The HSTS specification does not handle custom ports, so we need to
 * rewrite the URI in the request and add the port where the server is
 * listening before it is sent, to be able to connect to the localhost
 * port where the server is actually running.
 */
static void
rewrite_message_uri (SoupMessage *msg)
{
	GUri *new_uri;
	if (soup_uri_is_http (soup_message_get_uri (msg)))
		new_uri = soup_uri_copy (soup_message_get_uri (msg), SOUP_URI_PORT, g_uri_get_port (http_uri), SOUP_URI_NONE);
	else if (soup_uri_is_https (soup_message_get_uri (msg)))
		new_uri = soup_uri_copy (soup_message_get_uri (msg), SOUP_URI_PORT, g_uri_get_port (https_uri), SOUP_URI_NONE);
	else
		g_assert_not_reached();
	soup_message_set_uri (msg, new_uri);
	g_uri_unref (new_uri);
}

static void
on_message_restarted (SoupMessage *msg,
		     gpointer data)
{
	rewrite_message_uri (msg);
}

static void
on_request_queued (SoupSession *session,
		   SoupMessage *msg,
		   gpointer data)
{
	g_signal_connect (msg, "restarted", G_CALLBACK (on_message_restarted), NULL);

	rewrite_message_uri (msg);
}

/* Returns the value stored in @column for @host, asserting that
 * SQLite stored it as an INTEGER and not, for example, as a REAL. */
static gint64
get_stored_integer (const char *host,
		    const char *column)
{
	sqlite3 *db;
	sqlite3_stmt *stmt;
	char *query;
	gint64 value;

	g_assert_cmpint (sqlite3_open (DB_FILE, &db), ==, SQLITE_OK);
	query = sqlite3_mprintf ("SELECT %s FROM soup_hsts_policies WHERE host=%Q;", column, host);
	g_assert_cmpint (sqlite3_prepare_v2 (db, query, -1, &stmt, NULL), ==, SQLITE_OK);
	g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
	g_assert_cmpint (sqlite3_column_type (stmt, 0), ==, SQLITE_INTEGER);
	value = sqlite3_column_int64 (stmt, 0);
	sqlite3_finalize (stmt);
	sqlite3_free (query);
	sqlite3_close (db);

	return value;
}

/* Returns the only policy in a new SoupHSTSEnforcerDB for DB_FILE. */
static SoupHSTSPolicy *
load_only_policy (void)
{
	SoupHSTSEnforcer *enforcer = soup_hsts_enforcer_db_new (DB_FILE);
	GList *policies = soup_hsts_enforcer_get_policies (enforcer, FALSE);
	SoupHSTSPolicy *policy;

	g_assert_cmpint (g_list_length (policies), ==, 1);
	policy = policies->data;
	g_list_free (policies);
	g_object_unref (enforcer);

	return policy;
}

static SoupSession *
hsts_db_session_new (void)
{
	SoupHSTSEnforcer *hsts_db = soup_hsts_enforcer_db_new (DB_FILE);

	SoupSession *session = soup_test_session_new (NULL);
        soup_session_add_feature (session, SOUP_SESSION_FEATURE (hsts_db));
	g_signal_connect (session, "request-queued", G_CALLBACK (on_request_queued), NULL);
	g_object_unref (hsts_db);

	return session;
}


static void
do_hsts_db_persistency_test (void)
{
	SoupSession *session = hsts_db_session_new ();
	session_get_uri (session, "https://localhost/long-lasting", SOUP_STATUS_OK, FALSE);
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	session = hsts_db_session_new ();
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	g_remove (DB_FILE);
}

static void
do_hsts_db_subdomains_test (void)
{
	SoupSession *session = hsts_db_session_new ();
	session_get_uri (session, "https://localhost/subdomains", SOUP_STATUS_OK, FALSE);
	soup_test_session_abort_unref (session);

	session = hsts_db_session_new ();
	session_get_uri (session, "http://subdomain.localhost", SOUP_STATUS_NONE, TRUE);
	soup_test_session_abort_unref (session);

	g_remove (DB_FILE);
}

static void
do_hsts_db_large_max_age_test (void)
{
	SoupSession *session = hsts_db_session_new ();
	session_get_uri (session, "https://localhost/very-long-lasting", SOUP_STATUS_OK, FALSE);
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	session = hsts_db_session_new ();
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	g_remove (DB_FILE);
}

static void
do_hsts_db_host_case_test (void)
{
	SoupSession *session = hsts_db_session_new ();

	/* Host names are case-insensitive, so the policy noted for
	 * "localhost" is updated and then deleted by "LOCALHOST". */
	session_get_uri (session, "https://localhost/subdomains", SOUP_STATUS_OK, FALSE);
	session_get_uri (session, "https://LOCALHOST/long-lasting", SOUP_STATUS_OK, FALSE);
	session_get_uri (session, "https://LOCALHOST/delete", SOUP_STATUS_OK, FALSE);
	session_get_uri (session, "http://localhost", SOUP_STATUS_MOVED_PERMANENTLY, FALSE);
	soup_test_session_abort_unref (session);

	/* The deleted policy must not come back from the database. */
	session = hsts_db_session_new ();
	session_get_uri (session, "http://localhost", SOUP_STATUS_MOVED_PERMANENTLY, FALSE);
	soup_test_session_abort_unref (session);

	g_remove (DB_FILE);
}

static void
do_hsts_db_century_test (void)
{
	SoupSession *session = hsts_db_session_new ();
	session_get_uri (session, "https://localhost/century", SOUP_STATUS_OK, FALSE);
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	/* Check the stored value directly, as the reload below only
	 * fails where long is 32 bits. */
	g_assert_cmpint (get_stored_integer ("localhost", "expiry"), >, G_MAXUINT32);

	session = hsts_db_session_new ();
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	g_remove (DB_FILE);
}

static void
do_hsts_db_huge_max_age_test (void)
{
	SoupSession *session = hsts_db_session_new ();
	session_get_uri (session, "https://localhost/huge-max-age", SOUP_STATUS_OK, FALSE);
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	/* The policy must have been persisted. */
	session = hsts_db_session_new ();
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	g_remove (DB_FILE);
}

static void
do_hsts_db_huge_expiry_test (void)
{
	sqlite3 *db;
	SoupSession *session;
	SoupHSTSPolicy *policy;

	/* A stored expiry beyond what GDateTime can represent must
	 * still load as a persistent, valid policy. */
	g_remove (DB_FILE);
	g_assert_cmpint (sqlite3_open (DB_FILE, &db), ==, SQLITE_OK);
	g_assert_cmpint (sqlite3_exec (db,
				       "CREATE TABLE soup_hsts_policies (id INTEGER PRIMARY KEY, host TEXT UNIQUE, max_age INTEGER, expiry INTEGER, include_subdomains INTEGER);"
				       "INSERT INTO soup_hsts_policies VALUES (NULL, 'localhost', 999999999999, 999999999999999, 0);",
				       NULL, NULL, NULL), ==, SQLITE_OK);
	sqlite3_close (db);

	policy = load_only_policy ();
	g_assert_false (soup_hsts_policy_is_session_policy (policy));
	g_assert_cmpint (g_date_time_get_year (soup_hsts_policy_get_expires (policy)), ==, 9999);
	soup_hsts_policy_free (policy);

	session = hsts_db_session_new ();
	session_get_uri (session, "http://localhost", SOUP_STATUS_OK, TRUE);
	soup_test_session_abort_unref (session);

	g_remove (DB_FILE);
}

static void
do_hsts_db_ulong_max_max_age_test (void)
{
	SoupHSTSEnforcer *enforcer;
	SoupHSTSPolicy *policy, *reloaded;

	/* Where long is 64 bits, G_MAXULONG doesn't fit in SQLite's
	 * signed integers. It must still be stored as an integer and
	 * come back unchanged, so that seeing the same header again
	 * doesn't change the policy. */
	g_remove (DB_FILE);
	enforcer = soup_hsts_enforcer_db_new (DB_FILE);
	policy = soup_hsts_policy_new ("localhost", G_MAXULONG, FALSE);
	soup_hsts_enforcer_set_policy (enforcer, policy);
	g_object_unref (enforcer);

	g_assert_cmpuint (get_stored_integer ("localhost", "max_age"), ==, soup_hsts_policy_get_max_age (policy));

	reloaded = load_only_policy ();
	g_assert_cmpuint (soup_hsts_policy_get_max_age (reloaded), ==, soup_hsts_policy_get_max_age (policy));
	g_assert_true (soup_hsts_policy_equal (reloaded, policy));
	soup_hsts_policy_free (reloaded);
	soup_hsts_policy_free (policy);

	g_remove (DB_FILE);
}

int
main (int argc, char **argv)
{
	int ret;
	SoupServer *server;
	SoupServer *https_server = NULL;

	test_init (argc, argv, NULL);

	server = soup_test_server_new (SOUP_TEST_SERVER_IN_THREAD);
	soup_server_add_handler (server, NULL, server_callback, "http", NULL);
	http_uri = soup_test_server_get_uri (server, "http", NULL);

	if (tls_available) {
		https_server = soup_test_server_new (SOUP_TEST_SERVER_IN_THREAD);
		soup_server_add_handler (https_server, NULL, server_callback, "https", NULL);
		https_uri = soup_test_server_get_uri (https_server, "https", NULL);
	}

	g_test_add_func ("/hsts-db/basic", do_hsts_db_persistency_test);
	g_test_add_func ("/hsts-db/subdomains", do_hsts_db_subdomains_test);
	g_test_add_func ("/hsts-db/large-max-age", do_hsts_db_large_max_age_test);
	g_test_add_func ("/hsts-db/host-case", do_hsts_db_host_case_test);
	g_test_add_func ("/hsts-db/century", do_hsts_db_century_test);
	g_test_add_func ("/hsts-db/huge-max-age", do_hsts_db_huge_max_age_test);
	g_test_add_func ("/hsts-db/huge-expiry", do_hsts_db_huge_expiry_test);
	g_test_add_func ("/hsts-db/ulong-max-max-age", do_hsts_db_ulong_max_max_age_test);

	ret = g_test_run ();

	g_uri_unref (http_uri);
	soup_test_server_quit_unref (server);

	if (tls_available) {
		g_uri_unref (https_uri);
		soup_test_server_quit_unref (https_server);
	}

	test_cleanup ();
	return ret;
}
