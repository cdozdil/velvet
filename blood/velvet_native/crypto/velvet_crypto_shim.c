/* velvet_crypto_shim: the brain's whole OpenSSL surface.
 *
 * - Every function returns 0 (or a count) on success and a negative VC_* code
 *   on failure. Lengths arrive as size_t and are checked before OpenSSL sees
 *   them as int.
 * - Nothing keeps a caller's pointer after it returns. Keys, contexts and
 *   connections are opaque pointers that the Blood side holds in `linear`
 *   structs, so each is freed exactly once.
 * - The error queue is drained on every failure, so an error in one operation
 *   can never be read as the result of the next one on the same thread.
 * - No global state.
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "velvet.native.crypto needs OpenSSL 3.0 or newer"
#endif
#ifndef OPENSSL_THREADS
#error "velvet.native.crypto needs a thread-safe OpenSSL"
#endif

enum {
    VC_OK = 0,
    VC_BACKEND = -1,
    VC_INVALID = -2,
    VC_BAD_KEY = -3,
    VC_BAD_SIGNATURE = -4,
    /* TLS */
    VC_WANT_IO = -10,
    VC_CLOSED = -11,
    VC_UNTRUSTED = -12,
    VC_PROTOCOL = -13
};

enum { SHA256_LEN = 32, P256_POINT_LEN = 65, P256_SIG_MAX = 72 };

static int fail(int code) {
    ERR_clear_error();
    return code;
}

/* An empty Blood slice may be NULL; OpenSSL wants a pointer all the same. */
static const uint8_t *in(const uint8_t *p, size_t n) {
    static const uint8_t none = 0;
    return n == 0 ? &none : p;
}

uint64_t vc_openssl_version(void) {
    return OpenSSL_version_num();
}

/* ---------------------------------------------------------------- digests */

int32_t vc_sha256(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    if (out_len != SHA256_LEN) return VC_INVALID;
    if (EVP_Digest(in(data, len), len, out, NULL, EVP_sha256(), NULL) != 1) return fail(VC_BACKEND);
    return VC_OK;
}

int32_t vc_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                       uint8_t *out, size_t out_len) {
    unsigned int written = 0;
    if (out_len != SHA256_LEN || key_len > INT_MAX) return VC_INVALID;
    if (HMAC(EVP_sha256(), in(key, key_len), (int)key_len, in(data, len), len, out, &written) == NULL ||
        written != SHA256_LEN)
        return fail(VC_BACKEND);
    return VC_OK;
}

int32_t vc_pbkdf2_sha256(const uint8_t *password, size_t password_len, const uint8_t *salt,
                         size_t salt_len, uint32_t iterations, uint8_t *out, size_t out_len) {
    if (password_len > INT_MAX || salt_len > INT_MAX || out_len == 0 || out_len > INT_MAX ||
        iterations == 0 || iterations > INT_MAX)
        return VC_INVALID;
    if (PKCS5_PBKDF2_HMAC((const char *)in(password, password_len), (int)password_len,
                          in(salt, salt_len), (int)salt_len, (int)iterations, EVP_sha256(),
                          (int)out_len, out) != 1)
        return fail(VC_BACKEND);
    return VC_OK;
}

int32_t vc_random(uint8_t *out, size_t len) {
    if (len > INT_MAX) return VC_INVALID;
    if (len > 0 && RAND_bytes(out, (int)len) != 1) return fail(VC_BACKEND);
    return VC_OK;
}

/* 1 when equal. The lengths are public; the contents are compared in constant time. */
int32_t vc_equal(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    return a_len == b_len && CRYPTO_memcmp(in(a, a_len), in(b, b_len), a_len) == 0;
}

/* ------------------------------------------------------------ P-256 ECDSA */

static int is_p256(EVP_PKEY *key) {
    char group[64];
    size_t len = 0;
    return EVP_PKEY_is_a(key, "EC") && EVP_PKEY_get_group_name(key, group, sizeof group, &len) == 1 &&
           OBJ_txt2nid(group) == NID_X9_62_prime256v1;
}

EVP_PKEY *vc_p256_generate(void) {
    EVP_PKEY *key = EVP_EC_gen("P-256");
    if (key == NULL) ERR_clear_error();
    return key;
}

/* Accepts exactly one unencrypted PKCS#8 document holding a consistent P-256 pair. */
EVP_PKEY *vc_p256_from_pkcs8(const uint8_t *der, size_t len) {
    const uint8_t *at = der;
    PKCS8_PRIV_KEY_INFO *info;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *check = NULL;
    int ok;
    if (len == 0 || len > 4096) return NULL;
    info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &at, (long)len);
    if (info != NULL && at == der + len) key = EVP_PKCS82PKEY(info);
    PKCS8_PRIV_KEY_INFO_free(info);
    ok = key != NULL && is_p256(key) && (check = EVP_PKEY_CTX_new(key, NULL)) != NULL &&
         EVP_PKEY_check(check) == 1;
    EVP_PKEY_CTX_free(check);
    ERR_clear_error();
    if (ok) return key;
    EVP_PKEY_free(key);
    return NULL;
}

/* Returns the document's length. */
int32_t vc_p256_to_pkcs8(EVP_PKEY *key, uint8_t *out, size_t cap) {
    PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(key);
    uint8_t *der = NULL;
    int len = info == NULL ? -1 : i2d_PKCS8_PRIV_KEY_INFO(info, &der);
    PKCS8_PRIV_KEY_INFO_free(info);
    if (len <= 0) return fail(VC_BACKEND);
    if ((size_t)len <= cap) memcpy(out, der, (size_t)len);
    OPENSSL_clear_free(der, (size_t)len);
    return (size_t)len <= cap ? len : VC_INVALID;
}

/* The uncompressed SEC1 point: 0x04, X, Y. */
int32_t vc_p256_public(EVP_PKEY *key, uint8_t *out, size_t out_len) {
    uint8_t *point = NULL;
    size_t len;
    if (out_len != P256_POINT_LEN) return VC_INVALID;
    len = EVP_PKEY_get1_encoded_public_key(key, &point);
    if (len == P256_POINT_LEN && point[0] == 4) memcpy(out, point, len);
    else len = 0;
    OPENSSL_free(point);
    return len == P256_POINT_LEN ? VC_OK : fail(VC_BACKEND);
}

/* ASN.1 DER ECDSA over SHA-256. Returns the signature's length. */
int32_t vc_p256_sign(EVP_PKEY *key, const uint8_t *msg, size_t len, uint8_t *out, size_t cap) {
    EVP_MD_CTX *ctx;
    size_t written = cap;
    int ok;
    if (cap < P256_SIG_MAX) return VC_INVALID;
    ctx = EVP_MD_CTX_new();
    ok = ctx != NULL && EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key) == 1 &&
         EVP_DigestSign(ctx, out, &written, in(msg, len), len) == 1;
    EVP_MD_CTX_free(ctx);
    return ok ? (int32_t)written : fail(VC_BACKEND);
}

int32_t vc_p256_verify(const uint8_t *point, size_t point_len, const uint8_t *msg, size_t len,
                       const uint8_t *sig, size_t sig_len) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *kctx = NULL;
    EVP_MD_CTX *ctx = NULL;
    char group[] = "P-256";
    int rc = VC_BAD_KEY;
    OSSL_PARAM params[3];
    if (point_len != P256_POINT_LEN || point[0] != 4) return VC_BAD_KEY;
    params[0] = OSSL_PARAM_construct_utf8_string("group", group, 0);
    params[1] = OSSL_PARAM_construct_octet_string("pub", (void *)point, point_len);
    params[2] = OSSL_PARAM_construct_end();
    kctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (kctx != NULL && EVP_PKEY_fromdata_init(kctx) == 1 &&
        EVP_PKEY_fromdata(kctx, &key, EVP_PKEY_PUBLIC_KEY, params) == 1) {
        ctx = EVP_MD_CTX_new();
        if (ctx == NULL || EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key) != 1)
            rc = VC_BACKEND;
        else
            rc = EVP_DigestVerify(ctx, in(sig, sig_len), sig_len, in(msg, len), len) == 1
                     ? VC_OK
                     : VC_BAD_SIGNATURE;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(key);
    return fail(rc);
}

void vc_p256_free(EVP_PKEY *key) {
    EVP_PKEY_free(key);
}

/* -------------------------------------------------------------- TLS client
 *
 * A connection only ever touches two memory BIOs. The Blood side moves
 * ciphertext between them and a socket, so nothing here blocks.
 */

/* `extra_ca` is a PEM certificate trusted besides the system roots, for a
 * private CA; empty for none. */
SSL_CTX *vc_tls_ctx_new(const uint8_t *extra_ca, size_t extra_len) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    int ok = ctx != NULL && SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1 &&
             SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1 &&
             SSL_CTX_set_default_verify_paths(ctx) == 1;
    if (ok && extra_len > 0) {
        BIO *pem = extra_len > INT_MAX ? NULL : BIO_new_mem_buf(extra_ca, (int)extra_len);
        X509 *cert = pem == NULL ? NULL : PEM_read_bio_X509(pem, NULL, NULL, NULL);
        ok = cert != NULL && X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), cert) == 1;
        X509_free(cert);
        BIO_free(pem);
    }
    if (ok) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                                  SSL_MODE_RELEASE_BUFFERS);
        SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    }
    ERR_clear_error();
    if (ok) return ctx;
    SSL_CTX_free(ctx);
    return NULL;
}

void vc_tls_ctx_free(SSL_CTX *ctx) {
    SSL_CTX_free(ctx);
}

/* `host` is a DNS name (sent as SNI and matched against the certificate) or an
 * IP literal (matched as an address; RFC 6066 forbids it in SNI). The
 * connection holds its own reference to the context. */
SSL *vc_tls_new(SSL_CTX *ctx, const char *host) {
    SSL *ssl = SSL_new(ctx);
    BIO *rx = BIO_new(BIO_s_mem());
    BIO *tx = BIO_new(BIO_s_mem());
    int ok = 0;
    if (ssl == NULL || rx == NULL || tx == NULL || host[0] == '\0') {
        BIO_free(rx);
        BIO_free(tx);
        SSL_free(ssl);
        ERR_clear_error();
        return NULL;
    }
    /* An empty BIO means "no bytes yet", not end of stream. */
    BIO_set_mem_eof_return(rx, -1);
    BIO_set_mem_eof_return(tx, -1);
    SSL_set_bio(ssl, rx, tx);
    SSL_set_connect_state(ssl);
    /* Fails, changing nothing, when `host` is not an address. */
    ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) == 1;
    if (!ok) {
        X509_VERIFY_PARAM_set_hostflags(SSL_get0_param(ssl), X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        ok = X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), host, 0) == 1 &&
             SSL_set_tlsext_host_name(ssl, host) == 1;
    }
    ERR_clear_error();
    if (ok) return ssl;
    SSL_free(ssl);
    return NULL;
}

/* Map a non-positive SSL_* result. Reads and clears the error queue. */
static int32_t outcome(SSL *ssl, int rc) {
    int code;
    switch (SSL_get_error(ssl, rc)) {
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE: code = VC_WANT_IO; break;
    case SSL_ERROR_ZERO_RETURN: code = VC_CLOSED; break;
    default: code = SSL_get_verify_result(ssl) != X509_V_OK ? VC_UNTRUSTED : VC_PROTOCOL; break;
    }
    return fail(code);
}

/* 0 when established. */
int32_t vc_tls_handshake(SSL *ssl) {
    int rc;
    ERR_clear_error();
    rc = SSL_do_handshake(ssl);
    return rc == 1 ? VC_OK : outcome(ssl, rc);
}

/* Ciphertext from the socket. */
int32_t vc_tls_put(SSL *ssl, const uint8_t *data, size_t len) {
    size_t n = 0;
    if (len == 0) return VC_OK;
    if (BIO_write_ex(SSL_get_rbio(ssl), data, len, &n) != 1 || n != len) return fail(VC_BACKEND);
    return VC_OK;
}

/* The socket reached end of stream. Without a close_notify before it, the next
 * read reports VC_PROTOCOL: a truncated body is never a complete one. */
void vc_tls_put_eof(SSL *ssl) {
    BIO_set_mem_eof_return(SSL_get_rbio(ssl), 0);
}

/* Ciphertext for the socket; returns the number of bytes, 0 when there are none. */
int32_t vc_tls_take(SSL *ssl, uint8_t *out, size_t cap) {
    BIO *tx = SSL_get_wbio(ssl);
    size_t n = 0;
    if (cap > INT_MAX) cap = INT_MAX;
    if (BIO_ctrl_pending(tx) == 0 || cap == 0) return 0;
    if (BIO_read_ex(tx, out, cap, &n) != 1) return fail(VC_BACKEND);
    return (int32_t)n;
}

/* Plaintext; returns the number of bytes (> 0). */
int32_t vc_tls_read(SSL *ssl, uint8_t *out, size_t cap) {
    int n;
    if (cap == 0) return VC_INVALID;
    ERR_clear_error();
    n = SSL_read(ssl, out, cap > INT_MAX ? INT_MAX : (int)cap);
    return n > 0 ? n : outcome(ssl, n);
}

/* Returns how much plaintext was accepted (> 0); one record at most. */
int32_t vc_tls_write(SSL *ssl, const uint8_t *data, size_t len) {
    int n;
    if (len == 0) return VC_INVALID;
    ERR_clear_error();
    n = SSL_write(ssl, data, len > INT_MAX ? INT_MAX : (int)len);
    return n > 0 ? n : outcome(ssl, n);
}

/* Queue our close_notify. */
void vc_tls_close(SSL *ssl) {
    if (SSL_is_init_finished(ssl)) (void)SSL_shutdown(ssl);
    ERR_clear_error();
}

/* 0x0303 for TLS 1.2, 0x0304 for TLS 1.3. */
int32_t vc_tls_version(SSL *ssl) {
    return SSL_version(ssl);
}

/* Why the peer's certificate was refused; returns the text's length, 0 if it was not. */
int32_t vc_tls_verify_error(SSL *ssl, uint8_t *out, size_t cap) {
    long why = SSL_get_verify_result(ssl);
    const char *text = why == X509_V_OK ? "" : X509_verify_cert_error_string(why);
    size_t len = strlen(text);
    if (len > cap) len = cap;
    memcpy(out, text, len);
    return (int32_t)len;
}

void vc_tls_free(SSL *ssl) {
    SSL_free(ssl);
}
