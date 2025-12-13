// Supported types:
// void, pointer, int, uint, long, ulong, char, uchar, float, double, int8, uint8, int16, uint16, int32, uint32, int64, uint64 and bool.
const logger = require("./logger");

let cachedModule = null;

// Helper to resolve the module safely
function getModule() {
  if (cachedModule) return cachedModule;

  // Check if options exist yet
  if (!global.program_options?.lib) {
    throw new Error(
      "global.program_options is not set yet! Ensure you set it before calling native functions.",
    );
  }
  logger.debug(`Retrieving module ${global.program_options.lib}`);
  // Get the module and cache it so we don't look it up every time
  cachedModule = Process.getModuleByName(global.program_options.lib);
  return cachedModule;
}

function lazyNative(name, retType, argTypes) {
  let func = null;
  return function (...args) {
    // Initialize on first call
    if (!func) {
      const mod = getModule(); // This will trigger the error if options aren't ready
      const ptr = mod.findExportByName(name);
      if (!ptr) throw new Error(`Export ${name} not found in ${mod.name}`);
      func = new NativeFunction(ptr, retType, argTypes);
    }
    return func(...args);
  };
}

module.exports = {
  // OPENSSL / libcrypto.so.3
  get BN_CTX_free() {
    return lazyNative("BN_CTX_free", "void", ["pointer"]);
  },
  get BN_CTX_new() {
    return lazyNative("BN_CTX_new", "pointer", []);
  },
  get BN_bn2hex() {
    return lazyNative(
      "BN_bn2hex",
      "pointer", // return type
      ["pointer"], // arg types
    );
  },
  get EC_KEY_get0_group() {
    return lazyNative(
      // const EC_GROUP *EC_KEY_get0_group(const EC_KEY *key);
      "EC_KEY_get0_group",
      "pointer", //
      ["pointer"],
    );
  },
  get EC_KEY_get0_private_key() {
    return lazyNative(
      // const BIGNUM *EC_KEY_get0_private_key(const EC_KEY *key);
      "EC_KEY_get0_private_key",
      "pointer", //
      ["pointer"],
    );
  },
  get EC_KEY_get0_public_key() {
    return lazyNative(
      // const EC_POINT *EC_KEY_get0_public_key(const EC_KEY *key);
      "EC_KEY_get0_public_key",
      "pointer", //
      ["pointer"],
    );
  },
  get EC_POINT_point2buf() {
    return lazyNative(
      // size_t EC_POINT_point2buf(const EC_GROUP *group, const EC_POINT *point, point_conversion_form_t form,
      //                   unsigned char **pbuf, BN_CTX *ctx);
      "EC_POINT_point2buf",
      "int", //
      ["pointer", "pointer", "int", "pointer", "pointer"],
    );
  },
  get EC_POINT_point2oct() {
    return lazyNative(
      // size_t EC_POINT_point2oct(const EC_GROUP *group, const EC_POINT *p, point_conversion_form_t form,
      //                           unsigned char *buf, size_t len, BN_CTX *ctx);
      "EC_POINT_point2oct",
      "int", //
      ["pointer", "pointer", "int", "pointer", "int", "pointer"],
    );
  },
  get EVP_CIPHER_CTX_get0_cipher() {
    return lazyNative(
      "EVP_CIPHER_CTX_get0_cipher",
      "pointer", // Return type: int (key length in bytes)
      ["pointer"], // Argument type: pointer (const EVP_CIPHER_CTX*)
    );
  },
  get EVP_CIPHER_CTX_get_iv_length() {
    return lazyNative(
      "EVP_CIPHER_CTX_get_iv_length",
      "int", // Return type: int (key length in bytes)
      ["pointer"], // Argument type: pointer (const EVP_CIPHER*)
    );
  },
  get EVP_CIPHER_CTX_key_length() {
    return lazyNative(
      "EVP_CIPHER_CTX_get_key_length",
      "int", // Return type: int (key length in bytes)
      ["pointer"], // Argument type: pointer (const EVP_CIPHER_CTX*)
    );
  },
  get EVP_CIPHER_get0_description() {
    return lazyNative(
      "EVP_CIPHER_get0_description",
      "pointer", // Return type:
      ["pointer"], // Argument type: pointer (const EVP_CIPHER*)
    );
  },
  get EVP_CIPHER_get_iv_length() {
    return lazyNative(
      "EVP_CIPHER_get_iv_length",
      "int", // Return type: int (key length in bytes)
      ["pointer"], // Argument type: pointer (const EVP_CIPHER*)
    );
  },
  get EVP_CIPHER_key_length() {
    return lazyNative(
      "EVP_CIPHER_get_key_length",
      "int", // Return type: int (key length in bytes)
      ["pointer"], // Argument type: pointer (const EVP_CIPHER_CTX*)
    );
  },
  get EVP_CIPHER_get_flags() {
    return lazyNative(
      "EVP_CIPHER_get_flags",
      "ulong", // Return type: unsigned long
      ["pointer"], // Argument type: pointer (const EVP_CIPHER*)
    );
  },
  get EVP_MD_CTX_get0_md() {
    return lazyNative(
      "EVP_MD_CTX_get0_md",
      "pointer", // Return type
      ["pointer"], // Argument type: pointer
    );
  },
  get EVP_MD_get_size() {
    // this function seems to be missing in boringssl but the equivalent is EVP_MD_size which can be found futher below
    return lazyNative(
      "EVP_MD_get_size",
      "int", // Return type: int
      ["pointer"], // Argument type: pointer
    );
  },
  get EVP_MD_get0_name() {
    // this function seems to be missing in boringssl
    return lazyNative(
      // const char *EVP_MD_get0_name(const EVP_MD *md);
      "EVP_MD_get0_name",
      "pointer",
      ["pointer"],
    );
  },
  get EVP_PKEY_CTX_get_keygen_info() {
    return lazyNative(
      // int EVP_PKEY_CTX_get_keygen_info(EVP_PKEY_CTX *ctx, int idx);
      "EVP_PKEY_CTX_get_keygen_info",
      "int", //
      ["pointer", "int"],
    );
  },
  get EVP_PKEY_get1_EC_KEY() {
    return lazyNative(
      // EC_KEY *EVP_PKEY_get1_EC_KEY(EVP_PKEY *pkey);
      "EVP_PKEY_get1_EC_KEY",
      "pointer", //
      ["pointer"],
    );
  },
  get EVP_PKEY_get0_EC_KEY() {
    return lazyNative(
      // const EC_KEY *EVP_PKEY_get0_EC_KEY(const EVP_PKEY *pkey);
      "EVP_PKEY_get0_EC_KEY",
      "pointer", //
      ["pointer"],
    );
  },
  get EVP_PKEY_get_base_id() {
    return lazyNative(
      // int EVP_PKEY_get_base_id(const EVP_PKEY *pkey);
      "EVP_PKEY_get_base_id",
      "int", // return type
      ["pointer"], // argument types
    );
  },
  get EVP_PKEY_get_id() {
    // this function seems to be missing in boringssl but is present as EVP_PKEY_id
    return lazyNative(
      //  int EVP_PKEY_get_id(const EVP_PKEY *pkey);
      "EVP_PKEY_get_id",
      "int", //
      ["pointer"],
    );
  },
  get PEM_write_PUBKEY() {
    return lazyNative(
      // int PEM_write_PUBKEY(FILE *fp, EVP_PKEY *x);
      "PEM_write_PUBKEY",
      "int", // return type
      ["pointer", "pointer"], // argument types
    );
  },
  get PEM_write_PrivateKey_ex() {
    return lazyNative(
      // int PEM_write_PrivateKey_ex(FILE *fp, EVP_PKEY *x, const EVP_CIPHER *enc,
      //                             unsigned char *kstr, int klen,
      //                             pem_password_cb *cb, void *u,
      //                             OSSL_LIB_CTX *libctx, const char *propq);
      "PEM_write_PrivateKey_ex",
      "int", // return type
      [
        "pointer",
        "pointer",
        "pointer",
        "pointer",
        "int",
        "pointer",
        "pointer",
        "pointer",
        "pointer",
      ], // argument types
    );
  },
  get EVP_MD_CTX_get_pkey_ctx() {
    return lazyNative(
      // EVP_PKEY_CTX *EVP_MD_CTX_get_pkey_ctx(const EVP_MD_CTX *ctx);
      "EVP_MD_CTX_get_pkey_ctx",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  get EVP_PKEY_CTX_get0_pkey() {
    return lazyNative(
      // EVP_PKEY *EVP_PKEY_CTX_get0_pkey(EVP_PKEY_CTX *ctx);
      "EVP_PKEY_CTX_get0_pkey",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  get EVP_PKEY_type() {
    return lazyNative(
      // int EVP_PKEY_type(int type);
      "EVP_PKEY_type",
      "int", // return type
      ["int"], // argument types
    );
  },
  get OBJ_nid2sn() {
    return lazyNative(
      //  int EVP_PKEY_get_id(const EVP_PKEY *pkey);
      "OBJ_nid2sn",
      "pointer", // return type
      ["int"], // argument types
    );
  },
  get EVP_PKEY_get_raw_private_key() {
    return lazyNative(
      // int (const EVP_PKEY *pkey, unsigned char *priv, size_t *len);
      "EVP_PKEY_get_raw_private_key",
      "int", // return type
      ["pointer", "pointer", "pointer"], // argument types
    );
  },
  get EVP_PKEY_get_raw_public_key() {
    return lazyNative(
      // int EVP_PKEY_get_raw_public_key(const EVP_PKEY *pkey, unsigned char *pub, size_t *len);
      "EVP_PKEY_get_raw_public_key",
      "int", // return type
      ["pointer", "pointer", "pointer"], // argument types
    );
  },
  get EVP_PKEY_get0() {
    return lazyNative(
      // void *EVP_PKEY_get0(const EVP_PKEY *pkey);
      "EVP_PKEY_get0",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  get EVP_PKEY_get_bn_param() {
    return lazyNative(
      // int EVP_PKEY_get_bn_param(const EVP_PKEY *pkey, const char *key_name, BIGNUM **bn);
      "EVP_PKEY_get_bn_param",
      "int", // return type
      ["pointer", "pointer", "pointer"], // argument types
    );
  },
  get EVP_PKEY_get_octet_string_param() {
    return lazyNative(
      // int EVP_PKEY_get_octet_string_param(const EVP_PKEY *pkey, const char *key_name,
      //                                     unsigned char *buf, size_t max_buf_sz,
      //                                     size_t *out_len);
      "EVP_PKEY_get_octet_string_param",
      "int", // return type
      ["pointer", "pointer", "pointer", "int", "pointer"], // argument types
    );
  },
  // BORINGSSL / libcrypto.so
  get EVP_PKEY_id() {
    return lazyNative(
      //  int EVP_PKEY_id(const EVP_PKEY *pkey);
      "EVP_PKEY_id",
      "int", //
      ["pointer"],
    );
  },
  get EVP_MD_size() {
    return lazyNative(
      "EVP_MD_size",
      "int", // Return type: BIGNUM
      ["pointer"], // Argument type: pointer
    );
  },
  get EVP_MD_type() {
    return lazyNative(
      // int EVP_MD_get_type(const EVP_MD *md);
      "EVP_MD_type",
      "int", // return type
      ["pointer"], // argument types
    );
  },
  get EVP_PKEY_get0_RSA() {
    return lazyNative(
      // const RSA *EVP_PKEY_get0_RSA(const EVP_PKEY *pkey);
      "EVP_PKEY_get0_RSA",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  get RSA_get0_n() {
    return lazyNative(
      //  const BIGNUM *RSA_get0_n(const RSA *d);
      "RSA_get0_n",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  get RSA_get0_e() {
    return lazyNative(
      //  const BIGNUM *RSA_get0_e(const RSA *d);
      "RSA_get0_e",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  get RSA_get0_d() {
    return lazyNative(
      //  const BIGNUM *RSA_get0_d(const RSA *d);
      "RSA_get0_d",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  get RSA_get0_p() {
    return lazyNative(
      //  const BIGNUM *RSA_get0_p(const RSA *d);
      "RSA_get0_p",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  get RSA_get0_q() {
    return lazyNative(
      //  const BIGNUM *RSA_get0_q(const RSA *d);
      "RSA_get0_q",
      "pointer", // return type
      ["pointer"], // argument types
    );
  },
  // LIBRESSL / libcrypto.so.53
  get EVP_MD_CTX_md() {
    // const EVP_MD *EVP_MD_CTX_md(const EVP_MD_CTX *ctx);
    return lazyNative(
      "EVP_MD_CTX_md",
      "pointer", // Return type
      ["pointer"], // Argument type: pointer
    );
  },
  get HMAC_CTX_get_md() {
    // const EVP_MD *HMAC_CTX_get_md(const HMAC_CTX *ctx);
    return lazyNative(
      "HMAC_CTX_get_md",
      "pointer", // Return type
      ["pointer"], // Argument type: pointer
    );
  },
};
