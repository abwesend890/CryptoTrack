// Supported types:
// void, pointer, int, uint, long, ulong, char, uchar, float, double, int8, uint8, int16, uint16, int32, uint32, int64, uint64 and bool.

module.exports = {
  BN_CTX_free: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "BN_CTX_free"),
    "void",
    ["pointer"],
  ),
  BN_CTX_new: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "BN_CTX_new"),
    "pointer",
    [],
  ),
  BN_bn2hex: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "BN_bn2hex"),
    "pointer", // return type
    ["pointer"], // arg types
  ),
  EC_KEY_get0_group: new NativeFunction(
    // const EC_GROUP *EC_KEY_get0_group(const EC_KEY *key);
    Module.findExportByName("libcrypto.so.3", "EC_KEY_get0_group"),
    "pointer", //
    ["pointer"],
  ),
  EC_KEY_get0_private_key: new NativeFunction(
    // const BIGNUM *EC_KEY_get0_private_key(const EC_KEY *key);
    Module.findExportByName("libcrypto.so.3", "EC_KEY_get0_private_key"),
    "pointer", //
    ["pointer"],
  ),
  EC_KEY_get0_public_key: new NativeFunction(
    // const EC_POINT *EC_KEY_get0_public_key(const EC_KEY *key);
    Module.findExportByName("libcrypto.so.3", "EC_KEY_get0_public_key"),
    "pointer", //
    ["pointer"],
  ),
  // EVP_MD_CTX_get_size_ex: new NativeFunction(
  //     Module.findExportByName("libcrypto.so.3", 'EVP_MD_CTX_get_size_ex'),
  //     'int',
  //     ['pointer']
  // )
  // EVP_MD_CTX_get_params: new NativeFunction(
  //     // int EVP_MD_CTX_get_params(EVP_MD_CTX *ctx, OSSL_PARAM params[]);
  //     Module.findExportByName("libcrypto.so.3", 'EVP_MD_CTX_get_params'),
  //     'int',
  //     ['pointer', 'pointer'] //
  // )
  EC_POINT_point2buf: new NativeFunction(
    // size_t EC_POINT_point2buf(const EC_GROUP *group, const EC_POINT *point, point_conversion_form_t form,
    //                   unsigned char **pbuf, BN_CTX *ctx);
    Module.findExportByName("libcrypto.so.3", "EC_POINT_point2buf"),
    "int", //
    ["pointer", "pointer", "int", "pointer", "pointer"],
  ),
  EC_POINT_point2oct: new NativeFunction(
    // size_t EC_POINT_point2oct(const EC_GROUP *group, const EC_POINT *p, point_conversion_form_t form,
    //                           unsigned char *buf, size_t len, BN_CTX *ctx);
    Module.findExportByName("libcrypto.so.3", "EC_POINT_point2oct"),
    "int", //
    ["pointer", "pointer", "int", "pointer", "int", "pointer"],
  ),
  EVP_CIPHER_CTX_get0_cipher: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_CIPHER_CTX_get0_cipher"),
    "pointer", // Return type: int (key length in bytes)
    ["pointer"], // Argument type: pointer (const EVP_CIPHER_CTX*)
  ),
  EVP_CIPHER_CTX_get_iv_length: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_CIPHER_CTX_get_iv_length"),
    "int", // Return type: int (key length in bytes)
    ["pointer"], // Argument type: pointer (const EVP_CIPHER*)
  ),
  EVP_CIPHER_CTX_key_length: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_CIPHER_CTX_get_key_length"),
    "int", // Return type: int (key length in bytes)
    ["pointer"], // Argument type: pointer (const EVP_CIPHER_CTX*)
  ),
  EVP_CIPHER_get0_description: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_CIPHER_get0_description"),
    "pointer", // Return type:
    ["pointer"], // Argument type: pointer (const EVP_CIPHER*)
  ),
  EVP_CIPHER_get_iv_length: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_CIPHER_get_iv_length"),
    "int", // Return type: int (key length in bytes)
    ["pointer"], // Argument type: pointer (const EVP_CIPHER*)
  ),
  EVP_CIPHER_key_length: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_CIPHER_get_key_length"),
    "int", // Return type: int (key length in bytes)
    ["pointer"], // Argument type: pointer (const EVP_CIPHER_CTX*)
  ),
  EVP_CIPHER_get_flags: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_CIPHER_get_flags"),
    "ulong", // Return type: unsigned long
    ["pointer"], // Argument type: pointer (const EVP_CIPHER*)
  ),
  EVP_MD_CTX_get0_md: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_MD_CTX_get0_md"),
    "pointer", // Return type
    ["pointer"], // Argument type: pointer
  ),
  EVP_MD_get_size: new NativeFunction(
    Module.findExportByName("libcrypto.so.3", "EVP_MD_get_size"),
    "int", // Return type: BIGNUM
    ["pointer"], // Argument type: pointer (const EC_KEY*)
  ),
  EVP_MD_get0_name: new NativeFunction(
    // const char *EVP_MD_get0_name(const EVP_MD *md);
    Module.findExportByName("libcrypto.so.3", "EVP_MD_get0_name"),
    "pointer",
    ["pointer"],
  ),
  EVP_PKEY_CTX_get_keygen_info: new NativeFunction(
    // int EVP_PKEY_CTX_get_keygen_info(EVP_PKEY_CTX *ctx, int idx);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_CTX_get_keygen_info"),
    "int", //
    ["pointer", "int"],
  ),
  EVP_PKEY_get1_EC_KEY: new NativeFunction(
    // EC_KEY *EVP_PKEY_get1_EC_KEY(EVP_PKEY *pkey);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_get1_EC_KEY"),
    "pointer", //
    ["pointer"],
  ),
  EVP_PKEY_get0_EC_KEY: new NativeFunction(
    // const EC_KEY *EVP_PKEY_get0_EC_KEY(const EVP_PKEY *pkey);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_get0_EC_KEY"),
    "pointer", //
    ["pointer"],
  ),
  EVP_PKEY_get_base_id: new NativeFunction(
    // int EVP_PKEY_get_base_id(const EVP_PKEY *pkey);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_get_base_id"),
    "int", // return type
    ["pointer"], // argument types
  ),
  EVP_PKEY_get_id: new NativeFunction(
    //  int EVP_PKEY_get_id(const EVP_PKEY *pkey);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_get_id"),
    "int", //
    ["pointer"],
  ),
  PEM_write_PUBKEY: new NativeFunction(
    // int PEM_write_PUBKEY(FILE *fp, EVP_PKEY *x);
    Module.findExportByName("libcrypto.so.3", "PEM_write_PUBKEY"),
    "int", // return type
    ["pointer", "pointer"], // argument types
  ),
  PEM_write_PrivateKey_ex: new NativeFunction(
    // int PEM_write_PrivateKey_ex(FILE *fp, EVP_PKEY *x, const EVP_CIPHER *enc,
    //                             unsigned char *kstr, int klen,
    //                             pem_password_cb *cb, void *u,
    //                             OSSL_LIB_CTX *libctx, const char *propq);
    Module.findExportByName("libcrypto.so.3", "PEM_write_PrivateKey_ex"),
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
  ),
  EVP_MD_CTX_get_pkey_ctx: new NativeFunction(
    // EVP_PKEY_CTX *EVP_MD_CTX_get_pkey_ctx(const EVP_MD_CTX *ctx);
    Module.findExportByName("libcrypto.so.3", "EVP_MD_CTX_get_pkey_ctx"),
    "pointer", // return type
    ["pointer"], // argument types
  ),
  EVP_PKEY_CTX_get0_pkey: new NativeFunction(
    // EVP_PKEY *EVP_PKEY_CTX_get0_pkey(EVP_PKEY_CTX *ctx);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_CTX_get0_pkey"),
    "pointer", // return type
    ["pointer"], // argument types
  ),
  EVP_PKEY_type: new NativeFunction(
    // int EVP_PKEY_type(int type);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_type"),
    "int", // return type
    ["int"], // argument types
  ),
  OBJ_nid2sn: new NativeFunction(
    //  int EVP_PKEY_get_id(const EVP_PKEY *pkey);
    Module.findExportByName("libcrypto.so.3", "OBJ_nid2sn"),
    "pointer", // return type
    ["int"], // argument types
  ),
  EVP_PKEY_get_raw_private_key: new NativeFunction(
    // int (const EVP_PKEY *pkey, unsigned char *priv, size_t *len);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_get_raw_private_key"),
    "int", // return type
    ["pointer", "pointer", "pointer"], // argument types
  ),
  EVP_PKEY_get_raw_public_key: new NativeFunction(
    // int EVP_PKEY_get_raw_public_key(const EVP_PKEY *pkey, unsigned char *pub, size_t *len);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_get_raw_public_key"),
    "int", // return type
    ["pointer", "pointer", "pointer"], // argument types
  ),
  EVP_PKEY_get0: new NativeFunction(
    // void *EVP_PKEY_get0(const EVP_PKEY *pkey);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_get0"),
    "pointer", // return type
    ["pointer"], // argument types
  ),
  EVP_PKEY_get_bn_param: new NativeFunction(
    // int EVP_PKEY_get_bn_param(const EVP_PKEY *pkey, const char *key_name, BIGNUM **bn);
    Module.findExportByName("libcrypto.so.3", "EVP_PKEY_get_bn_param"),
    "int", // return type
    ["pointer", "pointer", "pointer"], // argument types
  ),
  EVP_PKEY_get_octet_string_param: new NativeFunction(
    // int EVP_PKEY_get_octet_string_param(const EVP_PKEY *pkey, const char *key_name,
    //                                     unsigned char *buf, size_t max_buf_sz,
    //                                     size_t *out_len);
    Module.findExportByName(
      "libcrypto.so.3",
      "EVP_PKEY_get_octet_string_param",
    ),
    "int", // return type
    ["pointer", "pointer", "pointer", "int", "pointer"], // argument types
  ),
};
