"use strict";
let canSetProgramOptions = false;
rpc.exports.canSetProgramOptions = async function () {
  return await waitForCondition(() => canSetProgramOptions === true);
};

let scriptLoaded = false;
rpc.exports.scriptLoaded = async function () {
  return await waitForCondition(() => scriptLoaded === true);
};

async function waitForCondition(conditionFn, checkInterval = 100) {
  return new Promise((resolve) => {
    const check = () => {
      if (conditionFn()) {
        logger.trace(`Condition ${conditionFn.toString()} resolved.`);
        resolve();
      } else {
        logger.trace(`Awaiting condition ${conditionFn.toString()}.`);
        setTimeout(check, checkInterval);
      }
    };
    // Start checking
    check();
  });
}

global.program_options = null;
rpc.exports.setProgramOptions = function (args) {
  global.program_options = args;
};
canSetProgramOptions = true;

const DO_ONLY_FUNCTION_STARTING_WITH = [];

// Helper variables to be filled during execution
const function_store = {};

const utils = require("./utils");
const logger = require("./logger");
const libcrypto_constants = require("./libcrypto_constants");
const libcrypto_functions = require("./libcrypto_functions");
const libc_functions = require("./libc_functions");
const cmodules = require("./cmodules");

const functionNameSuffix = {
  onEnter: "_onEnter",
  onLeave: "_onLeave",
};

// ============================================
// Customize Attach Function to write timestamps
// to meta information
// ============================================
Interceptor.custom_attach = function (target, callbacks) {
  if (callbacks && callbacks.onEnter) {
    const originalOnEnter = callbacks.onEnter;
    callbacks.onEnter = function (args) {
      if (this.meta == null) this.meta = {};
      // print the function name on hook enter
      // commented out for performance, may be used for debugging with full-function-trace
      // logger.debug(DebugSymbol.fromAddress(this.context.pc).name);
      this.meta.backtrace = _get_backtrace(this.context);
      this.meta.skip_internal_call = _skip_internal_call(this.meta.backtrace);
      if (this.meta.skip_internal_call) return;

      this.meta.enterTimestamp = _getNanoseconds();
      return originalOnEnter.call(this, args);
    };

    const originalOnLeave = callbacks.onLeave;
    if (originalOnLeave != null) {
      callbacks.onLeave = function (retval) {
        if (this.meta.skip_internal_call) return;
        this.meta.exitTimestamp = _getNanoseconds();
        return originalOnLeave.call(this, retval);
      };
    }
  }
  return Interceptor.attach.call(this, target, callbacks);
};

// ============================================
// Helper functions ...
// ============================================

function _getNanoseconds() {
  try {
    const res = cmodules.getNanoseconds();
    return res;
  } catch (e) {
    const res = libc_functions.getNanoseconds();
    return res;
  }
}

function _getModuleFunctions(library_file, by_address = true) {
  const module = Process.getModuleByName(library_file);
  const exports = module.enumerateExports();
  const functions = exports.filter((exp) => exp.type === "function");
  for (let fn of functions) {
    let store_by = by_address ? fn.address : fn.name;
    function_store[store_by] = { address: fn.address, name: fn.name };
  }

  return function_store;
}

function _get_backtrace(context) {
  const backtrace = Thread.backtrace(context, Backtracer.ACCURATE).map(
    DebugSymbol.fromAddress,
  );
  const result = [];
  for (let pointer of backtrace) {
    result.push(pointer);
  }
  return result;
}

function _is_internal_call(backtrace) {
  return backtrace[0].moduleName === global.program_options.lib;
}

function _skip_internal_call(backtrace) {
  if (global.program_options.log_internal_events === true) {
    return false;
  }
  return _is_internal_call(backtrace);
}

function _get_function_name(context, suffix, functionName, backtrace) {
  if (functionName == null) {
    logger.warning(
      `Function name not present in implementation ${utils.getCodeLocation()}.`,
    );
  }
  if (
    functionName == null ||
    functionName === "__default_intercept_function__"
  ) {
    // even though DebugSymbols work fine for the default nginx openssl libcrypto lib,
    // sporadically, it does not for the apache lib
    functionName = DebugSymbol.fromAddress(context.pc).name;
  }
  if (functionName == null) {
    logger.warning(
      `Failed to retrieve function name via debug symbol ${utils.getCodeLocation()}.`,
    );

    // if (backtrace.length > 0) {
    //   functionName = backtrace[0].name.split("+")[0];
    // }
  }

  // if (functionName == null)
  //   logger.error(
  //     `Failed to retrieve function via backtrace ${utils.getCodeLocation()}`,
  //   );

  // logger.debug(`Determined function name: ${functionName}`);
  if (suffix == null) return functionName;
  return functionName + suffix;
}

function _get_encrypt_decrypt_human_readable_from_flag(flag, self) {
  if (flag !== 1 && flag !== 0 && flag !== -1) {
    logger.warning(
      `Unexpected encrypt_flag (enc) received: ${flag} in function ${self.meta.functionName}. Interpreting as 'encrypting'`,
    );
  }
  if (flag === -1) return "unchanged";
  return flag ? "encrypting" : "decrypting";
}

function _get_encrypt_decrypt_human_readable_from_ctx(cipher_ctx_ptr) {
  const encrypt_flag_pointer = cipher_ctx_ptr.add(2 * Process.pointerSize);
  const encrypt_flag = encrypt_flag_pointer.readInt();
  if (encrypt_flag !== 0 && encrypt_flag !== 1) {
    console.log(
      `[WARN] Unexpected encrypt_flag received from EVP_CIPHER_CTX: ${encrypt_flag}`,
    );
  }
  return encrypt_flag ? "encrypting" : "decrypting";
}

function _add_meta_information(obj, functionName) {
  if (obj == null) {
    logger.error("Missing 'this' obj (first parameter).");
  }
  if (obj.context == null) {
    logger.error("Context is null");
    logger.error(JSON.stringify(obj));
  }

  if (obj.meta == null) obj.meta = {};
  obj.meta.functionName = _get_function_name(
    obj.context,
    null,
    functionName,
    obj.meta.backtrace,
  );
  obj.meta.functionNameOnEnter =
    obj.meta.functionName + functionNameSuffix.onEnter;
  obj.meta.functionNameOnLeave =
    obj.meta.functionName + functionNameSuffix.onLeave;

  if (obj.meta.enterTimestamp == null)
    obj.meta.enterTimestamp = _getNanoseconds();

  logger.trace("Function Context (onEnter): " + JSON.stringify(obj));
}

function _shouldSkip(fn) {
  if (
    global.program_options?.exclude_prefixes?.some((prefix) =>
      fn.name.startsWith(prefix),
    )
  ) {
    logger.debug(`Skipping function ${fn.name}`);
    return true;
  }

  // check if we are restricted to certain function names
  if (DO_ONLY_FUNCTION_STARTING_WITH.length > 0) {
    let current_fn_allowed = false;
    for (let allowed_fn_name of DO_ONLY_FUNCTION_STARTING_WITH) {
      if (fn.name.toLowerCase().startsWith(allowed_fn_name.toLowerCase())) {
        current_fn_allowed = true;
        break;
      }
    }
    if (!current_fn_allowed) {
      return true;
    }
  }
  return false;
}

// const general helper functions to be used by the interceptors
const intercept_helpers = {
  getCCharPointer: function (string) {
    const ptr = Memory.alloc(string.length + 1);
    ptr.writeUtf8String(string);
    return ptr;
  },
  getMdFromMdCTX: function (md_ctx_ptr) {
    try {
      return libcrypto_functions.EVP_MD_CTX_get0_md(md_ctx_ptr);
    } catch {
      return libcrypto_functions.EVP_MD_CTX_md(md_ctx_ptr);
    }
  },
  getMdNamePointer: function (md_ptr) {
    try {
      return libcrypto_functions.EVP_MD_get0_name(md_ptr);
    } catch (e) {
      return libcrypto_functions.OBJ_nid2sn(
        libcrypto_functions.EVP_MD_type(md_ptr),
      );
    }
  },
  getMdSize: function (md_ptr) {
    try {
      return libcrypto_functions.EVP_MD_get_size(md_ptr);
    } catch (e) {
      return libcrypto_functions.EVP_MD_size(md_ptr);
    }
  },
  getPkeyId: function (evp_pkey_ptr) {
    try {
      return libcrypto_functions.EVP_PKEY_get_id(evp_pkey_ptr);
    } catch (e) {
      return libcrypto_functions.EVP_PKEY_id(evp_pkey_ptr);
    }
  },
  readOSSL_param_struct: function (params) {
    if (params == null || params.isNull()) return null;
    // the number and type of arguments returned here differ depending on the OSSL_param object
    let offset = 0;
    const result = {};
    while (true) {
      const keyPtr = params.add(offset).readPointer();
      if (keyPtr.isNull()) break; // End of array

      //type = struct ossl_param_st {
      //     const char *key;
      //     unsigned int data_type;
      //     void *data;
      //     size_t data_size;
      //     size_t return_size;
      // }

      const key = keyPtr.readUtf8String(); // Read key as string
      const dataType = params.add(offset + Process.pointerSize).readU32(); // Read type (int)
      const dataPtr = params
        .add(offset + 2 * Process.pointerSize)
        .readPointer(); // Read data (void *)
      const dataSize = params.add(offset + 3 * Process.pointerSize).readU64(); // Read data size

      let value = null;

      if (key === "label") {
        value = intercept_helpers.readMemoryAsStringFromPtr(dataPtr, dataSize);
      }
      // Try to read and print value based on type
      else if (dataType === 1) {
        // OSSL_PARAM_INTEGER
        value = dataPtr.readInt();
      } else if (dataType === 2) {
        // OSSL_PARAM_UNSIGNED_INTEGER
        value = dataPtr.readUInt();
      } else if (dataType === 3) {
        // OSSL_PARAM_REAL
        value = dataPtr.readDouble();
      } else if (dataType === 4) {
        // OSSL_PARAM_UTF8_STRING
        value = dataPtr.readUtf8String();
      } else if (dataType === 5) {
        // OSSL_PARAM_OCTET_STRING
        value = intercept_helpers.readMemoryAsHexStringFromPtr(
          dataPtr,
          dataSize,
        );
      } else {
        logger.error(`Unexpected data type ${dataType}`);
      }

      // From the doc:
      // Normally, the order of the an OSSL_PARAM array is not relevant.
      // However, if the responder can handle multiple elements with the same key,
      // those elements must be handled in the order they are in.
      let counter = 1;
      let storing_key = key;
      while (result[storing_key] != null) {
        storing_key = key + "_" + counter;
        counter++;
      }

      logger.trace(
        `OSSLparam; storing key ${key} with counter ${counter} and value ${value}`,
      );
      result[storing_key] = value;

      offset += Process.pointerSize * 5; // Move to next struct
    }

    // for interpretation by SPECMON
    if (result.key == null) {
      result.key = "0x00";
    }
    if (result.salt == null) {
      result.salt = "0x00";
    }
    if (result.data == null) {
      result.data = "0x00";
    }

    const result_sorted = utils.sortKeysFor(
      utils.prefix_entries(result, "ossl_param_"),
    );

    return result_sorted;
  },
  getKeyLength: function (cipher_ctx_ptr, cipher_ptr) {
    try {
      let key_length =
        libcrypto_functions.EVP_CIPHER_CTX_key_length(cipher_ctx_ptr);
      if (key_length < 0) {
        console.log(
          `[WARN] Unable to retrieve key length by CTX (key length = ${key_length})`,
        );
        key_length = libcrypto_functions.EVP_CIPHER_key_length(cipher_ptr);
      }
      return key_length;
    } catch (e) {
      console.log(
        `[WARN] Unable to retrieve key length by CTX (access violation)`,
      );
      let key_length = libcrypto_functions.EVP_CIPHER_key_length(cipher_ptr);
      console.log(`[WARN] CIPHER key length: ${key_length}`);
      return key_length;
    }
  },
  getIVLength: function (cipher_ctx_ptr, cipher_ptr) {
    try {
      let iv = libcrypto_functions.EVP_CIPHER_CTX_get_iv_length(cipher_ctx_ptr);
      if (iv < 0) {
        console.log(`[WARN] Unable to retrieve IV length by CTX (iv = ${iv})`);
        iv = libcrypto_functions.EVP_CIPHER_CTX_get_iv_length(cipher_ptr);
      }
      return iv;
    } catch (e) {
      console.log(
        `[WARN] Unable to retrieve IV length by CTX (access violation)`,
      );
      let key_length = libcrypto_functions.EVP_CIPHER_get_iv_length(cipher_ptr);
      console.log(`[WARN] CIPHER key length: ${key_length}`);
      return key_length;
    }
  },
  EVP_PKEY_get_octet_string_param: function (evp_pkey_ptr, core_name_ossl) {
    const param_name_ptr = Memory.alloc(core_name_ossl.length + 1); // Allocate memory, +1 for the null terminator
    param_name_ptr.writeUtf8String(core_name_ossl);
    const out_len_ptr = Memory.alloc(Process.pointerSize);
    libcrypto_functions.EVP_PKEY_get_octet_string_param(
      evp_pkey_ptr,
      param_name_ptr,
      ptr(0),
      0,
      out_len_ptr,
    );
    const out_len = out_len_ptr.readUInt();

    if (out_len <= 0) {
      if (core_name_ossl === "seed" || core_name_ossl === "generator") {
        // seed and generator are null for the X25519 curve
        return "0x00";
      }

      logger.error(
        `unexpected out len for ${core_name_ossl} in libcrypto helpers EVP_PKEY_get_octet_string_param`,
      );
    }

    const buffer_ptr = Memory.alloc(out_len);
    libcrypto_functions.EVP_PKEY_get_octet_string_param(
      evp_pkey_ptr,
      param_name_ptr,
      buffer_ptr,
      out_len,
      out_len_ptr,
    );
    return intercept_helpers.readMemoryAsHexStringFromPtr(buffer_ptr, out_len);
  },
  getRsaPrivateKeyFromPKEY: function (evp_pkey_ptr) {
    // ---- BEGIN This logic was used when we only had OpenSSL
    // const bignum_ptr_ptr_p = Memory.alloc(Process.pointerSize);
    // const bignum_ptr_ptr_q = Memory.alloc(Process.pointerSize);
    // const bignum_ptr_ptr_d = Memory.alloc(Process.pointerSize);
    // libcrypto_functions.EVP_PKEY_get_bn_param(
    //   evp_pkey_ptr,
    //   intercept_helpers.getCCharPointer(
    //     libcrypto_constants.core_names.OSSL_PKEY_PARAM_RSA_FACTOR1,
    //   ),
    //   bignum_ptr_ptr_p,
    // );
    // libcrypto_functions.EVP_PKEY_get_bn_param(
    //   evp_pkey_ptr,
    //   intercept_helpers.getCCharPointer(
    //     libcrypto_constants.core_names.OSSL_PKEY_PARAM_RSA_FACTOR2,
    //   ),
    //   bignum_ptr_ptr_q,
    // );
    // libcrypto_functions.EVP_PKEY_get_bn_param(
    //   evp_pkey_ptr,
    //   intercept_helpers.getCCharPointer(
    //     libcrypto_constants.core_names.OSSL_PKEY_PARAM_RSA_D,
    //   ),
    //   bignum_ptr_ptr_d,
    // );
    // const bignum_ptr_p = bignum_ptr_ptr_p.readPointer();
    // const bignum_ptr_q = bignum_ptr_ptr_q.readPointer();
    // const bignum_ptr_d = bignum_ptr_ptr_d.readPointer();
    // ---- END This logic was used when we only had OpenSSL

    // This is the boringSSL way  -- lets see if it also works for OpenSSL
    const bignum_ptr_p = libcrypto_functions.RSA_get0_p(
      libcrypto_functions.EVP_PKEY_get0_RSA(evp_pkey_ptr),
    );

    const bignum_ptr_q = libcrypto_functions.RSA_get0_q(
      libcrypto_functions.EVP_PKEY_get0_RSA(evp_pkey_ptr),
    );

    const bignum_ptr_d = libcrypto_functions.RSA_get0_d(
      libcrypto_functions.EVP_PKEY_get0_RSA(evp_pkey_ptr),
    );

    const rsa_private_key_part_p =
      "0x" + libcrypto_functions.BN_bn2hex(bignum_ptr_p).readUtf8String();
    const rsa_private_key_part_q =
      "0x" + libcrypto_functions.BN_bn2hex(bignum_ptr_q).readUtf8String();
    const rsa_private_key_part_d =
      "0x" + libcrypto_functions.BN_bn2hex(bignum_ptr_d).readUtf8String();

    return {
      rsa_private_key_part_q,
      rsa_private_key_part_p,
      rsa_private_key_part_d,
    };
  },
  getEcPrivateKeyFromPKEY: function (evp_pkey_ptr) {
    const private_key_name_pointer = Memory.alloc(
      libcrypto_constants.core_names.OSSL_PKEY_PARAM_PRIV_KEY.length + 1,
    ); // Allocate memory, +1 for the null terminator
    private_key_name_pointer.writeUtf8String(
      libcrypto_constants.core_names.OSSL_PKEY_PARAM_PRIV_KEY,
    );
    const bignum_ptr_ptr = Memory.alloc(Process.pointerSize);
    libcrypto_functions.EVP_PKEY_get_bn_param(
      evp_pkey_ptr,
      private_key_name_pointer,
      bignum_ptr_ptr,
    );

    const bignum_ptr = bignum_ptr_ptr.readPointer();
    if (bignum_ptr.isNull()) return null;
    return "0x" + libcrypto_functions.BN_bn2hex(bignum_ptr).readUtf8String();
  },
  getPrivateKeyFromPKEY: function (evp_pkey_ptr, sn) {
    if (sn === "id-ecPublicKey" || sn === "X25519") {
      return intercept_helpers.getEcPrivateKeyFromPKEY(evp_pkey_ptr);
    }
    if (sn === "rsaEncryption") {
      return intercept_helpers.getRsaPrivateKeyFromPKEY(evp_pkey_ptr);
    }
    return logger.error(`Unexpected sn ${sn} during retrival of private key`);
  },
  getRsaPublicKeyFromPKEY: function (evp_pkey_ptr) {
    // ---- BEGIN This logic was used when we only had OpenSSL
    // const bignum_ptr_ptr_n = Memory.alloc(Process.pointerSize);
    // const bignum_ptr_ptr_e = Memory.alloc(Process.pointerSize);
    // libcrypto_functions.EVP_PKEY_get_bn_param(
    //   evp_pkey_ptr,
    //   intercept_helpers.getCCharPointer(
    //     libcrypto_constants.core_names.OSSL_PKEY_PARAM_RSA_N,
    //   ),
    //   bignum_ptr_ptr_n,
    // );
    //
    // libcrypto_functions.EVP_PKEY_get_bn_param(
    //   evp_pkey_ptr,
    //   intercept_helpers.getCCharPointer(
    //     libcrypto_constants.core_names.OSSL_PKEY_PARAM_RSA_E,
    //   ),
    //   bignum_ptr_ptr_e,
    // );
    //
    // libcrypto_functions.EVP_PKEY_get_bn_param(
    //   evp_pkey_ptr,
    //   intercept_helpers.getCCharPointer(
    //     libcrypto_constants.core_names.OSSL_PKEY_PARAM_BITS,
    //   ),
    //   int_ptr_bits,
    // );
    //
    // const bignum_ptr_n = bignum_ptr_ptr_n.readPointer();
    // const bignum_ptr_e = bignum_ptr_ptr_e.readPointer();

    // ---- END This logic was used when we only had OpenSSL

    // int_bits seems to not being used anyway, thus we commented it out
    // const int_ptr_bits = Memory.alloc(Process.pointerSize);
    // int_ptr_bits.writeUInt(0);
    // const int_bits = Memory.readPointer(int_ptr_bits).readUInt();

    const bignum_ptr_n = libcrypto_functions.RSA_get0_n(
      libcrypto_functions.EVP_PKEY_get0_RSA(evp_pkey_ptr),
    );
    const bignum_ptr_e = libcrypto_functions.RSA_get0_e(
      libcrypto_functions.EVP_PKEY_get0_RSA(evp_pkey_ptr),
    );

    const rsa_public_key_part_n =
      "0x" + libcrypto_functions.BN_bn2hex(bignum_ptr_n).readUtf8String();
    const rsa_public_key_part_e =
      "0x" + libcrypto_functions.BN_bn2hex(bignum_ptr_e).readUtf8String();

    return {
      rsa_public_key_part_e,
      rsa_public_key_part_n,
      // int_bits,
    };
  },
  getEcPublicKeyFromPKEY: function (evp_pkey_ptr) {
    const public_key = intercept_helpers.EVP_PKEY_get_octet_string_param(
      evp_pkey_ptr,
      libcrypto_constants.core_names.OSSL_PKEY_PARAM_PUB_KEY,
    );
    const seed = intercept_helpers.EVP_PKEY_get_octet_string_param(
      evp_pkey_ptr,
      "seed",
    );
    const generator = intercept_helpers.EVP_PKEY_get_octet_string_param(
      evp_pkey_ptr,
      "generator",
    );
    return { public_key, seed, generator };
  },
  getPublicKeyFromPKEY: function (evp_pkey_ptr, sn) {
    if (sn === "id-ecPublicKey" || sn === "X25519") {
      return intercept_helpers.getEcPublicKeyFromPKEY(evp_pkey_ptr);
    }

    if (sn === "rsaEncryption") {
      return intercept_helpers.getRsaPublicKeyFromPKEY(evp_pkey_ptr);
    }

    return logger.error(`Unexpected sn ${sn} during retrieval of public key.`);
  },
  getSnFromPKEY: function (evp_pkey_ptr) {
    const nid = intercept_helpers.getPkeyId(evp_pkey_ptr);
    const sn_ptr = libcrypto_functions.OBJ_nid2sn(nid);
    return sn_ptr.readUtf8String();
  },
  readMemoryAsStringFromPtr: function (key_ptr, key_length) {
    return String.fromCharCode(
      ...new Uint8Array(key_ptr.readByteArray(key_length)),
    );
  },
  convertStringToHexString: function (string_input) {
    return Array.from(string_input)
      .map((char) => char.charCodeAt(0).toString(16))
      .join("");
  },
  readMemoryAsHexStringFromPtr: function (ptr, length) {
    if (ptr.isNull()) return "NULL";
    if (length === 0) return "";
    const bytes = new Uint8Array(ptr.readByteArray(length));
    const hex_stream = Array.from(bytes, (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
    if (hex_stream.length === 0) return "";
    return "0x" + hex_stream;
  },
  getAlgorithmDescription: function (cipher_ctx_ptr) {
    const evp_cipher_ptr =
      libcrypto_functions.EVP_CIPHER_CTX_get0_cipher(cipher_ctx_ptr);
    const descriptionPointer =
      libcrypto_functions.EVP_CIPHER_get0_description(evp_cipher_ptr);
    return descriptionPointer.readUtf8String();
  },
  handleOnEnter_EVP_CipherInit: function (args) {
    _add_meta_information(this, "EVP_CipherInit");
    if (this.meta.skip_internal_call) return;

    this.evp_cipher_ctx_ptr = args[0];
    this.evp_cipher_ptr = args[1];
    this.key_ptr = args[2];
    this.iv_ptr = args[3];
    this.enc = args[4];

    intercept_helpers.EVP_CipherInit_update_key_iv_enc(this);

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
    };
    send(result);
  },
  handleOnEnter_EVP_CipherInit_ex: function (args) {
    _add_meta_information(this, "EVP_CipherInit_ex");
    if (this.meta.skip_internal_call) return;

    this.evp_cipher_ctx_ptr = args[0];
    this.evp_cipher_ptr = args[1];
    this.key_ptr = args[3];
    this.iv_ptr = args[4];
    this.enc = args[5];

    intercept_helpers.EVP_CipherInit_update_key_iv_enc(this);

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
    };
    send(result);
  },
  handleOnEnter_EVP_CipherInit_ex2: function (args) {
    _add_meta_information(this, "EVP_CipherInit_ex2");
    if (this.meta.skip_internal_call) return;

    this.evp_cipher_ctx_ptr = args[0];
    this.evp_cipher_ptr = args[1];
    this.key_ptr = args[2];
    this.iv_ptr = args[3];
    this.enc = args[4];

    intercept_helpers.EVP_CipherInit_update_key_iv_enc(this);

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
    };
    send(result);
  },
  EVP_CipherInit_update_key_iv_enc: function (obj) {
    // for more efficient rewriting, we split the events printed here also by function name
    // if (!obj.key_ptr.isNull() && !obj.iv_ptr.isNull()) {
    //   obj.meta.functionNameOnEnter =
    //     obj.meta.functionName +
    //     "_IV_AND_KEY_PRESENT" +
    //     functionNameSuffix.onEnter;
    //   obj.meta.functionNameOnLeave =
    //     obj.meta.functionName +
    //     "_IV_AND_KEY_PRESENT" +
    //     functionNameSuffix.onLeave;
    // }
    if (obj.key_ptr.isNull() && obj.iv_ptr.isNull()) {
      obj.meta.functionNameOnEnter =
        obj.meta.functionName + "_NO_KEY_NO_IV" + functionNameSuffix.onEnter;
      obj.meta.functionNameOnLeave =
        obj.meta.functionName + "_NO_KEY_NO_IV" + functionNameSuffix.onLeave;
    }
    if (obj.key_ptr.isNull() && !obj.iv_ptr.isNull()) {
      obj.meta.functionNameOnEnter =
        obj.meta.functionName + "_NO_KEY" + functionNameSuffix.onEnter;
      obj.meta.functionNameOnLeave =
        obj.meta.functionName + "_NO_KEY" + functionNameSuffix.onLeave;
    }
    if (!obj.key_ptr.isNull() && obj.iv_ptr.isNull()) {
      obj.meta.functionNameOnEnter =
        obj.meta.functionName + "_NO_IV" + functionNameSuffix.onEnter;
      obj.meta.functionNameOnLeave =
        obj.meta.functionName + "_NO_IV" + functionNameSuffix.onLeave;
    }

    // retrieve key info
    obj.hexStringKey = "0x00";
    if (!obj.key_ptr.isNull()) {
      const key_length = intercept_helpers.getKeyLength(
        obj.evp_cipher_ctx_ptr,
        obj.evp_cipher_ptr,
      );
      obj.hexStringKey = intercept_helpers.readMemoryAsHexStringFromPtr(
        obj.key_ptr,
        key_length,
      );
    }

    // retrieve iv info
    obj.hexStringIV = "0x00";
    if (!obj.iv_ptr.isNull()) {
      const iv_length = intercept_helpers.getIVLength(
        obj.evp_cipher_ctx_ptr,
        obj.evp_cipher_ptr,
      );
      obj.hexStringIV = intercept_helpers.readMemoryAsHexStringFromPtr(
        obj.iv_ptr,
        iv_length,
      );
    }

    // tells sth about if the context is decrypting (0), encrypting (1) or if it should stay unchanged (-1)
    obj.enc_readable = _get_encrypt_decrypt_human_readable_from_flag(
      obj.enc?.toInt32(),
      obj,
    );
  },
  handleOnLeave_EVP_CipherInit: function (retval) {
    if (this.meta.skip_internal_call) return;

    intercept_helpers.EVP_CipherInit_update_key_iv_enc(this);

    const result = {
      timestamp: this.meta.exitTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnLeave,
      cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      iv: this.hexStringIV,
      key: this.hexStringKey,
      enc_readable: this.enc_readable,
    };
    result.retval = retval;

    send(result);
  },
  handleOnEnter_EVP_CipherUpdate: function (args) {
    _add_meta_information(this, "EVP_CipherUpdate");
    if (this.meta.skip_internal_call) return;

    this.evp_cipher_ctx_ptr = args[0];
    this.out_ptr = args[1];
    this.outlen_ptr = args[2];
    this.in_ptr = args[3];
    this.inlen = args[4].toInt32();
    this.invalue_hex = intercept_helpers.readMemoryAsHexStringFromPtr(
      this.in_ptr,
      this.inlen,
    );
    this.description = intercept_helpers
      .getAlgorithmDescription(this.evp_cipher_ctx_ptr)
      .toUpperCase();

    this.encrypt_human_readable = _get_encrypt_decrypt_human_readable_from_ctx(
      this.evp_cipher_ctx_ptr,
    );

    this.flags = libcrypto_functions.EVP_CIPHER_get_flags(
      libcrypto_functions.EVP_CIPHER_CTX_get0_cipher(this.evp_cipher_ctx_ptr),
    );

    this.isAEAD =
      (this.flags &
        libcrypto_constants.cipher_flags.EVP_CIPH_FLAG_AEAD_CIPHER) !==
      0;

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      description: this.description,
      enc: this.encrypt_human_readable,
      invalue: this.invalue_hex,
      out_ptr: this.out_ptr.isNull() ? "0x00" : this.out_ptr,
    };

    send(result);
  },
  handleOnLeave_EVP_CipherUpdate: function (retval) {
    if (this.meta.skip_internal_call) return;

    const outlen = this.outlen_ptr.readUInt();
    const function_output_hex = intercept_helpers.readMemoryAsHexStringFromPtr(
      this.out_ptr,
      outlen,
    );

    const result = {
      timestamp: this.meta.exitTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnLeave,
      cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      description: this.description,
      enc: this.encrypt_human_readable,
      invalue: this.invalue_hex,
      out_ptr: this.out_ptr.isNull() ? "0x00" : this.out_ptr,
      outlen,
      outvalue: function_output_hex,
    };
    result.retval = retval;
    send(result);
  },
  handleOnEnter_EVP_CipherFinal: function (args, self, functionName) {
    _add_meta_information(self, functionName);
    if (self.meta.skip_internal_call) return;
    // int EVP_CipherFinal(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *outl);
    self.evp_cipher_ctx_ptr = args[0];
    self.out_ptr = args[1];
    self.outlen_ptr = args[2];
    self.description = intercept_helpers
      .getAlgorithmDescription(self.evp_cipher_ctx_ptr)
      .toUpperCase();

    const result = {
      timestamp: self.meta.enterTimestamp,
      backtrace: self.meta.backtrace,
      functionName: self.meta.functionNameOnEnter,
      cipher_ctx_ptr: self.evp_cipher_ctx_ptr,
      description: self.description,
    };
    send(result);
  },
  handleOnLeave_EVP_CipherFinal: function (retval) {
    if (this.meta.skip_internal_call) return;

    const outlen = this.outlen_ptr.readUInt();
    const out_hex = intercept_helpers.readMemoryAsHexStringFromPtr(
      this.out_ptr,
      outlen,
    );

    const result = {
      timestamp: this.meta.exitTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnLeave,
      cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      description: this.description,
      outvalue: out_hex,
    };
    result.retval = retval;
    send(result);
  },
  handleOnEnter_RAND_bytes: function (args) {
    _add_meta_information(this, "RAND_bytes");
    if (this.meta.skip_internal_call) return;

    // int RAND_bytes(unsigned char *buf, int num);
    this.buf_ptr = args[0];
    this.num = args[1].toInt32();

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      buf_ptr: this.buf_ptr,
      num: this.num,
    };
    send(result);
  },
  handleOnEnter_RAND_priv_bytes: function (args) {
    _add_meta_information(this, "RAND_priv_bytes");
    if (this.meta.skip_internal_call) return;

    // int RAND_priv_bytes(unsigned char *buf, int num);
    this.buf_ptr = args[0];
    this.num = args[1].toInt32();

    if (this.buf_ptr == null || this.num == null) {
      logger.error(
        `unexpected unable to read buf_ptr and num at ${this.meta.functionName}`,
      );
    }

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      buf_ptr: this.buf_ptr,
      num: this.num,
    };
    send(result);
  },
  handleOnEnter_RAND_bytes_ex: function (args) {
    _add_meta_information(this, "RAND_bytes_ex");
    if (this.meta.skip_internal_call) return;

    // int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength);
    this.ossl_lib_ctx_ptr = args[0];
    this.buf_ptr = args[1];
    this.num = args[2].toUInt32();
    this.strength = args[3].toUInt32();

    if (this.buf_ptr == null || this.num == null) {
      logger.error(
        `unexpected unable to read buf_ptr and num at ${this.meta.functionName}`,
      );
    }

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      ossl_lib_ctx_ptr: this.ossl_lib_ctx_ptr.isNull()
        ? "0x00"
        : this.ossl_lib_ctx_ptr,
      buf_ptr: this.buf_ptr,
      num: this.num,
      strength: this.strength,
    };
    send(result);
  },
  handleOnEnter_RAND_priv_bytes_ex: function (args) {
    _add_meta_information(this, "RAND_priv_bytes_ex");
    if (this.meta.skip_internal_call) return;

    this.buf_ptr = args[1];
    this.num = args[2].toUInt32();
    this.strength = args[3].toUInt32();

    if (this.buf_ptr == null || this.num == null) {
      logger.error(
        `unexpected unable to read buf_ptr and num at ${this.meta.functionName}`,
      );
    }

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      buf_ptr: this.buf_ptr,
      num: this.num,
    };
    send(result);
  },
  handleOnLeave_EVP_RAND_bytes_all: function (retval) {
    if (this.meta.skip_internal_call) return;

    const bufValue = intercept_helpers.readMemoryAsHexStringFromPtr(
      this.buf_ptr,
      this.num,
    );
    const result = {
      timestamp: this.meta.exitTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnLeave,
    };
    if (
      this.meta.functionName === "RAND_bytes_ex" ||
      this.meta.functionName === "RAND_priv_bytes_ex"
    ) {
      result.ossl_lib_ctx_ptr = this.ossl_lib_ctx_ptr?.isNull()
        ? "0x00"
        : this.ossl_lib_ctx_ptr;
    }

    result.buf_ptr = this.buf_ptr;
    result.bufValue = bufValue;
    result.num = this.num;

    if (
      this.meta.functionName === "RAND_bytes_ex" ||
      this.meta.functionName === "RAND_priv_bytes_ex"
    ) {
      result.strength = this.strength;
    }

    result.retval = retval;
    send(result);
  },
  handleOnEnter_EVP_DigestInit: function (args, self, functionName) {
    // int EVP_DigestInit(EVP_MD_CTX *ctx, const EVP_MD *type);
    // int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl);
    // int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *type, const OSSL_PARAM params[]);
    _add_meta_information(self, functionName);
    if (self.meta.skip_internal_call) return;

    self.evp_md_ctx_ptr = args[0];
    self.evp_md_ptr = args[1];

    if (functionName === "EVP_DigestInit_ex2") {
      self.ossl_params_ptr = args[2];
    }

    const result = {
      timestamp: self.meta.enterTimestamp,
      functionName: self.meta.functionNameOnEnter,
      backtrace: self.meta.backtrace,
      evp_md_ctx_ptr: self.evp_md_ctx_ptr,
    };

    send(result);
  },
  handleOnLeave_EVP_DigestInit: function (retval) {
    if (this.meta.skip_internal_call) return;

    const md_name_ptr = intercept_helpers.getMdNamePointer(this.evp_md_ptr);
    const md_name = md_name_ptr.readUtf8String();

    this.ossl_params = intercept_helpers.readOSSL_param_struct(
      this.ossl_params_ptr,
    );

    const result = {
      timestamp: this.meta.exitTimestamp,
      functionName: this.meta.functionNameOnLeave,
      backtrace: this.meta.backtrace,
      evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      evp_md_name: md_name,
    };

    utils.flatMerge(result, this.ossl_params);
    result.retval = retval;
    send(result);
  },
  handleOnEnter_EVP_DigestUpdate: function (args) {
    // int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
    // Hashes cnt bytes of data at d into the digest context ctx. This function can be called several times on the same ctx to hash additional data.
    _add_meta_information(this, "EVP_DigestUpdate");
    if (this.meta.skip_internal_call) return;

    this.evp_md_ctx_ptr = args[0];
    this.cnt = args[2].toUInt32();
    this.data = intercept_helpers.readMemoryAsHexStringFromPtr(
      args[1],
      this.cnt,
    );

    const result = {
      timestamp: this.meta.enterTimestamp,
      functionName: this.meta.functionNameOnEnter,
      backtrace: this.meta.backtrace,
      evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      data: this.data,
      cnt: this.cnt,
    };
    send(result);
  },
  handleOnLeave_EVP_DigestUpdate: function (retval) {
    if (this.meta.skip_internal_call) return;

    const result = {
      timestamp: this.meta.exitTimestamp,
      functionName: this.meta.functionNameOnLeave,
      backtrace: this.meta.backtrace,
      evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      data: this.data,
      cnt: this.cnt,
    };
    result.retval = retval;
    send(result);
  },
  handleOnEnter_EVP_DigestFinal: function (args, self, functionName) {
    // int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
    _add_meta_information(self, functionName);
    if (self.meta.skip_internal_call) return;

    self.evp_md_ctx_ptr = args[0];
    self.md_char_ptr = args[1];
    self.s_ptr = args[2];
    // self.svalue = self.s_ptr.isNull() ? null : Memory.readUInt(self.s_ptr);

    self.md_ptr = intercept_helpers.getMdFromMdCTX(self.evp_md_ctx_ptr);
    self.md_size = intercept_helpers.getMdSize(self.md_ptr);
    self.mdvalue = intercept_helpers.readMemoryAsHexStringFromPtr(
      self.md_char_ptr,
      self.md_size,
    );

    const result = {
      timestamp: self.meta.enterTimestamp,
      functionName: self.meta.functionNameOnEnter,
      backtrace: self.meta.backtrace,
      evp_md_ctx_ptr: self.evp_md_ctx_ptr,
      mdvalue: self.mdvalue,
      mdsize: self.md_size,
      // svalue: this.svalue,
    };
    send(result);
  },
  handleOnLeave_EVP_DigestFinal: function (retval) {
    if (this.meta.skip_internal_call) return;

    this.svalue = this.s_ptr.isNull() ? null : this.s_ptr.readUInt();

    this.mdvalue = intercept_helpers.readMemoryAsHexStringFromPtr(
      this.md_char_ptr,
      this.md_size,
    );

    const result = {
      timestamp: this.meta.exitTimestamp,
      functionName: this.meta.functionNameOnLeave,
      backtrace: this.meta.backtrace,
      evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      mdvalue: this.mdvalue,
      mdsize: this.md_size,
      // svalue: this.svalue,
    };
    result.retval = retval;
    send(result);
  },
  handleOnEnter_EVP_PKEY_keygen: function (args) {
    // int EVP_PKEY_generate(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey);
    //   int EVP_PKEY_keygen(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey);

    _add_meta_information(this, "EVP_PKEY_keygen");
    if (this.meta.skip_internal_call) return;

    this.evp_pkey_ctx_ptr = args[0];
    this.evp_pkey_ptr_ptr = args[1];

    // the pointer within EVP_PKEY ** (evp_pkey_ptr) may not be initialized @onEnter

    const result = {
      timestamp: this.meta.enterTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnEnter,
      pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
      pkey_ptr_ptr: this.evp_pkey_ptr_ptr,
    };
    send(result);
  },
  handleOnLeave_EVP_PKEY_keygen: function (retval) {
    if (this.meta.skip_internal_call) return;

    this.evp_pkey_ptr = this.evp_pkey_ptr_ptr.readPointer();

    this.sn = intercept_helpers.getSnFromPKEY(this.evp_pkey_ptr);
    const private_key = intercept_helpers.getPrivateKeyFromPKEY(
      this.evp_pkey_ptr,
      this.sn,
    );
    const public_key = intercept_helpers.getPublicKeyFromPKEY(
      this.evp_pkey_ptr,
      this.sn,
    );

    const result = {
      timestamp: this.meta.exitTimestamp,
      backtrace: this.meta.backtrace,
      functionName: this.meta.functionNameOnLeave,
      pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
      pkey_ptr_ptr: this.evp_pkey_ptr_ptr,
      pkey_ptr: this.evp_pkey_ptr,
      pkey_sn_id: this.sn,
      private_key: private_key,
    };
    utils.flatMerge(result, public_key);
    result.retval = retval;
    send(result);
  },
};

// intercept object, keys hold a dict with an onEnter and onLeave function;
// these are automatically attempted to be hooked
const intercept = {
  EVP_CIPHER_CTX_ctrl: {
    // int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int cmd, int p1, void *p2);
    // Example: EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, taglen, tag)
    onEnter: function (args) {
      _add_meta_information(this, "EVP_CIPHER_CTX_ctrl");
      if (this.meta.skip_internal_call) return;

      this.evp_cipher_ctx_ptr = args[0];
      this.cmd = args[1].toInt32();

      // if (this.cmd !== 0x10) {
      //   // for now we only try to see the TAG retrieved
      //   logger.warning(`Hiding not required call to ${this.meta.functionName}`);
      //   return;
      // }

      this.p1 = args[2].toInt32();
      this.p2_ptr = args[3];

      this.p2value = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.p2_ptr,
        this.p1,
      );

      this.cmd_human_readable =
        libcrypto_constants.cipher_ctx_ctrl_cmd_mapping[this.cmd].join(" | ");

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
        cmd: this.cmd_human_readable,
        p1: utils.toHexRepr(this.p1),
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      // if (this.cmd !== 0x10) {
      //   // for now we only try to see the TAG retrieved
      //   return;
      // }

      this.p2value = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.p2_ptr,
        this.p1,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
        cmd: this.cmd_human_readable,
        p1: utils.toHexRepr(this.p1),
        p2value: this.p2value,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_CIPHER_CTX_free: {
    onEnter: function (args) {
      _add_meta_information(this, "EVP_CIPHER_CTX_free");
      if (this.meta.skip_internal_call) return;

      this.evp_cipher_ctx_ptr = args[0];

      if (this.evp_cipher_ctx_ptr.isNull())
        return (this.meta.skip_internal_call = true);

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_CIPHER_CTX_new: {
    onEnter: function (args) {
      _add_meta_information(this, "EVP_CIPHER_CTX_new");
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_CIPHER_CTX_reset: {
    onEnter: function (args) {
      _add_meta_information(this, "EVP_CIPHER_CTX_reset");
      if (this.meta.skip_internal_call) return;

      this.evp_cipher_ctx_ptr = args[0];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_CIPHER_CTX_set_params: {
    // int EVP_CIPHER_CTX_set_params(EVP_CIPHER_CTX *ctx, const OSSL_PARAM params[]);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_CIPHER_CTX_set_params");
      // if (this.meta.skip_internal_call) return;

      this.evp_cipher_ctx_ptr = args[0];
      this.ossl_params_ptr = args[1];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      };

      send(result);
    },
    onLeave: function (retval) {
      // if (this.meta.skip_internal_call) return;

      this.ossl_params = intercept_helpers.readOSSL_param_struct(
        this.ossl_params_ptr,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        cipher_ctx_ptr: this.evp_cipher_ctx_ptr,
      };
      utils.flatMerge(result, this.ossl_params);

      result.retval = retval;
      send(result);
    },
  },
  EVP_CipherFinal: {
    onEnter: function (args) {
      intercept_helpers.handleOnEnter_EVP_CipherFinal(
        args,
        this,
        "EVP_CipherFinal",
      );
    },
    onLeave: intercept_helpers.handleOnLeave_EVP_CipherFinal,
  },
  EVP_CipherFinal_ex: {
    onEnter: function (args) {
      intercept_helpers.handleOnEnter_EVP_CipherFinal(
        args,
        this,
        "EVP_CipherFinal_ex",
      );
    },
    onLeave: intercept_helpers.handleOnLeave_EVP_CipherFinal,
  },
  EVP_CipherInit: {
    // int EVP_CipherInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, const unsigned char *key, const unsigned char *iv, int enc);
    onEnter: intercept_helpers.handleOnEnter_EVP_CipherInit,
    onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
  },
  EVP_CipherInit_ex: {
    // int EVP_CipherInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, ENGINE *impl, const unsigned char *key, const unsigned char *iv, int enc);
    onEnter: intercept_helpers.handleOnEnter_EVP_CipherInit_ex,
    onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
  },
  EVP_CipherInit_ex2: {
    // int EVP_CipherInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, const unsigned char *key, const unsigned char *iv, int enc, const OSSL_PARAM params[]);
    onEnter: intercept_helpers.handleOnEnter_EVP_CipherInit_ex2,
    onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
  },
  EVP_CipherUpdate: {
    onEnter: intercept_helpers.handleOnEnter_EVP_CipherUpdate,
    onLeave: intercept_helpers.handleOnLeave_EVP_CipherUpdate,
  },
  EVP_DigestFinal: {
    // int EVP_DigestFinal(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
    onEnter: function (args) {
      intercept_helpers.handleOnEnter_EVP_DigestFinal(
        args,
        this,
        "EVP_DigestFinal",
      );
    },
    onLeave: intercept_helpers.handleOnLeave_EVP_DigestFinal,
  },
  EVP_DigestFinal_ex: {
    // int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
    onEnter: function (args) {
      intercept_helpers.handleOnEnter_EVP_DigestFinal(
        args,
        this,
        "EVP_DigestFinal_ex",
      );
    },
    onLeave: intercept_helpers.handleOnLeave_EVP_DigestFinal,
  },
  EVP_DigestInit: {
    // int EVP_DigestInit(EVP_MD_CTX *ctx, const EVP_MD *type);
    onEnter: function (args) {
      intercept_helpers.handleOnEnter_EVP_DigestInit(
        args,
        this,
        "EVP_DigestInit",
      );
    },
    onLeave: intercept_helpers.handleOnLeave_EVP_DigestInit,
  },
  EVP_DigestInit_ex: {
    // int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl);
    onEnter: function (args) {
      intercept_helpers.handleOnEnter_EVP_DigestInit(
        args,
        this,
        "EVP_DigestInit_ex",
      );
    },
    onLeave: intercept_helpers.handleOnLeave_EVP_DigestInit,
  },
  EVP_DigestInit_ex2: {
    // int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *type, const OSSL_PARAM params[]);
    onEnter: function (args) {
      intercept_helpers.handleOnEnter_EVP_DigestInit(
        args,
        this,
        "EVP_DigestInit_ex2",
      );
    },
    onLeave: intercept_helpers.handleOnLeave_EVP_DigestInit,
  },
  EVP_DigestSign: {
    // int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sig,
    //                    size_t *siglen, const unsigned char *tbs,
    //                    size_t tbslen);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_DigestSign");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];
      this.sig_ptr = args[1];
      this.siglen_ptr = args[2];
      this.tbs_ptr = args[3];
      this.tbslen = args[4];

      if (this.sig_ptr.isNull()) return (this.meta.skip_internal_call = true);

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        md_ctx_ptr: this.evp_md_ctx_ptr,
        sig_ptr: this.sig_ptr.isNull() ? "0x00" : this.sig_ptr,
        tbs_ptr: this.tbs_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      //
      // this.evp_pkey_ctx_ptr = libcrypto_functions.EVP_MD_CTX_get_pkey_ctx(
      //   this.evp_md_ctx_ptr,
      // );
      // this.evp_pkey_ptr = libcrypto_functions.EVP_PKEY_CTX_get0_pkey(
      //   this.evp_pkey_ctx_ptr,
      // );
      // this.sn = intercept_helpers.getSnFromPKEY(this.evp_pkey_ptr);
      // const private_key = intercept_helpers.getPrivateKeyFromPKEY(
      //   this.evp_pkey_ptr,
      //   this.sn,
      // );
      // const public_key = intercept_helpers.getPublicKeyFromPKEY(
      //   this.evp_pkey_ptr,
      //   this.sn,
      // );

      const tbs_data = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.tbs_ptr,
        Number(this.tbslen),
      );

      const sig_len = this.siglen_ptr.readUInt();
      const sig_data = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.sig_ptr,
        sig_len,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        md_ctx_ptr: this.evp_md_ctx_ptr,
        sig_ptr: this.sig_ptr.isNull() ? "0x00" : this.sig_ptr,
        tbs_ptr: this.tbs_ptr,
        tbs_data,
        sig_data,
      };
      // utils.flatMerge(result, public_key);
      // utils.flatMerge(result, private_key);
      result.retval = retval;
      send(result);
    },
  },
  EVP_DigestSignInit: {
    //   this function is used by BoringSSL's libcrypto
    //    int EVP_DigestSignInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
    //        const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_DigestSignInit");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];
      this.evp_pkey_ctx_ptr_ptr = args[1];
      this.md_name = intercept_helpers
        .getMdNamePointer(args[2])
        .readUtf8String();
      this.evp_pkey_ptr = args[4];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        md_ctx_ptr: this.evp_md_ctx_ptr,
        pkey_ctx_ptr_ptr: this.evp_pkey_ctx_ptr_ptr,
        evp_pkey_ptr: this.evp_pkey_ptr,
        md_name: this.md_name,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      if (this.evp_pkey_ctx_ptr_ptr.isNull()) {
        return (this.meta.skip_internal_call = true);
      }

      this.pkey_ctx_ptr = this.evp_pkey_ctx_ptr_ptr.readPointer();

      const sn = intercept_helpers.getSnFromPKEY(this.evp_pkey_ptr);

      this.public_key = intercept_helpers.getPublicKeyFromPKEY(
        this.evp_pkey_ptr,
        sn,
      );
      this.private_key = intercept_helpers.getPrivateKeyFromPKEY(
        this.evp_pkey_ptr,
        sn,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        md_ctx_ptr: this.evp_md_ctx_ptr,
        pkey_ctx_ptr_ptr: this.evp_pkey_ctx_ptr_ptr,
        evp_pkey_ptr: this.evp_pkey_ptr,
        md_name: this.md_name,
      };
      utils.flatMerge(result, this.public_key);
      utils.flatMerge(result, this.private_key);
      result.retval = retval;
      send(result);
    },
  },
  EVP_DigestSignInit_ex: {
    // this function is used by OpenSSL's libcrypto
    // int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
    //                           const char *mdname, OSSL_LIB_CTX *libctx,
    //                           const char *props, EVP_PKEY *pkey,
    //                           const OSSL_PARAM params[]);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_DigestSignInit_ex");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];
      this.evp_pkey_ctx_ptr_ptr = args[1];
      this.md_name = args[2].readUtf8String();
      // this.libctx_ptr = args[3]
      // this.propos_ptr = args[4]
      // this.propos = Memory.readUtf8String(this.propos_ptr)
      this.evp_pkey_ptr = args[5];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        md_ctx_ptr: this.evp_md_ctx_ptr,
        pkey_ctx_ptr_ptr: this.evp_pkey_ctx_ptr_ptr,
        evp_pkey_ptr: this.evp_pkey_ptr,
        md_name: this.md_name,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      if (this.evp_pkey_ctx_ptr_ptr.isNull()) {
        // The documentation states:
        //       EVP_DigestSignInit() and EVP_DigestSignInit_ex() functions can be called multiple times on a context
        //       and the parameters set by previous calls should be preserved if the pkey
        //       parameter is NULL. The call then just resets the state of the ctx.
        // Thus, as we retrieve information querying the objects themself, we just need to observe the last call to it
        // Note: this may also be beneficial for EVP_Cipher; if we manage to retrieve the key through the object,
        //         we could skip logging the "incomplete" calls to that function but only log the relevant one.
        return (this.meta.skip_internal_call = true);
      }

      this.pkey_ctx_ptr = this.evp_pkey_ctx_ptr_ptr.readPointer();

      const sn = intercept_helpers.getSnFromPKEY(this.evp_pkey_ptr);

      this.public_key = intercept_helpers.getPublicKeyFromPKEY(
        this.evp_pkey_ptr,
        sn,
      );
      this.private_key = intercept_helpers.getPrivateKeyFromPKEY(
        this.evp_pkey_ptr,
        sn,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        md_ctx_ptr: this.evp_md_ctx_ptr,
        pkey_ctx_ptr_ptr: this.evp_pkey_ctx_ptr_ptr,
        evp_pkey_ptr: this.evp_pkey_ptr,
        md_name: this.md_name,
        // public_key: this.public_key,
        // private_key: this.private_key,
      };
      utils.flatMerge(result, this.public_key);
      utils.flatMerge(result, this.private_key);
      result.retval = retval;
      send(result);
    },
  },
  EVP_DigestUpdate: {
    // int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
    onEnter: intercept_helpers.handleOnEnter_EVP_DigestUpdate,
    onLeave: intercept_helpers.handleOnLeave_EVP_DigestUpdate,
  },
  EVP_DigestVerify: {
    // int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sig,
    //                      size_t siglen, const unsigned char *tbs, size_t tbslen);

    onEnter: function (args) {
      _add_meta_information(this, "EVP_DigestVerify");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];
      this.sig_ptr = args[1];
      this.siglen = args[2].toInt32();
      this.tbs_ptr = args[3];
      this.tbslen = args[4].toInt32();

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      this.evp_pkey_ctx_ptr = libcrypto_functions.EVP_MD_CTX_get_pkey_ctx(
        this.evp_md_ctx_ptr,
      );
      this.evp_pkey_ptr = libcrypto_functions.EVP_PKEY_CTX_get0_pkey(
        this.evp_pkey_ctx_ptr,
      );

      this.sn = intercept_helpers.getSnFromPKEY(this.evp_pkey_ptr);
      const public_key = intercept_helpers.getPublicKeyFromPKEY(
        this.evp_pkey_ptr,
        this.sn,
      );

      const signature = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.sig_ptr,
        this.siglen,
      );

      const to_be_signed = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.tbs_ptr,
        this.tbslen,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
        to_be_signed,
        signature,
      };

      utils.flatMerge(result, public_key);

      result.retval = retval;
      send(result);
    },
  },
  EVP_DigestVerifyFinal: {
    // int EVP_DigestVerifyFinal(EVP_MD_CTX *ctx, const unsigned char *sig,
    //                           size_t siglen);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_DigestVerifyFinal");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];
      this.sig_ptr = args[1];
      this.siglen = args[2].toInt32();

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const signature = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.sig_ptr,
        this.siglen,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
        signature,
      };

      result.retval = retval;
      send(result);
    },
  },
  EVP_DigestVerifyInit_ex: {
    // int EVP_DigestVerifyInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
    //                             const char *mdname, OSSL_LIB_CTX *libctx,
    //                             const char *props, EVP_PKEY *pkey,
    //                             const OSSL_PARAM params[]);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_DigestVerifyInit_ex");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];
      this.evp_pkey_ctx_ptr_ptr = args[1];
      this.mdname_ptr = args[2];
      this.ossl_lib_ctx_ptr = args[3];
      this.props_ptr = args[4];
      this.evp_pkey_ptr = args[5];
      this.ossl_params_ptr = args[6];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      this.evp_pkey_ctx_ptr = libcrypto_functions.EVP_MD_CTX_get_pkey_ctx(
        this.evp_md_ctx_ptr,
      );
      this.evp_pkey_ptr = libcrypto_functions.EVP_PKEY_CTX_get0_pkey(
        this.evp_pkey_ctx_ptr,
      );

      this.sn = intercept_helpers.getSnFromPKEY(this.evp_pkey_ptr);

      const public_key = intercept_helpers.getPublicKeyFromPKEY(
        this.evp_pkey_ptr,
        this.sn,
      );

      const mdname = this.mdname_ptr.readUtf8String();

      this.ossl_params = intercept_helpers.readOSSL_param_struct(
        this.ossl_params_ptr,
      );

      if (this.ossl_params == null) {
        this.ossl_params = "0x00";
      }

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
        mdname,
        ossl_params: this.ossl_params,
      };

      utils.flatMerge(result, public_key);

      result.retval = retval;
      send(result);
    },
  },
  EVP_KDF_CTX_free: {
    // void EVP_KDF_CTX_free(EVP_KDF_CTX *ctx);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_KDF_CTX_free");
      if (this.meta.skip_internal_call) return;

      this.evp_kdf_ctx_ptr = args[0];

      if (this.evp_kdf_ctx_ptr.isNull()) return;
      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_kdf_ctx_ptr: this.evp_kdf_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      if (this.evp_kdf_ctx_ptr.isNull()) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_kdf_ctx_ptr: this.evp_kdf_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_KDF_CTX_new: {
    onEnter: function (args) {
      _add_meta_information(this, "EVP_KDF_CTX_new");
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_KDF_derive: {
    // int EVP_KDF_derive(EVP_KDF_CTX *ctx, unsigned char *key, size_t keylen, const OSSL_PARAM params[]);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_KDF_derive");
      if (this.meta.skip_internal_call) return;

      this.evp_kdf_ctx_ptr = args[0];
      this.key_ptr = args[1];
      this.keylen = args[2].toUInt32();
      this.ossl_params_ptr = args[3];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        kdf_ctx_ptr: this.evp_kdf_ctx_ptr,
      };

      utils.flatMerge(result, this.ossl_params);

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      this.keyvalue = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.key_ptr,
        this.keylen,
      );

      this.ossl_params = intercept_helpers.readOSSL_param_struct(
        this.ossl_params_ptr,
      );

      const mode_mapping = {
        0: "EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND",
        1: "EVP_KDF_HKDF_MODE_EXTRACT_ONLY",
        2: "EVP_KDF_HKDF_MODE_EXPAND_ONLY",
      };
      if (this.ossl_params?.mode > 2) {
        logger.error(`Unexpected mode ${this.ossl_params.mode}`);
      }
      this.ossl_params.mode = mode_mapping[this.ossl_params.mode];

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        kdf_ctx_ptr: this.evp_kdf_ctx_ptr,
        keyvalue: this.keyvalue,
      };
      utils.flatMerge(result, this.ossl_params);
      result.retval = retval;
      send(result);
    },
  },
  EVP_MD_CTX_cleanup: {
    // void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_MD_CTX_cleanup");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];

      if (this.evp_md_ctx_ptr.isNull()) return;
      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      if (this.evp_md_ctx_ptr.isNull()) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_MD_CTX_copy_ex: {
    // int EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_MD_CTX_copy_ex");
      if (this.meta.skip_internal_call) return;
      this.evp_md_ctx_ptr_out = args[0];
      this.evp_md_ctx_ptr_in = args[1];
      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        md_ctx_ptr_out: this.evp_md_ctx_ptr_out,
        md_ctx_ptr_in: this.evp_md_ctx_ptr_in,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        md_ctx_ptr_out: this.evp_md_ctx_ptr_out,
        md_ctx_ptr_in: this.evp_md_ctx_ptr_in,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_MD_CTX_free: {
    // void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_MD_CTX_free");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];

      if (this.evp_md_ctx_ptr.isNull()) return;
      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      if (this.evp_md_ctx_ptr.isNull()) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_MD_CTX_init: {
    // this is used instead of EVP_MD_CTX_new in BoringSSL's libcrypto
    onEnter: function (args) {
      _add_meta_information(this, "EVP_MD_CTX_init");
      if (this.meta.skip_internal_call) return;

      this.evp_md_ctx_ptr = args[0];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_md_ctx_ptr: this.evp_md_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_MD_CTX_new: {
    // this is used in OpenSSL's libcrypto
    onEnter: function (args) {
      _add_meta_information(this, "EVP_MD_CTX_new");
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_PKEY_CTX_free: {
    onEnter: function (args) {
      _add_meta_information(this, "EVP_PKEY_CTX_free");
      if (this.meta.skip_internal_call) return;

      this.evp_pkey_ctx_ptr = args[0];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_PKEY_CTX_new_from_name: {
    onEnter: function (args) {
      _add_meta_information(this, "EVP_PKEY_CTX_new_from_name");
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_PKEY_CTX_new_from_pkey: {
    onEnter: function (args) {
      _add_meta_information(this, "EVP_PKEY_CTX_new_from_pkey");
      if (this.meta.skip_internal_call) return;
      // EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx,
      //                                          EVP_PKEY *pkey,
      //                                          const char *propquery);
      this.pkey_ptr = args[1];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_pkey_ptr: this.pkey_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_pkey_ptr: this.pkey_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_PKEY_derive: {
    // int EVP_PKEY_derive(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *keylen);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_PKEY_derive");
      if (this.meta.skip_internal_call) return;

      this.evp_pkey_ctx_ptr = args[0];
      this.key_ptr = args[1];
      this.keylen_ptr = args[2];
      this.keylen = this.keylen_ptr.readUInt();

      if (this.keylen === 0) return (this.meta.skip_internal_call = true);

      //      according to the doc
      // EVP_PKEY_derive() derives a shared secret using ctx.  If key is NULL then the maximum
      // size of the output buffer is written to the keylen parameter. If key is not NULL then
      // before the call the keylen parameter should contain the length of the key buffer, if
      // the call is successful the shared secret is written to key and the amount of data
      // written to keylen.
      //      thus we skip if there is a null pointer in the key buffer as this only writes the keylen value

      // if (this.key_ptr.isNull()) {
      //     send(["LOG", "DEBUG", `key ptr is 0 ${this.key_ptr} ${this.meta.functionNameOnEnter}`])
      //     return
      // }

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      this.keyvalue = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.key_ptr,
        this.keylen,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
        keyvalue: this.keyvalue,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_PKEY_derive_set_peer: {
    // int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX *ctx, EVP_PKEY *peer);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_PKEY_derive_set_peer");
      if (this.meta.skip_internal_call) return;

      this.evp_pkey_ctx_ptr = args[0];
      this.evp_pkey_peer_ptr = args[1];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
        pkey_peer_ptr: this.evp_pkey_peer_ptr,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      // retrieve public key type
      this.sn = intercept_helpers.getSnFromPKEY(this.evp_pkey_peer_ptr);

      // retrieve public key
      const public_key = intercept_helpers.getPublicKeyFromPKEY(
        this.evp_pkey_peer_ptr,
        this.sn,
      );

      // rename public key names
      const print_dict = {};
      for (let [k, v] of Object.entries(public_key)) {
        print_dict["peer_" + k] = v;
      }

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
        pkey_peer_ptr: this.evp_pkey_peer_ptr,
      };

      utils.flatMerge(result, print_dict);
      result.retval = retval;
      send(result);
    },
  },
  EVP_PKEY_free: {
    // void EVP_PKEY_free(EVP_PKEY *key);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_PKEY_free");
      if (this.meta.skip_internal_call) return;

      this.evp_pkey_ptr = args[0];

      if (this.evp_pkey_ptr.isNull())
        return (this.meta.skip_internal_call = true);

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        pkey_ptr: this.evp_pkey_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        pkey_ptr: this.evp_pkey_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  EVP_PKEY_keygen: {
    onEnter: intercept_helpers.handleOnEnter_EVP_PKEY_keygen,
    onLeave: intercept_helpers.handleOnLeave_EVP_PKEY_keygen,
  },
  EVP_Q_mac: {
    // unsigned char *EVP_Q_mac(OSSL_LIB_CTX *libctx, const char *name, const char *propq,
    //                      const char *subalg, const OSSL_PARAM *params,
    //                      const void *key, size_t keylen,
    //                      const unsigned char *data, size_t datalen,
    //                      unsigned char *out, size_t outsize, size_t *outlen);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_Q_mac");
      if (this.meta.skip_internal_call) return;

      this.ossl_lib_ctx_ptr = args[0];
      this.alg_name_ptr = args[1];
      this.propq_ptr = args[2];
      this.subalg_ptr = args[3];
      this.ossl_param_ptr = args[4];
      this.key_ptr = args[5];
      this.keylen = args[6].toInt32();
      this.data_ptr = args[7];
      this.datalen = args[8].toInt32();
      this.out_ptr = args[9]; // can be a zero pointer, then the returned pointer shows to a buffer
      this.outsize = args[10].toInt32(); // written by the caller, computation only performed if outsize is sufficient
      this.outlen_ptr = args[11]; // written by the callee - also on error

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        out_ptr: this.out_ptr,
        outsize: this.outsize,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const alg_name = this.alg_name_ptr.readUtf8String();

      // For propq this should be the way to go; untested however
      // const propq = Memory.readUtf8String(this.propq_ptr);

      const subalg = this.subalg_ptr.readUtf8String();
      const ossl_params = intercept_helpers.readOSSL_param_struct(
        this.ossl_param_ptr,
      );

      const key = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.key_ptr,
        this.keylen,
      );

      const data = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.data_ptr,
        this.datalen,
      );

      const outlen = this.outlen_ptr.isNull() ? 0 : this.outlen_ptr.readUInt();

      // read the output, should be equal anyway
      if (this.out_ptr.toString() !== retval.toString()) {
        logger.warning(`Unexpected unequal ${this.out_ptr} and ${retval}`);
      }
      const out_ptr_to_use = this.out_ptr.isNull() ? retval : this.out_ptr;
      const out = intercept_helpers.readMemoryAsHexStringFromPtr(
        out_ptr_to_use,
        outlen,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        out_ptr: this.out_ptr,
        outsize: this.outsize,
        alg_name,
        subalg,
      };

      utils.flatMerge(result, ossl_params);

      if (result.data || result.key || result.out || result.retval) {
        logger.warning(
          `Unexpected in ${this.meta.functionNameOnLeave}: key within result before assignment. Potential overwrite.`,
        );
      }

      result.data = data;
      result.key = key;
      result.out = out;
      result.retval = retval;
      send(result);
    },
  },
  EVP_RAND_generate: {
    // int EVP_RAND_generate(EVP_RAND_CTX *ctx, unsigned char *out, size_t outlen,
    //                unsigned int strength, int prediction_resistance,
    //                const unsigned char *addin, size_t addin_len);
    onEnter: function (args) {
      _add_meta_information(this, "EVP_RAND_generate");
      if (this.meta.skip_internal_call) return;

      this.evp_rand_ctx_ptr = args[0];
      this.out_ptr = args[1];

      // todo: size_t needs to be retrieved differently?
      this.outlen = args[2].toUInt32();
      this.strength = args[3].toUInt32();
      this.prediction_resistance = args[4].toUInt32();
      this.addin_ptr = args[5];
      this.addin_len = args[6].toUInt32();

      this.invalue = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.addin_ptr,
        this.addin_len,
      );

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_rand_ctx_ptr: this.evp_cipher_ctx_ptr,
        addinvalue: this.invalue,
        strength: this.strength,
        prediction_resistance: this.prediction_resistance,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const out_hex = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.out_ptr,
        this.outlen,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_rand_ctx_ptr: this.evp_cipher_ctx_ptr,
        addinvalue: this.invalue,
        outvalue: out_hex,
        strength: this.strength,
        prediction_resistance: this.prediction_resistance,
      };

      result.retval = retval;
      send(result);
    },
  },
  HMAC_CTX_free: {
    // void HMAC_CTX_free(HMAC_CTX *ctx);
    onEnter: function (args) {
      _add_meta_information(this, "HMAC_CTX_free");
      if (this.meta.skip_internal_call) return;

      this.hmac_ctx_ptr = args[0];

      if (this.hmac_ctx_ptr.isNull()) return;
      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        hmac_ctx_ptr: this.hmac_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      if (this.hmac_ctx_ptr.isNull()) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        hmac_ctx_ptr: this.hmac_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  HMAC_CTX_new: {
    // this is used by libssl/libcrypto.so.53
    // HMAC_CTX *HMAC_CTX_new(void);
    onEnter: function (args) {
      _add_meta_information(this, "HMAC_CTX_new");
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
      };
      result.retval = retval;
      send(result);
    },
  },
  HMAC_Final: {
    // int HMAC_Final(HMAC_CTX *ctx, unsigned char *md, unsigned int *len);
    onEnter: function (args) {
      _add_meta_information(this, "HMAC_Final");
      if (this.meta.skip_internal_call) return;

      this.evp_hmac_ctx_ptr = args[0];
      this.char_md_ptr = args[1];
      this.md_len_ptr = args[2];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_hmac_ctx_ptr: this.evp_hmac_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;
      //
      this.md_len = this.md_len_ptr.isNull() ? 0 : this.md_len_ptr.readUInt();

      this.data = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.char_md_ptr,
        this.md_len,
      );

      this.subalg = intercept_helpers
        .getMdNamePointer(
          libcrypto_functions.HMAC_CTX_get_md(this.evp_hmac_ctx_ptr),
        )
        .readUtf8String();

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_hmac_ctx_ptr: this.evp_hmac_ctx_ptr,
        subalg: this.subalg,
        out: this.data,
      };
      result.retval = retval;
      send(result);
    },
  },
  HMAC_Init_ex: {
    // int HMAC_Init_ex(HMAC_CTX *ctx, const void *key, int key_len,
    //                      const EVP_MD *md, ENGINE *impl);

    onEnter: function (args) {
      _add_meta_information(this, "HMAC_Init_ex");
      if (this.meta.skip_internal_call) return;

      this.evp_hmac_ctx_ptr = args[0];
      this.key_ptr = args[1];
      this.key_len = args[2].toInt32();
      this.md_ptr = args[3];

      this.key = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.key_ptr,
        this.key_len,
      );
      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_hmac_ctx_ptr: this.evp_hmac_ctx_ptr,
        key: this.key,
        key_length: this.key_len,
        evp_md_ptr: this.md_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_hmac_ctx_ptr: this.evp_hmac_ctx_ptr,
        key: this.key,
        key_length: this.key_len,
        evp_md_ptr: this.md_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  HMAC_Update: {
    // int HMAC_Update(HMAC_CTX *ctx, const unsigned char *data, size_t len);
    onEnter: function (args) {
      _add_meta_information(this, "HMAC_Update");
      if (this.meta.skip_internal_call) return;

      this.evp_hmac_ctx_ptr = args[0];
      this.data_ptr = args[1];
      this.datalen = args[2].toInt32();

      this.data = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.data_ptr,
        this.datalen,
      );

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        evp_hmac_ctx_ptr: this.evp_hmac_ctx_ptr,
        data: this.data,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        evp_hmac_ctx_ptr: this.evp_hmac_ctx_ptr,
        data: this.data,
      };
      result.retval = retval;
      send(result);
    },
  },
  RAND_bytes: {
    // int RAND_bytes(unsigned char *buf, int num);
    onEnter: intercept_helpers.handleOnEnter_RAND_bytes,
    onLeave: intercept_helpers.handleOnLeave_EVP_RAND_bytes_all,
  },
  RAND_bytes_ex: {
    // int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength);
    onEnter: intercept_helpers.handleOnEnter_RAND_bytes_ex,
    onLeave: intercept_helpers.handleOnLeave_EVP_RAND_bytes_all,
  },
  RAND_priv_bytes: {
    // int RAND_priv_bytes(unsigned char *buf, int num);
    onEnter: intercept_helpers.handleOnEnter_RAND_priv_bytes,
    onLeave: intercept_helpers.handleOnLeave_EVP_RAND_bytes_all,
  },
  RAND_priv_bytes_ex: {
    // int RAND_priv_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength);
    onEnter: intercept_helpers.handleOnEnter_RAND_priv_bytes_ex,
    onLeave: intercept_helpers.handleOnLeave_EVP_RAND_bytes_all,
  },
  X509_STORE_CTX_get_error: {
    // int   X509_STORE_CTX_get_error(const X509_STORE_CTX *ctx);
    onEnter: function (args) {
      _add_meta_information(this, "X509_STORE_CTX_get_error");
      if (this.meta.skip_internal_call) return;

      this.x509_store_ctx_ptr = args[0];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        x509_store_ctx_ptr: this.x509_store_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const return_value_mapping =
        libcrypto_constants.x509_error_codes[Number(retval)];

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        x509_store_ctx_ptr: this.x509_store_ctx_ptr,
        return_value_mapping,
      };

      result.retval = retval;
      send(result);
    },
  },
  X509_verify_cert: {
    // int X509_verify_cert(X509_STORE_CTX *ctx);
    onEnter: function (args) {
      _add_meta_information(this, "X509_verify_cert");
      if (this.meta.skip_internal_call) return;

      this.x509_store_ctx_ptr = args[0];

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        x509_store_ctx_ptr: this.x509_store_ctx_ptr,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        x509_store_ctx_ptr: this.x509_store_ctx_ptr,
      };
      result.retval = retval;
      send(result);
    },
  },
  __default_intercept: {
    onEnter: function (args) {
      _add_meta_information(this, "__default_intercept_function__");
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionName,
      };
      send(result);
    },
  },
  // HMAC_CTX_free
};

rpc.exports.hookSslFunctions = async function () {
  logger.debug("Waiting for program options to be set.");
  await waitForCondition(() => global.program_options != null);
  logger.debug("Configuration for Frida script instrumentation is ready!");
  const module = Process.getModuleByName(global.program_options.lib);
  const exports = module.enumerateExports();
  const functions = _getModuleFunctions(global.program_options.lib);
  const hooked_functions = [];
  // let hooked_counter = 0;
  for (let fn of Object.values(functions)) {
    if (_shouldSkip(fn)) continue;
    // hooked_counter++;
    try {
      if (!intercept[fn.name]) {
        if (global.program_options.exploratory_trace)
          Interceptor.custom_attach(
            fn.address,
            intercept["__default_intercept"],
          );
        continue;
      }
      Interceptor.custom_attach(fn.address, intercept[fn.name]);
      hooked_functions.push(fn.name);
    } catch (e) {
      console.error(
        `Failed to hook function ${fn.name} at ${fn.address}: ${e}`,
      );
    }
  }

  if (global.program_options.print_function_names)
    console.log(hooked_functions.sort().join("\n"));

  return [hooked_functions.length, module.name, functions];
};

scriptLoaded = true;

const intercept_todo_but_no_test_case = {
  // functions found here are likely not tested, but as they may be used at some point we leave them here.
  RSA_get0_key: {
    onEnter: function (args) {
      _add_meta_information(this);
      console.log(this.meta.functionNameOnEnter);
    },
  },
  DH_generate_key: {
    onEnter: function (args) {
      _add_meta_information(this);
      console.log(this.meta.functionNameOnEnter);
    },
  },
  EC_KEY_generate_key: {
    onEnter: function (args) {
      _add_meta_information(this);
      if (this.meta.skip_internal_call) return;
      console.log(this.meta.functionNameOnEnter);

      this.ec_key_ptr = args[0];
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;
    },
  },
  EVP_PKEY_decrypt: {
    // int EVP_PKEY_decrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen, const unsigned char *in, size_t inlen);
    onEnter: function (args) {
      _add_meta_information(this);
      if (this.meta.skip_internal_call) return;

      this.evp_pkey_ctx_ptr = args[0];
      this.out_ptr = args[1];
      this.outlen_ptr = args[2];
      this.in_ptr = args[3];
      this.inlen = args[4].toInt32();

      this.invalue = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.in_ptr,
        this.inlen,
      );

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
        invalue: this.invalue,
      };

      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      this.outlen = this.outlen_ptr.readUInt();
      this.outvalue = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.out_ptr,
        this.outlen,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
        invalue: this.invalue,
        outvalue: this.outvalue,
      };

      result.retval = retval;
    },
  },
  EVP_MAC_init: {
    // int EVP_MAC_init(EVP_MAC_CTX *ctx, const unsigned char *key, size_t keylen, const OSSL_PARAM params[]);
    onEnter: function (args) {
      _add_meta_information(this);
      if (this.meta.skip_internal_call) return;

      this.evp_mac_ctx_ptr = args[0];
      this.key_ptr = args[2];
      this.keylen = args[3].toUInt32();

      this.keyvalue = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.key_ptr,
        this.keylen,
      );

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        mac_ctx_ptr: this.evp_mac_ctx_ptr,
        keyvalue: this.keyvalue,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      this.keyvalue = intercept_helpers.readMemoryAsHexStringFromPtr(
        this.key_ptr,
        this.keylen,
      );

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        mac_ctx_ptr: this.evp_mac_ctx_ptr,
        keyvalue: this.keyvalue,
      };
      result.retval = retval;
      send(result);
    },
  },
  CRYPTO_free: {
    // void CRYPTO_free(void *str, const char *, int);
    onEnter: function (args) {
      _add_meta_information(this);
      if (this.meta.skip_internal_call) return;

      this.pointer = args[0];

      if (this.pointer.isNull()) return (this.meta.skip_internal_call = true);

      const result = {
        timestamp: this.meta.enterTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnEnter,
        pointer: this.pointer,
      };
      send(result);
    },
    onLeave: function (retval) {
      if (this.meta.skip_internal_call) return;

      const result = {
        timestamp: this.meta.exitTimestamp,
        backtrace: this.meta.backtrace,
        functionName: this.meta.functionNameOnLeave,
        pointer: this.pointer,
      };
      result.retval = retval;
      send(result);
    },
  },
};

// const intercept_old = {
//   EVP_PKEY_keygen: {
//     // int EVP_PKEY_generate(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey);
//     // keygen has equal signature to generate
//     onEnter: intercept_helpers.handleOnEnter_EVP_PKEY_generate,
//     onLeave: intercept_helpers.handleOnLeave_EVP_PKEY_generate,
//   },
//   EVP_PKEY_CTX_set_params: {
//     //  int EVP_PKEY_CTX_set_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM *params);
//     onEnter: function (args) {
//       logger.debug("HELLO");
//       _add_meta_information(this);
//       logger.debug(this.meta.backtrace);
//       // if (this.meta.skip_internal_call) return;
//       logger.debug("HELLO I AM IN");
//
//       this.evp_pkey_ctx_ptr = args[0];
//       this.params_ptr = args[1];
//
//       const result = {
//         backtrace: this.meta.backtrace,
//         functionName: this.meta.functionNameOnEnter,
//         pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
//         params_ptr: this.params_ptr,
//       };
//
//       send(result);
//     },
//     onLeave: function (retval) {
//       // if (this.meta.skip_internal_call) return;
//
//       const result = {
//         backtrace: this.meta.backtrace,
//         functionName: this.meta.functionNameOnEnter,
//         pkey_ctx_ptr: this.evp_pkey_ctx_ptr,
//         params_ptr: this.params_ptr,
//       };
//
//       intercept_helpers.readOSSL_param_struct(this.params_ptr);
//
//       result.retval = retval;
//       send(result);
//     },
//   },
//   EVP_EncryptInit: {
//     //int EVP_EncryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, const unsigned char *key, const unsigned char *iv);
//     onEnter: function (args) {
//       this.evp_cipher_ctx_ptr = args[0];
//       this.evp_cipher_ptr = args[1];
//       this.key_ptr = args[2];
//       this.iv_ptr = args[3];
//       send(`----------------------------------------------------------------------------------------------------
//             [ENTER] Function: EVP_EncryptInit
//           ----------------------------------------------------------------------------------------------------`);
//     },
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
//   },
//   EVP_EncryptInit_ex: {
//     //int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, ENGINE *impl, const unsigned char *key, const unsigned char *iv);
//     onEnter: function (args) {
//       this.evp_cipher_ctx_ptr = args[0];
//       this.evp_cipher_ptr = args[1];
//       this.key_ptr = args[3];
//       this.iv_ptr = args[4];
//       send(`----------------------------------------------------------------------------------------------------
//             [ENTER] Function: EVP_EncryptInit_ex
//           ----------------------------------------------------------------------------------------------------`);
//
//       // old code to retrieve a backtrace // can be removed at some point
//       // const backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\n");
//       // console.log(fn.name + " " + backtrace + "\n");
//     },
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
//   },
//   EVP_EncryptInit_ex2: {
//     // int EVP_EncryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, const unsigned char *key, const unsigned char *iv, const OSSL_PARAM params[]);
//     onEnter: function (args) {
//       this.evp_cipher_ctx_ptr = args[0];
//       this.evp_cipher_ptr = args[1];
//       this.key_ptr = args[2];
//       this.iv_ptr = args[3];
//       send(`----------------------------------------------------------------------------------------------------
//             [ENTER] Function: EVP_EncryptInit_ex2
//           ----------------------------------------------------------------------------------------------------`);
//     },
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
//   },
//   EVP_DecryptInit: {
//     // int EVP_DecryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, const unsigned char *key, const unsigned char *iv);
//     onEnter: function (args) {
//       this.evp_cipher_ctx_ptr = args[0];
//       this.evp_cipher_ptr = args[1];
//       this.key_ptr = args[2];
//       this.iv_ptr = args[3];
//     },
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
//   },
//   EVP_DecryptInit_ex: {
//     // int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, ENGINE *impl, const unsigned char *key, const unsigned char *iv);
//     onEnter: function (args) {
//       this.evp_cipher_ctx_ptr = args[0];
//       this.evp_cipher_ptr = args[1];
//       this.key_ptr = args[3];
//       this.iv_ptr = args[4];
//     },
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
//   },
//   EVP_DecryptInit_ex2: {
//     // int EVP_DecryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, const unsigned char *key, const unsigned char *iv, const OSSL_PARAM params[]);
//     onEnter: function (args) {
//       this.evp_cipher_ctx_ptr = args[0];
//       this.evp_cipher_ptr = args[1];
//       this.key_ptr = args[2];
//       this.iv_ptr = args[3];
//     },
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherInit,
//   },
//   EVP_EncryptUpdate: {
//     // int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl);
//     onEnter: intercept_helpers.handleOnEnter_EVP_CipherUpdate,
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherUpdate,
//   },
//   EVP_DecryptUpdate: {
//     // int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl);
//     onEnter: intercept_helpers.handleOnEnter_EVP_CipherUpdate,
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherUpdate,
//   },
//   EVP_EncryptFinal: {
//     // int EVP_EncryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);
//     onEnter: intercept_helpers.handleOnEnter_EVP_CipherFinal,
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherFinal,
//   },
//   EVP_EncryptFinal_ex: {
//     // int EVP_CipherFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);
//     onEnter: intercept_helpers.handleOnEnter_EVP_CipherFinal,
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherFinal,
//   },
//   EVP_DecryptFinal: {
//     // int EVP_DecryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);
//     onEnter: intercept_helpers.handleOnEnter_EVP_CipherFinal,
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherFinal,
//   },
//   EVP_DecryptFinal_ex: {
//     // int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);
//     onEnter: intercept_helpers.handleOnEnter_EVP_CipherFinal,
//     onLeave: intercept_helpers.handleOnLeave_EVP_CipherFinal,
//   },
//   drbg_ctr_generate: {
//     onEnter: (args) => {
//       const backtrace = _get_backtrace(this.context);
//       if (_skip_internal_call(backtrace)) return;
//       const functionName = _get_function_name(
//         this.context,
//         functionNameSuffix.Enter,
//       );
//
//       this.outlen = args[2].toInt32();
//       this.outlen_ptr = args[1];
//       this.prov_drbg_ptr = args[0];
//       this.adin_ptr = args[3];
//       this.adinlen = args[4].toInt32();
//
//       const result = {
//         backtrace,
//         functionName,
//         prov_drbg_ptr: this.prov_drbg_ptr,
//         adinvalue: in_hex,
//         outvalue: out_hex,
//       };
//       send(result);
//     },
//     onLeave: (retval) => {
//       const backtrace = _get_backtrace(this.context);
//       if (_skip_internal_call(backtrace)) return;
//       const functionName = _get_function_name(
//         this.context,
//         functionNameSuffix.onLeave,
//       );
//
//       const out_hex = intercept_helpers.readMemoryAsHexStringFromPtr(
//         this.out_ptr,
//         this.outlen,
//       );
//       const in_hex = intercept_helpers.readMemoryAsHexStringFromPtr(
//         this.adin_ptr,
//         this.adinlen,
//       );
//
//       const result = {
//         backtrace,
//         functionName,
//         prov_drbg_ptr: this.prov_drbg_ptr,
//         adinvalue: in_hex,
//         outvalue: out_hex,
//         retval: retval,
//       };
//       send(result);
//     },
//   },
// };
