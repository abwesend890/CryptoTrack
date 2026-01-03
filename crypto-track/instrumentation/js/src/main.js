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

const logger = require("./logger");
const libc_functions = require("./libc_functions");
const cmodules = require("./cmodules");
const libcrypto_intrumentation = require("./libcrypto_instrumentation");
const intercept = libcrypto_intrumentation.intercept;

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

rpc.exports.hookSslFunctions = async function () {
  logger.debug("Waiting for program options to be set.");
  await waitForCondition(() => global.program_options != null);
  logger.debug("Configuration for Frida script instrumentation is ready!");
  const module = Process.getModuleByName(global.program_options.lib);
  // const exports = module.enumerateExports();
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
