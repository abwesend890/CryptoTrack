const logger = require("./logger");
const utils = require("./utils");

let cachedModule = null;

function getLibcModule() {
  if (cachedModule) return cachedModule;

  const LIBC_NAME = "libc.so.6";

  logger.debug(`Retrieving module ${LIBC_NAME}`);

  // Get the module and cache it so we don't look it up every time
  cachedModule = Process.getModuleByName(LIBC_NAME);
  return cachedModule;
}

const lazyNative = (...args) => {
  return utils.lazyNative(...args, getLibcModule);
};

// FUNCTION TO GET NANOSECOND TIME
const timespecSize = 16;
const timespecBuffer = Memory.alloc(timespecSize);
const clock_gettime = lazyNative("clock_gettime", "int", ["int", "pointer"]);
const CLOCK_REALTIME = 0;
function _getNanoseconds() {
  const ret = clock_gettime(CLOCK_REALTIME, timespecBuffer);

  if (ret === 0) {
    const tv_sec = timespecBuffer.readU64(); // Offset 0
    const tv_nsec = timespecBuffer.add(8).readU64(); // Offset 8

    // Combine them using BigInt to preserve precision
    // tv_sec * 1,000,000,000 + tv_nsec
    const totalNs = BigInt(tv_sec) * 1000000000n + BigInt(tv_nsec);

    // Return as string because JSON/Frida send() cannot serialize BigInts
    return totalNs.toString();
  }
  return "0";
}

module.exports = {
  get getNanoseconds() {
    return _getNanoseconds;
  },
};
