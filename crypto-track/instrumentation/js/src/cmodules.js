const logger = require("./logger");

// ============================================================================
// CONFIGURATION & SYSCALL NUMBERS
// ============================================================================

// Central registry for syscall IDs.
const SYSCALL_IDS = {
  clock_gettime: { x64: 228, arm64: 113 },
};

const CONSTANTS = {
  CLOCK_REALTIME: 0,
  TIMESPEC_SIZE: 16,
};

// ============================================================================
// C MODULE GENERATOR
// ============================================================================

/**
 * Generates the C source code for prepared syscalls.
 * This allows us to compile a single CModule for the entire application.
 */
function generateCSource() {
  const arch = Process.arch;

  // --- x64 Implementation ---
  if (arch === "x64") {
    return `
      void do_clock_gettime(int clock_id, void *buf) {
        __asm__ volatile (
          "mov $${SYSCALL_IDS.clock_gettime.x64}, %%eax\\n\\t"
          "mov %0, %%edi\\n\\t"
          "mov %1, %%rsi\\n\\t"
          "syscall\\n\\t"
          :
          : "r"(clock_id), "r"(buf)
          : "rax", "rdi", "rsi"
        );
      }
      
      // Add future x64 functions here...
    `;
  }

  // --- ARM64 Implementation ---
  else if (arch === "arm64") {
    return `
      void do_clock_gettime(int clock_id, void *buf) {
        __asm__ volatile (
          "mov x8, #${SYSCALL_IDS.clock_gettime.arm64}\\n\\t"
          "mov x0, %0\\n\\t"
          "mov x1, %1\\n\\t"
          "svc #0\\n\\t"
          :
          : "r"(clock_id), "r"(buf)
          : "x0", "x1", "x8"
        );
      }

      // Add future arm64 functions here...
    `;
  } else {
    throw new Error(`Unsupported architecture: ${arch}`);
  }
}

// ============================================================================
// NATIVE BACKEND
// ============================================================================

const NativeBackend = {
  _cm: null, // The compiled CModule (kept alive here to prevent garbage collection)

  // Wrappers
  clock_gettime: null,

  // Buffers
  timespecBuffer: null,

  /**
   * Initializes the CModule and Wrappers only once.
   */
  init() {
    if (this._cm) return; // Already initialized

    logger.trace("Compiling CModule...");

    // Compile Source
    const source = generateCSource();
    this._cm = new CModule(source);

    // Link Wrappers (Bind C functions to JS)
    this.clock_gettime = new NativeFunction(this._cm.do_clock_gettime, "void", [
      "int",
      "pointer",
    ]);

    // Allocate Reusable Buffers
    this.timespecBuffer = Memory.alloc(CONSTANTS.TIMESPEC_SIZE);
  },
};

// ============================================================================
// API
// ============================================================================

function _getNanoseconds() {
  // Ensure backend is ready (Lazy Init)
  NativeBackend.init();

  // Execute
  NativeBackend.clock_gettime(
    CONSTANTS.CLOCK_REALTIME,
    NativeBackend.timespecBuffer,
  );

  // Parse Result
  const tv_sec = NativeBackend.timespecBuffer.readU64();
  const tv_nsec = NativeBackend.timespecBuffer.add(8).readU64();

  const totalNs = BigInt(tv_sec) * 1000000000n + BigInt(tv_nsec);
  return totalNs.toString();
}

module.exports = {
  get getNanoseconds() {
    return _getNanoseconds;
  },
};
