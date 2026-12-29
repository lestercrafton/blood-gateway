// Zero-dependency, isolated in-memory WASI runner for Blood 0.0.25 wasm32-wasip1 engines.
// Exposes only bounded stdio and proc_exit — zero filesystem, network, clock, random, or env.

const DEFAULT_MAX_STDIN = 4 * 1024 * 1024;
const DEFAULT_MAX_STDOUT = 4 * 1024 * 1024;
const MAX_STDERR = 64 * 1024;

const ERRNO_SUCCESS = 0;
const ERRNO_BADF = 8;
const ERRNO_NOMEM = 48;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const lossyDecoder = new TextDecoder("utf-8", { fatal: false });

class ExitSignal {
  constructor(code) {
    this.code = code;
  }
}

/**
 * Compile a WASM buffer once and return a WebAssembly.Module.
 * @param {Uint8Array | ArrayBuffer} bytes
 * @returns {WebAssembly.Module}
 */
export function compileWasm(bytes) {
  return new WebAssembly.Module(bytes);
}

/**
 * Execute a Blood wasm32-wasip1 module with a fresh isolated instance per call.
 *
 * @param {WebAssembly.Module} module
 * @param {string | Uint8Array} input
 * @param {{ maxStdinBytes?: number, maxStdoutBytes?: number }} [limits]
 * @returns {{ exitCode: number, stdout: string, stderr: string, json: any }}
 */
export function runWasm(module, input, limits = {}) {
  const maxStdin = limits.maxStdinBytes ?? DEFAULT_MAX_STDIN;
  const maxStdout = limits.maxStdoutBytes ?? DEFAULT_MAX_STDOUT;
  const stdinBytes = typeof input === "string" ? encoder.encode(input) : input;
  if (!(stdinBytes instanceof Uint8Array)) {
    throw new TypeError("WASI stdin must be a string or Uint8Array");
  }
  if (stdinBytes.length > maxStdin) {
    throw new RangeError(`WASI stdin exceeds limit (${stdinBytes.length} > ${maxStdin})`);
  }

  let readOffset = 0;
  const stdoutChunks = [];
  let stdoutLen = 0;
  const stderrChunks = [];
  let stderrLen = 0;
  let exitCode = 0;
  let instance = null;

  const memView = () => new DataView(instance.exports.memory.buffer);
  const memBytes = () => new Uint8Array(instance.exports.memory.buffer);

  const wasi = {
    fd_read(fd, iovsPtr, iovsLen, nreadPtr) {
      if (fd !== 0) return ERRNO_BADF;
      const view = memView();
      const mem = memBytes();
      let total = 0;
      for (let i = 0; i < iovsLen; i++) {
        const ptr = view.getUint32(iovsPtr + i * 8, true);
        const len = view.getUint32(iovsPtr + i * 8 + 4, true);
        if (readOffset >= stdinBytes.length) break;
        const chunk = stdinBytes.subarray(readOffset, readOffset + len);
        mem.set(chunk, ptr);
        readOffset += chunk.length;
        total += chunk.length;
        if (chunk.length < len) break;
      }
      view.setUint32(nreadPtr, total, true);
      return ERRNO_SUCCESS;
    },
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      if (fd !== 1 && fd !== 2) return ERRNO_BADF;
      const view = memView();
      const mem = memBytes();
      let total = 0;
      for (let i = 0; i < iovsLen; i++) {
        const ptr = view.getUint32(iovsPtr + i * 8, true);
        const len = view.getUint32(iovsPtr + i * 8 + 4, true);
        if (len === 0) continue;
        if (fd === 1) {
          if (stdoutLen + len > maxStdout) return ERRNO_NOMEM;
          stdoutChunks.push(mem.slice(ptr, ptr + len));
          stdoutLen += len;
        } else {
          const keep = Math.min(len, Math.max(0, MAX_STDERR - stderrLen));
          if (keep > 0) {
            stderrChunks.push(mem.slice(ptr, ptr + keep));
            stderrLen += keep;
          }
        }
        total += len;
      }
      view.setUint32(nwrittenPtr, total, true);
      return ERRNO_SUCCESS;
    },
    fd_close() {
      return ERRNO_SUCCESS;
    },
    fd_seek() {
      return ERRNO_BADF;
    },
    fd_fdstat_get(fd, statPtr) {
      if (fd !== 0 && fd !== 1 && fd !== 2) return ERRNO_BADF;
      const view = memView();
      view.setUint8(statPtr, 2);
      view.setUint16(statPtr + 2, 0, true);
      view.setBigUint64(statPtr + 8, 0n, true);
      view.setBigUint64(statPtr + 16, 0n, true);
      return ERRNO_SUCCESS;
    },
    args_sizes_get(argcPtr, argvBufSizePtr) {
      const view = memView();
      view.setUint32(argcPtr, 0, true);
      view.setUint32(argvBufSizePtr, 0, true);
      return ERRNO_SUCCESS;
    },
    args_get() {
      return ERRNO_SUCCESS;
    },
    environ_sizes_get(countPtr, bufSizePtr) {
      const view = memView();
      view.setUint32(countPtr, 0, true);
      view.setUint32(bufSizePtr, 0, true);
      return ERRNO_SUCCESS;
    },
    environ_get() {
      return ERRNO_SUCCESS;
    },
    proc_exit(code) {
      exitCode = code >>> 0;
      throw new ExitSignal(exitCode);
    },
  };

  instance = new WebAssembly.Instance(module, { wasi_snapshot_preview1: wasi });
  try {
    instance.exports._start();
  } catch (err) {
    if (!(err instanceof ExitSignal)) throw err;
  }

  const outBuf = new Uint8Array(stdoutLen);
  let pos = 0;
  for (const chunk of stdoutChunks) {
    outBuf.set(chunk, pos);
    pos += chunk.length;
  }
  const errBuf = new Uint8Array(stderrLen);
  pos = 0;
  for (const chunk of stderrChunks) {
    errBuf.set(chunk, pos);
    pos += chunk.length;
  }

  const stdout = stdoutLen ? decoder.decode(outBuf) : "";
  const stderr = stderrLen ? lossyDecoder.decode(errBuf) : "";
  let json = null;
  const trimmed = stdout.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      json = JSON.parse(trimmed);
    } catch {
      json = null;
    }
  }
  return { exitCode, stdout, stderr, json };
}

/**
 * Send a JSON object (as a single NDJSON line) to a Blood WASM engine and return parsed output.
 * @param {WebAssembly.Module} module
 * @param {any} payload
 * @param {{ maxStdinBytes?: number, maxStdoutBytes?: number }} [limits]
 */
export function runWasmJson(module, payload, limits = {}) {
  const line = typeof payload === "string" ? (payload.endsWith("\n") ? payload : payload + "\n") : JSON.stringify(payload) + "\n";
  return runWasm(module, line, limits);
}
