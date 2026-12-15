// catnap launcher for the wasm-kernel backend: boots a Linux kernel compiled to
// WebAssembly with the unkernel SDK, using catnap's ext4 image as the root disk.
//
// Usage: node wasm_kernel.mjs CONFIG.json
//
// The config (written by the shim) holds: sdk (the unkernel package
// directory), kernel (the kernel .wasm), gpu (null, or the webgpu package
// directory and the shader translator .wasm), disk, cmdline, memoryMiB, cpus
// and vsockUds. The guest console goes to stdout. vsockUds
// accepts Firecracker's host-initiated protocol ("CONNECT <port>\n", answered
// with "OK <port>\n"), so catnap's existing vsock proxy reaches the guest
// agent unchanged. The process exits with the kernel's exit code.
//
// With gpu, guest Vulkan (unkernel's driver, on vsock port 1018) is rendered
// by the SDK's WebGPU renderer on Dawn's WebGPU for Node, so on the host's
// Vulkan driver. That renderer ships only in the SDK's web entry, which runs
// under Node once navigator.gpu exists. unkernel requests its own device:
// handing it one made by this script crashed Dawn (webgpu 0.6.2).

import { readFile, unlink } from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const fail = (message) => {
  process.stderr.write(`wasm-kernel: ${message}\n`);
  process.exit(125);
};

const config = JSON.parse(await readFile(process.argv[2], "utf8"));

async function loadSdk(dir, key) {
  const pkg = JSON.parse(await readFile(join(dir, "package.json"), "utf8"));
  const entry = pkg.exports?.[key];
  const file = typeof entry === "string" ? entry : (entry?.import ?? entry?.default);
  if (!file) fail(`${dir} is not an unkernel package (no "${key}" export)`);
  return import(pathToFileURL(join(dir, file)).href);
}

const sdk = await loadSdk(config.sdk, "./node").catch((err) =>
  fail(`loading the unkernel SDK from ${config.sdk}: ${err.message}`),
);

let boot = sdk; // the entry whose createKernel boots the VM
let vk;
if (config.gpu) {
  let webgpu;
  try {
    webgpu = createRequire(import.meta.url)(config.gpu.webgpu);
  } catch (err) {
    fail(`loading Dawn's WebGPU from ${config.gpu.webgpu}: ${err.message}`);
  }
  Object.assign(globalThis, webgpu.globals);
  const gpu = webgpu.create([]);
  Object.defineProperty(globalThis, "navigator", { value: { gpu }, configurable: true });
  const adapter = await gpu.requestAdapter({ powerPreference: "high-performance" });
  if (!adapter) {
    fail("--gpu: WebGPU found no GPU; install the host's Vulkan driver (NVIDIA's, or Mesa)");
  }
  process.stderr.write(`wasm-kernel: GPU: ${adapter.info?.description || adapter.info?.vendor || "unknown"}\n`);
  boot = await loadSdk(config.sdk, "./web").catch((err) =>
    fail(`loading the unkernel web entry for --gpu: ${err.message}`),
  );
  vk = { shaderWasm: await readFile(config.gpu.shaderWasm), powerPreference: "high-performance" };
}
const support = await sdk.checkSupport();
if (!support.ok) {
  fail(`this Node cannot run the kernel (Node 24+ is required):\n${support.problems.join("\n")}`);
}

const disk = await sdk.openDisk(config.disk);
let vm;
try {
  vm = await boot.createKernel({
    kernel: await readFile(config.kernel),
    ...(vk ? { vk } : {}),
    initrd: null,
    disks: [disk],
    cmdline: config.cmdline,
    memoryMiB: config.memoryMiB,
    cpus: config.cpus,
    log: (...args) => process.stderr.write(`${args.join(" ")}\n`),
  });
} catch (err) {
  fail(`boot failed: ${err.message}`);
}

vm.onOutput((bytes) => process.stdout.write(bytes));
if (process.stdin.isTTY) process.stdin.setRawMode(true);
process.stdin.on("data", (bytes) => vm.write(bytes));
process.stdin.on("error", () => {});

// Host-initiated guest vsock connections for catnap's proxy.
await unlink(config.vsockUds).catch(() => {});
const server = createServer((socket) => {
  let header = Buffer.alloc(0);
  const onHeader = async (chunk) => {
    header = Buffer.concat([header, chunk]);
    const end = header.indexOf(0x0a);
    if (end < 0) {
      if (header.length > 64) socket.destroy();
      return;
    }
    socket.off("data", onHeader);
    socket.pause();
    const match = /^CONNECT (\d+)$/.exec(header.subarray(0, end).toString());
    const rest = header.subarray(end + 1);
    if (!match) return socket.destroy();
    const port = Number(match[1]);
    let conn;
    try {
      conn = await vm.vsock.connect(port);
    } catch {
      return socket.destroy();
    }
    socket.write(`OK ${port}\n`);
    bridge(socket, conn, rest);
  };
  socket.on("data", onHeader);
  socket.on("error", () => {});
});
server.listen(config.vsockUds);

/** Copies bytes both ways between a Node socket and an SDK byte stream. */
function bridge(socket, conn, first) {
  const writer = conn.writable.getWriter();
  if (first.length) writer.write(first).catch(() => {});
  socket.on("data", (chunk) => {
    socket.pause();
    writer.write(chunk).then(
      () => socket.resume(),
      () => socket.destroy(),
    );
  });
  socket.on("end", () => writer.close().catch(() => {}));
  socket.on("close", () => conn.close());
  socket.resume();
  (async () => {
    const reader = conn.readable.getReader();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!socket.write(value)) await new Promise((r) => socket.once("drain", r));
      }
      socket.end();
    } catch {
      socket.destroy();
    }
  })();
}

async function finish(code) {
  server.close();
  await unlink(config.vsockUds).catch(() => {});
  try {
    disk.flush();
    disk.close();
  } catch {}
  process.exit(code);
}

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    vm.stop();
    finish(128 + (signal === "SIGTERM" ? 15 : 2));
  });
}

const { code } = await vm.exited;
await finish(code);
