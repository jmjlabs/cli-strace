import init, { lookup_syscall, simulate_trace } from "./pkg/cli_strace.js";

const statusEl = document.getElementById("wasmStatus");
const terminalEl = document.getElementById("terminalOut");
const traceBadge = document.getElementById("traceBadge");
const flagC = document.getElementById("flagC");
const nrEl = document.getElementById("nrInput");
const mLookup = document.getElementById("mLookup");
const mCalls = document.getElementById("mCalls");
const mUnique = document.getElementById("mUnique");
let preset = "echo";
let ready = false;

function run() {
  if (!ready) return;
  const res = JSON.parse(simulate_trace(preset, flagC.checked));
  traceBadge.textContent = preset;
  mCalls.textContent = String(res.calls);
  mUnique.textContent = String(res.unique);
  terminalEl.textContent = res.output;
  mLookup.textContent = lookup_syscall(Math.max(0, Number(nrEl.value) || 0));
}

for (const btn of document.querySelectorAll("[data-preset]")) {
  btn.addEventListener("click", () => {
    preset = btn.dataset.preset;
    run();
  });
}
flagC.addEventListener("change", run);
nrEl.addEventListener("input", () => {
  if (!ready) return;
  mLookup.textContent = lookup_syscall(Math.max(0, Number(nrEl.value) || 0));
});

init().then(() => {
  ready = true;
  statusEl.textContent = "Rust WASM Ready";
  statusEl.classList.add("ready");
  run();
}).catch((err) => {
  statusEl.textContent = "WASM Load Error";
  terminalEl.textContent = String(err);
});
