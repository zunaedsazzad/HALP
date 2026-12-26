// Run fn while capturing everything written to console.* and process.stdout/stderr (nothing is
// printed). Returns { result, error, text }: text = all captured output plus the error's message and
// stack, for the ms search. Never prints the captured text itself.
const fmt = (a) => a.map((x) => (typeof x === 'string' ? x : (() => { try { return JSON.stringify(x, (k, v) => (typeof v === 'bigint' ? v.toString() : v)); } catch { return String(x); } })())).join(' ');
export async function capture(fn) {
  const saved = { log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug, out: process.stdout.write, err: process.stderr.write };
  let text = '';
  const sink = (...a) => { text += fmt(a) + '\n'; };
  console.log = console.info = console.warn = console.error = console.debug = sink;
  process.stdout.write = (c) => { text += String(c); return true; };
  process.stderr.write = (c) => { text += String(c); return true; };
  let result, error;
  try { result = await fn(); } catch (e) { error = e; text += `\n[error] ${e?.message ?? e}\n${e?.stack ?? ''}`; }
  finally {
    console.log = saved.log; console.info = saved.info; console.warn = saved.warn; console.error = saved.error; console.debug = saved.debug;
    process.stdout.write = saved.out; process.stderr.write = saved.err;
  }
  return { result, error, text };
}
