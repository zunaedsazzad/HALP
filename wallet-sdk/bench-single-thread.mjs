/**
 * Preload for one-core benchmark runs:  node --import ./bench-single-thread.mjs <script>
 *
 * snarkjs proves with one worker thread per logical CPU by default, taken from the engine that
 * ffjavascript caches in globalThis.curve_bls12381. This puts a single-threaded engine there.
 * It is built with the ffjavascript that snarkjs itself loads (an older one than the top-level
 * package), and the property ignores writes: ffjavascript sets it to null when it is first loaded.
 * Combine with `taskset -c <core>` so that V8's helper threads share that core too.
 */
import { createRequire } from 'module';

const snarkjsRequire = createRequire(createRequire(import.meta.url).resolve('snarkjs'));
const curve = await snarkjsRequire('ffjavascript').buildBls12381(true);
Object.defineProperty(globalThis, 'curve_bls12381', { get: () => curve, set: () => {} });
