const { diffScans, summarize } = require('./scandiff');

// One periodic re-scan at a time
let timer = null;
let state = null;

// start: re-runs runFn(target) every intervalMs, diffs vs the previous scan, calls onResult on change
function start({ target, intervalMs, runFn, onResult }) {
  stop();
  state = { target, intervalMs, last: null, runs: 0 };

  const tick = async () => {
    try {
      const scan = await runFn(target);
      state.runs += 1;
      if (state.last) {
        const diff = diffScans(state.last, scan);
        const text = summarize(diff);
        const changed = text !== 'SCAN DIFF: no changes';
        onResult({ target, run: state.runs, changed, text });
      } else {
        onResult({ target, run: state.runs, changed: false, text: 'Baseline scan captured.' });
      }
      state.last = scan;
    } catch (err) {
      onResult({ target, changed: false, text: `Re-scan error: ${err.message}` });
    }
  };

  tick();
  timer = setInterval(tick, intervalMs);
  return status();
}

function stop() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
  const was = state;
  state = null;
  return was;
}

function status() {
  return state
    ? { running: true, target: state.target, intervalMs: state.intervalMs, runs: state.runs }
    : { running: false };
}

module.exports = { start, stop, status };
