const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const template = fs.readFileSync(path.join(__dirname, '../templates/main.php'), 'utf8');
const script = template.match(/<script>([\s\S]*?)<\/script>/)[1];

async function testLiveProgress() {
  let visibleProgress;
  let visiblePort;
  const timers = [];
  const makeProgress = (state, done) => ({
    dataset: {state, done: String(done), job: 'test-job', url: 'plugin__NetworkScanner?tab=scan'},
    replaceWith(update) { visibleProgress = update; },
  });
  const makePort = (text) => ({
    dataset: {livePort: 'device/192.168.10.2'}, text,
    replaceWith(update) { visiblePort = update; },
  });
  visibleProgress = makeProgress('queued', 0);
  visiblePort = makePort('Unchecked');
  const responses = [
    {progress: makeProgress('running', 1), port: makePort('22 · SSH')},
    {progress: makeProgress('complete', 2), port: makePort('22 · SSH')},
  ];

  class StatusParser {
    parseFromString() {
      const {progress, port} = responses.shift();
      return {
        getElementById: () => ({content: {
          getElementById: () => progress,
          querySelectorAll: () => [port],
        }}),
      };
    }
  }

  vm.runInNewContext(script, {
    document: {
      getElementById: () => visibleProgress,
      querySelectorAll: () => [visiblePort],
    },
    DOMParser: StatusParser,
    fetch: async (url) => {
      assert.match(url, /tab=scan&port_status=1$/);
      return {ok: true, text: async () => ''};
    },
    window: {
      setTimeout: (callback) => timers.push(callback),
      location: {replace: () => assert.fail('Live updates must stay on the Scan page')},
    },
  });
  await timers.shift()();
  assert.equal(visibleProgress.dataset.state, 'running');
  assert.equal(visibleProgress.dataset.done, '1');
  assert.equal(visiblePort.text, '22 · SSH');
  await timers.shift()();
  assert.equal(visibleProgress.dataset.state, 'complete');
  assert.equal(visibleProgress.dataset.done, '2');
  assert.equal(timers.length, 0);
}

testLiveProgress().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
