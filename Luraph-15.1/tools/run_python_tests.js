'use strict';

const { execFileSync } = require('child_process');
const { getPythonBin } = require('../src/node/pyenv');

execFileSync(getPythonBin(), ['-m', 'unittest', 'discover', '-s', 'src/tests', '-p', 'test_*.py'], {
  stdio: 'inherit',
});
