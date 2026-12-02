'use strict';

const fs = require('node:fs');
if (process.versions.node.split('.')[0] !== '24') throw new Error('Checkpoint checks require Node 24');
fs.appendFileSync(process.env.GITHUB_OUTPUT, `executable=${process.execPath}\n`);
console.log(`Checkpoint action runtime ${process.version}`);
