import {withVariant, prove as prove4, replay as replay4, suite as suite4} from './whir-v4.mjs';
import {pathToFileURL} from 'node:url';
export {foldCoset} from './whir-v4.mjs';
export const prove=withVariant('v7',prove4), replay=withVariant('v7',replay4);
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href && process.argv[2] === '--suite') withVariant('v7',suite4)();
