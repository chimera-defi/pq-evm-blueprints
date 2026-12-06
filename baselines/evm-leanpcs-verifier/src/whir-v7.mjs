import {setVariant, suite} from './whir-v4.mjs';
import {pathToFileURL} from 'node:url';
setVariant('v7');
export {prove, replay, foldCoset} from './whir-v4.mjs';
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href && process.argv[2] === '--suite') suite();
