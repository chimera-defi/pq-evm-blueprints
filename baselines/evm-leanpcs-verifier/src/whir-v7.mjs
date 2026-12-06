import {suite} from './whir-v4.mjs?variant=v7';
import {pathToFileURL} from 'node:url';
export {prove, replay, foldCoset} from './whir-v4.mjs?variant=v7';
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href && process.argv[2] === '--suite') suite();
