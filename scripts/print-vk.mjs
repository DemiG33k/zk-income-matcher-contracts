import { IncomeMatcher } from '../build/index.js';

const { verificationKey } = await IncomeMatcher.compile();
console.log(verificationKey.hash.toString());
