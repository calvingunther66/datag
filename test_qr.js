import * as math from 'mathjs';
const A = [[1, 2], [3, 4]];
const res = math.qr(A);
console.log(res.Q.valueOf(), res.R.valueOf());
