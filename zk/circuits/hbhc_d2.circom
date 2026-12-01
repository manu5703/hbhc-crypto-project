pragma circom 2.1.6;
include "hbhc_chain.circom";
component main {public [rootSx, rootSy, nowEpoch, actionMask, challenge]} = HbhcChain(2, 16, 3);
