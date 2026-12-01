pragma circom 2.1.6;
include "hbhc_chain.circom";
component main {public [rootSx, rootSy, nowEpoch, actionMask, challenge]} = HbhcChain(1, 16, 3);
