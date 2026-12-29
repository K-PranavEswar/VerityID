pragma circom 2.2.0;
include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

template CredentialOpening() {
 signal input dob;
 signal input holderSecret;
 signal input credentialContext;
 signal input commitment;
 signal input nonce;
 signal input applicationContext;
 signal input sessionContext;
 signal input schema;
 signal output bindingTag;
 component dobBits=Num2Bits(32); dobBits.in <== dob;
 component lower=LessThan(32); lower.in[0] <== dob; lower.in[1] <== 19000101; lower.out === 0;
 component upper=LessEqThan(32); upper.in[0] <== dob; upper.in[1] <== 99991231; upper.out === 1;
 component secretBits=Num2Bits(128); secretBits.in <== holderSecret;
 component secretZero=IsZero(); secretZero.in <== holderSecret; secretZero.out === 0;
 component contextBits=Num2Bits(128); contextBits.in <== credentialContext;
 component nonceBits=Num2Bits(128); nonceBits.in <== nonce;
 component nonceZero=IsZero(); nonceZero.in <== nonce; nonceZero.out === 0;
 component appBits=Num2Bits(128); appBits.in <== applicationContext;
 component sessionBits=Num2Bits(128); sessionBits.in <== sessionContext;
 schema === 2;
 component hash=Poseidon(4);
 hash.inputs[0] <== dob; hash.inputs[1] <== holderSecret;
 hash.inputs[2] <== schema; hash.inputs[3] <== credentialContext;
 commitment === hash.out;
 // Every challenge/audience/session input contributes to a constrained public output.
 component tag=Poseidon(5);
 tag.inputs[0] <== holderSecret; tag.inputs[1] <== commitment;
 tag.inputs[2] <== nonce; tag.inputs[3] <== applicationContext; tag.inputs[4] <== sessionContext;
 bindingTag <== tag.out;
}

