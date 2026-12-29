pragma circom 2.2.0;
include "./common.circom";
template Age(){
 signal input dob; signal input holderSecret; signal input credentialContext;
 signal input commitment; signal input nonce; signal input applicationContext; signal input sessionContext; signal input schema; signal input cutoff;
 signal output bindingTag;
 component opening=CredentialOpening();
 opening.dob <== dob; opening.holderSecret <== holderSecret; opening.credentialContext <== credentialContext;
 opening.commitment <== commitment; opening.nonce <== nonce; opening.applicationContext <== applicationContext; opening.sessionContext <== sessionContext; opening.schema <== schema;
 bindingTag <== opening.bindingTag;
 component cutoffBits=Num2Bits(32); cutoffBits.in <== cutoff;
 component adult=LessEqThan(32); adult.in[0] <== dob; adult.in[1] <== cutoff; adult.out === 1;
}
component main {public [commitment,nonce,applicationContext,sessionContext,schema,cutoff]} = Age();

