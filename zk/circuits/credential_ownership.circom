pragma circom 2.2.0;
include "./common.circom";
template Ownership(){
 signal input dob; signal input holderSecret; signal input credentialContext;
 signal input commitment; signal input nonce; signal input applicationContext; signal input sessionContext; signal input schema;
 signal output bindingTag;
 component opening=CredentialOpening();
 opening.dob <== dob; opening.holderSecret <== holderSecret; opening.credentialContext <== credentialContext;
 opening.commitment <== commitment; opening.nonce <== nonce; opening.applicationContext <== applicationContext; opening.sessionContext <== sessionContext; opening.schema <== schema;
 bindingTag <== opening.bindingTag;
}
component main {public [commitment,nonce,applicationContext,sessionContext,schema]} = Ownership();

