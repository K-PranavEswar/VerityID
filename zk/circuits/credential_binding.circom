pragma circom 2.2.0;
include "./common.circom";
// Issuance-only proof: expected attributeBinding is calculated by the issuer from verified DOB.
// Neither DOB nor issuerSalt is public or submitted back to the issuer with this proof.
template Binding(){
 signal input dob; signal input holderSecret; signal input credentialContext; signal input issuerSalt;
 signal input commitment; signal input nonce; signal input applicationContext; signal input sessionContext; signal input schema; signal input attributeBinding;
 signal output bindingTag;
 component opening=CredentialOpening();
 opening.dob <== dob; opening.holderSecret <== holderSecret; opening.credentialContext <== credentialContext;
 opening.commitment <== commitment; opening.nonce <== nonce; opening.applicationContext <== applicationContext; opening.sessionContext <== sessionContext; opening.schema <== schema;
 bindingTag <== opening.bindingTag;
 component saltBits=Num2Bits(128); saltBits.in <== issuerSalt;
 component attributes=Poseidon(3);
 attributes.inputs[0] <== dob; attributes.inputs[1] <== issuerSalt; attributes.inputs[2] <== credentialContext;
 attributeBinding === attributes.out;
}
component main {public [commitment,nonce,applicationContext,sessionContext,schema,attributeBinding]} = Binding();

