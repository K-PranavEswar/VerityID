// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @notice Public status registry. A valid record is not proof of holder ownership.
contract VerityIDCredentialRegistry is AccessControl {
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");
    bytes32 public immutable deploymentId;
    enum Status { NotIssued, Active, Suspended, Revoked }
    struct Credential { bytes32 commitment; address issuer; uint64 issuedAt; uint64 expiresAt; Status status; }
    mapping(bytes32 => Credential) private credentials;
    event CredentialIssued(bytes32 indexed credentialId, bytes32 commitment, address indexed issuer, uint64 expiresAt);
    event CredentialSuspended(bytes32 indexed credentialId);
    event CredentialReactivated(bytes32 indexed credentialId);
    event CredentialRevoked(bytes32 indexed credentialId);
    error InvalidCredential();
    error InvalidTransition();
    error NotAuthorized();
    constructor(address administrator, address issuer, bytes32 instanceId) {
        require(administrator != address(0) && issuer != address(0) && instanceId != bytes32(0));
        _grantRole(DEFAULT_ADMIN_ROLE, administrator);
        _grantRole(ISSUER_ROLE, issuer);
        deploymentId = instanceId;
    }
    function issueCredential(bytes32 credentialId, bytes32 commitment, uint64 expiresAt) external onlyRole(ISSUER_ROLE) {
        if(credentialId == bytes32(0) || commitment == bytes32(0) || expiresAt <= block.timestamp ||
           credentials[credentialId].status != Status.NotIssued) revert InvalidCredential();
        credentials[credentialId] = Credential(commitment,msg.sender,uint64(block.timestamp),expiresAt,Status.Active);
        emit CredentialIssued(credentialId,commitment,msg.sender,expiresAt);
    }
    function getCredential(bytes32 credentialId) external view returns(Credential memory) {
        if(credentialId == bytes32(0)) revert InvalidCredential();
        return credentials[credentialId];
    }
    function isCredentialValid(bytes32 credentialId) public view returns(bool) {
        Credential storage c = credentials[credentialId];
        return credentialId != bytes32(0) && c.status == Status.Active && c.expiresAt > block.timestamp && hasRole(ISSUER_ROLE,c.issuer);
    }
    function verifyCredential(bytes32 credentialId, bytes32 commitment) external view returns(bool) {
        return isCredentialValid(credentialId) && credentials[credentialId].commitment == commitment;
    }
    function permitted(bytes32 credentialId) private view {
        if(credentialId == bytes32(0) || credentials[credentialId].status == Status.NotIssued) revert InvalidCredential();
        if(!hasRole(DEFAULT_ADMIN_ROLE,msg.sender) &&
           !(credentials[credentialId].issuer == msg.sender && hasRole(ISSUER_ROLE,msg.sender))) revert NotAuthorized();
    }
    function suspendCredential(bytes32 credentialId) external {
        permitted(credentialId);
        if(credentials[credentialId].status != Status.Active) revert InvalidTransition();
        credentials[credentialId].status = Status.Suspended;
        emit CredentialSuspended(credentialId);
    }
    function reactivateCredential(bytes32 credentialId) external {
        permitted(credentialId);
        if(credentials[credentialId].status != Status.Suspended || credentials[credentialId].expiresAt <= block.timestamp) revert InvalidTransition();
        credentials[credentialId].status = Status.Active;
        emit CredentialReactivated(credentialId);
    }
    function revokeCredential(bytes32 credentialId) external {
        permitted(credentialId);
        if(credentials[credentialId].status == Status.Revoked) revert InvalidTransition();
        credentials[credentialId].status = Status.Revoked;
        emit CredentialRevoked(credentialId);
    }
}

