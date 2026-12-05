# Deliverable 1: Architecture & Threat Model

**Secure Digital Document Vault**

Universidad Nacional Autónoma de México, Facultad de Ingeniería
Cryptography, Group 4. PhD Rocío Alejandra Aldeco Pérez

**Team members:**

- Hernández Pérez Mariana Daniela
- Leon Pérez Aaron Rodrigo
- Martínez García José Eduardo
- Talonia Fuentes Jesús

## 1. System Overview

The Secure Digital Document Vault protects digital documents while they are stored or transferred through locations that cannot be fully trusted. A sender places a document into the Vault application, which creates a protected file container before the document leaves the trusted endpoint. The protected container can then be stored locally or remotely and later recovered only by an authorized recipient.

The architecture is designed around a simple principle: the network and storage environment are treated as untrusted. Security therefore does not depend on the storage provider or transfer channel keeping the package secret or unchanged. Instead, the trusted sender and recipient applications are responsible for protecting, validating, authenticating, and authorizing the document.

### Core features

- Protect a document before it leaves the trusted sender environment.  
- Store or transfer an encrypted file container through an untrusted environment.  
- Associate the protected document with its intended recipient or recipients.  
- Allow the recipient application to verify the sender and detect unauthorized modification before recovery.  
- Protect private keys and other secrets inside trusted endpoint environments.  
- Reject malformed, unauthorized, replayed, or corrupted containers safely.

### Explicitly out of scope

- Guaranteeing confidentiality after an authorized recipient has legitimately recovered and exported the plaintext document.  
- Protecting a sender or recipient whose trusted endpoint is already fully compromised.  
- Assuming that remote storage or the network is honest, confidential, or tamper-proof.  
- Selecting a specific cryptographic algorithm at this architectural stage; the design defines required properties and constraints first.

## 2. Architecture Diagram

![Architecture diagram](diagrams/architecture_diagram.png)

| Component | Trust level |
|---|---|
| Users (Alice, Bob) | External actors operating trusted endpoints |
| Vault Application (sender and recipient) | Trusted |
| Key Store (private keys) | Trusted |
| Public keys / recipient list | Trusted only under the authenticity assumption (Section 5) |
| Encrypted File Container | Untrusted once it leaves the sender; validated on receipt |
| Storage (local or remote) and network | Untrusted |

**Where security operations happen:** encryption and signing happen in the sender's Vault Application; signature verification and decryption happen in the recipient's Vault Application. Private keys stay in the Key Store of each trusted endpoint.

**Data flow:** Alice selects a document and authorized recipients. The Sender Vault Application protects the document, binds security-relevant metadata to the protected container, and produces the Encrypted File Container. The container crosses Trust Boundary 1 into the untrusted network/storage environment. Bob later retrieves it across Trust Boundary 2. The Recipient Vault Application treats every incoming field as untrusted until validation, authenticity, integrity, and authorization checks succeed.

## 3. Security Requirements

**Confidentiality of file contents.** An attacker who obtains the encrypted file container from storage or the network must not be able to learn the original file contents unless the attacker is an authorized recipient with the required secret material.

**Integrity of file contents.** Any unauthorized modification to the protected file contents must be detected before the document is recovered or accepted.

**Authenticity of the sender.** The recipient must be able to verify the origin of the protected container before treating the recovered document as trustworthy.

**Confidentiality of private keys.** Private key material and equivalent secrets must remain protected inside the trusted sender or recipient environment and must not be exposed through the protected container, storage, network, logs, or error messages.

**Protection against metadata tampering.** Unauthorized changes to security-relevant metadata, including recipient information, must be detected before recovery.

**Recipient authorization.** Only recipients explicitly authorized by the sender may recover the original document.

**Replay resistance.** The recipient must be able to recognize a protected container that is being reused outside its intended transfer context and reject it when appropriate.

**Safe failure and input handling.** Malformed, corrupted, oversized, unsupported, or unauthorized containers must be rejected safely without exposing security-relevant information or leaving the application in an inconsistent state.

## 4. Threat Model

### 4.1 Assets

- Original and recovered document contents.  
- Encrypted File Container and its ciphertext.  
- Security-relevant metadata, including recipient identifiers.  
- Sender identity and package origin information.  
- Private keys, passwords, and other endpoint secrets.  
- Public keys and recipient information used to make authorization decisions.  
- Signature validity and integrity/authenticity verification data.  
- Package availability and the recipient authorization state.

### 4.2 Adversaries

Mallory represents an external attacker with access to the untrusted transfer/storage environment. The threat model also considers an unauthorized or malicious recipient who obtains a copy of a container but is not authorized for a particular document, and an attacker with temporary access to an endpoint or imported data.

| Adversary | Can do | Cannot do |
|---|---|---|
| External attacker with access to stored or transferred containers | Observe, copy, modify, replace, replay or delete containers | Read the contents or produce an accepted modification without the required secrets |
| Unauthorized or malicious recipient | Obtain a copy of a container and attempt to open it or impersonate a sender | Recover a document they were not authorized for, or sign as another user |
| Attacker modifying metadata | Change recipient identifiers, container structure or other fields | Have those changes accepted without detection |
| Attacker with temporary device access | Copy files, containers and stored key files; submit malicious imported data | Use private keys that remain correctly protected |

### 4.3 Attacker Capabilities

Attackers are assumed to be able to:

- Observe and copy protected containers in transit or at rest.  
- Modify ciphertext, metadata, recipient information, or container structure.  
- Replace a legitimate container with a forged or previously captured one.  
- Replay a previously valid transfer.  
- Delete containers or interfere with their availability.  
- Submit malformed, oversized, or unsupported containers to the recipient parser.  
- Attempt to impersonate a sender or recover a document as an unauthorized recipient.

Attackers are not assumed to be able to:

- Automatically read secrets that remain correctly protected inside an uncompromised trusted endpoint.  
- Break correctly implemented cryptographic primitives by assumption.  
- Bypass all endpoint security after a complete compromise of the trusted sender or recipient; full endpoint compromise is outside the security guarantees of this architecture.  
- Force the Vault to trust unverified data; the design requires incoming containers to remain untrusted until all required checks succeed.

## 5. Trust Assumptions

- The Sender and Recipient Vault Applications behave correctly inside their trusted endpoint environments.  
- The cryptographic library correctly implements the primitives that will later be selected.  
- Private keys, passwords, and equivalent secrets remain protected inside trusted endpoint environments.  
- Public keys used for sender or recipient decisions are authentic and correctly associated with their owners.  
- The operating system and cryptographic library provide suitable secure randomness when required.  
- Users protect their passwords and do not intentionally disclose private key material.  
- The network and local/remote storage environment are untrusted and may be observed, modified, replaced, replayed, delayed, or deleted by an attacker at any time.  
- Every field entering the Recipient Vault Application from the untrusted environment is potentially malicious until validated, authenticated, and authorized.

## 6. Attack Surface Review

| Entry Point | What Could Go Wrong? | Security Property at Risk |
| :---: | ----- | ----- |
| File input | A malicious or unexpected source document could exploit file-handling logic before protection is applied. | Input handling, application availability, and correct protection of the document. |
| Metadata parsing | Recipient identifiers or other metadata may be malformed, modified, oversized, or inconsistent. | Integrity, authorization, and application availability. |
| Encrypted container parser | A malformed or unexpected-version container may trigger unsafe parsing or crashes. | Availability, safe failure, and potentially confidentiality if errors leak sensitive data. |
| Key import/export and Key Store interfaces | Incorrect, malicious, or exposed key material could lead to impersonation or unauthorized recovery. | Private-key confidentiality, sender authenticity, and recipient authorization. |
| Password entry | Passwords may be guessed, exposed, logged, or mishandled. | Protection of private keys and local authorization. |
| Public keys / recipient selection | A substituted or incorrect public key could cause protection for the wrong recipient. | Recipient authorization and confidentiality. |
| Sharing / transfer workflow | An attacker may observe, copy, modify, replace, replay, delay, or delete a container. | Confidentiality, integrity, authenticity, freshness, and availability. |
| Signature verification | A forged or altered container could be accepted if origin verification is skipped or incorrectly handled. | Sender authenticity and integrity. |
| Error and logging behavior | Detailed failures may reveal security-relevant information or secret material. | Confidentiality and resistance to information leakage. |
| CLI arguments / external parameters | Unexpected arguments, paths, or options could alter application behavior or resource use. | Integrity, availability, and safe input handling. |

## 7. Asset → Threat → Attack Scenario → Security Requirement → Design Constraint

| Asset | Threat | Attack Scenario | Security Requirement | Design Constraint |
| :---: | :---: | ----- | ----- | ----- |
| File contents | Disclosure | Mallory copies the container in transit or storage and attempts to read the document. | Only authorized recipients shall be able to recover the file contents. | The document must be protected before leaving the trusted sender environment and remain protected while in the untrusted environment. |
| Encrypted File Container (ciphertext) | Tampering | Mallory modifies the encrypted document portion before Bob retrieves it. | Unauthorized modification of protected file contents must be detected before recovery. | The sender-side protection must allow the recipient application to verify integrity before accepting or recovering the document. |
| Recipient data / metadata | Tampering | Mallory changes recipient identifiers or other security-relevant metadata to alter authorization decisions. | Unauthorized modification of security-relevant metadata must be detected. | Security-relevant metadata must be cryptographically bound to the protected container so it cannot be changed independently. |
| Protected container as a whole | Replay | Mallory captures a valid container and resends or restores it later. | The system must be able to identify and reject transfers replayed outside their intended context. | The design must include freshness or uniqueness information that allows the recipient to distinguish legitimate transfers from inappropriate replays. |
| Sender identity / origin | Spoofing | Mallory crafts or alters a container so that it appears to have been created by Alice. | The recipient shall be able to verify the origin of the secure container. | The container must carry authenticity information that the recipient verifies before trusting the recovered document. |
| Private keys / secrets | Disclosure / Elevation of Privilege | An attacker obtains endpoint key material and uses it to decrypt documents or impersonate a legitimate user. | Private keys and secrets must be generated, used, stored, and protected appropriately. | Private key material must not leave the trusted endpoint unprotected; endpoint compromise invalidates the corresponding guarantees. |
| Package availability | Denial of Service | Mallory deletes a container or floods the transfer/storage path so Bob cannot retrieve it. | Loss or corruption must be handled safely without exposing sensitive information or producing an inconsistent state. | The recipient application must fail closed and report absence/corruption rather than assuming success. |
| Recovered file / authorization state | Elevation of Privilege | A user not authorized by Alice obtains the container and attempts to recover the document. | Only recipients explicitly authorized by the sender shall be able to recover the file. | Recovery must be tied to cryptographically proven recipient authorization. |
| Container parser | Tampering / Denial of Service | Mallory submits a malformed, oversized, or unsupported container to trigger unsafe parsing or a crash. | Invalid containers must be rejected safely without crashing or leaking security-relevant information. | Structural parsing and validation must occur before the application trusts container fields or proceeds with sensitive recovery operations. |

## 8. Unresolved Security Questions

The following questions are intentionally left for the cryptographic design stage. They do not change the architectural requirements above, but their eventual answers must satisfy those requirements.

- How will security-relevant recipient metadata be bound to the protected document so tampering is detectable?  
- What mechanism will provide freshness or uniqueness so inappropriate replay can be detected?  
- How will a file-protection key be made available to one or more authorized recipients while excluding unauthorized recipients?  
- What exact container fields will be covered by sender-authenticity protection, and how will the recipient establish trust in the corresponding public key?  
- How will private keys be generated, stored, protected by passwords or platform facilities, backed up if necessary, and revoked?  
- When and how will authentic public keys be exchanged or registered?  
- What resource limits should be enforced for malformed or oversized containers to reduce denial-of-service impact?
