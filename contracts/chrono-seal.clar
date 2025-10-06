;; Title: ChronoSeal
;;
;; Summary:
;; A trustless timestamping infrastructure that leverages Bitcoin's immutability
;; through Stacks to create verifiable proofs of document existence. Users can
;; notarize sensitive information by storing cryptographic hashes on-chain while
;; keeping actual content private, enabling dispute resolution, IP claims, and
;; compliance audits with mathematical certainty.
;;
;; Description:
;; ChronoSeal establishes a decentralized notarization layer where any digital
;; asset can be timestamped without exposing its contents. By anchoring SHA-256
;; hashes to Bitcoin's proof-of-work consensus through Stacks' settlement layer,
;; the protocol creates tamper-evident records that can withstand legal scrutiny.
;; Each attestation links an originator to a recipient with cryptographic proof,
;; establishing an immutable chain of custody. Applications span from protecting
;; trade secrets and establishing prior art in patent disputes to creating
;; verifiable audit trails for regulatory compliance. The zero-knowledge design
;; ensures that verification requires no access to underlying data, preserving
;; confidentiality while enabling independent authentication.
;;

;; CONSTANTS

(define-constant CONTRACT_OWNER tx-sender)
(define-constant NULL_ADDRESS 'SP000000000000000000002Q6VF78)

;; Error Codes
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_INVALID_MESSAGE (err u101))
(define-constant ERR_MESSAGE_NOT_FOUND (err u102))
(define-constant ERR_INVALID_HASH (err u103))
(define-constant ERR_INVALID_RECIPIENT (err u104))
(define-constant ERR_INVALID_VERSION (err u105))
(define-constant ERR_SELF_ATTESTATION (err u106))

;; STATE VARIABLES

(define-data-var total-attestations uint u0)
(define-data-var protocol-version uint u1)

;; DATA STRUCTURES

;; Core attestation ledger storing cryptographic proofs with metadata
(define-map attestations
  { attestation-id: uint }
  {
    originator: principal,
    recipient: principal,
    content-hash: (buff 32),
    timestamp: uint,
    block-height: uint,
    verification-status: bool
  }
)

;; User activity ledger tracking attestation counts per principal
(define-map user-attestation-count
  { user: principal }
  { count: uint }
)

;; Hash index enabling reverse lookups and audit history
(define-map hash-verification-registry
  { content-hash: (buff 32) }
  { 
    attestation-id: uint,
    verification-attempts: uint
  }
)

;; PRIVATE HELPER FUNCTIONS

(define-private (is-valid-hash (hash (buff 32)))
  (> (len hash) u0)
)

(define-private (is-valid-principal (user principal))
  (not (is-eq user NULL_ADDRESS))
)

(define-private (increment-attestation-count (user principal))
  (let 
    (
      (current-count (default-to u0 
        (get count (map-get? user-attestation-count { user: user }))
      ))
    )
    (map-set user-attestation-count 
      { user: user }
      { count: (+ current-count u1) }
    )
  )
)

;; PUBLIC WRITE FUNCTIONS

;; Creates an immutable attestation record anchored to Bitcoin's blockchain
;; 
;; @desc: Generates a unique attestation by storing a cryptographic hash with
;;        originator, recipient, and block metadata. The hash anchors to Bitcoin
;;        through Stacks, providing unforgeable proof of existence at a specific
;;        time without exposing the underlying content.
;;
;; @param recipient: Principal who receives the attestation
;; @param content-hash: 32-byte SHA-256 hash of the content being attested
;; 
;; @returns: (response uint uint) - Attestation ID on success, error code on failure
;;
;; Security: Prevents self-attestation, validates hash integrity and recipient validity
(define-public (create-attestation 
  (recipient principal) 
  (content-hash (buff 32))
)
  (let 
    (
      (attestation-id (+ (var-get total-attestations) u1))
      (current-block stacks-block-height)
    )
    ;; Validate inputs
    (asserts! (is-valid-principal recipient) ERR_INVALID_RECIPIENT)
    (asserts! (is-valid-hash content-hash) ERR_INVALID_HASH)
    (asserts! (not (is-eq tx-sender recipient)) ERR_SELF_ATTESTATION)
    
    ;; Record attestation
    (map-set attestations
      { attestation-id: attestation-id }
      {
        originator: tx-sender,
        recipient: recipient,
        content-hash: content-hash,
        timestamp: current-block,
        block-height: current-block,
        verification-status: false
      }
    )
    
    ;; Index hash for reverse lookups
    (map-set hash-verification-registry
      { content-hash: content-hash }
      {
        attestation-id: attestation-id,
        verification-attempts: u1
      }
    )
    
    ;; Update global state
    (var-set total-attestations attestation-id)
    (increment-attestation-count tx-sender)
    
    (ok attestation-id)
  )
)

;; Verifies content authenticity through zero-knowledge hash comparison
;;
;; @desc: Validates that a provided hash matches the on-chain attestation record,
;;        confirming content integrity without requiring access to the original
;;        data. Updates verification status and maintains an audit trail.
;;
;; @param attestation-id: Unique identifier of the attestation to verify
;; @param provided-hash: Hash to compare against stored record
;;
;; @returns: (response bool uint) - true on match, false on mismatch, error on failure
;;
;; Security: Validates attestation existence and hash format before comparison
(define-public (verify-attestation 
  (attestation-id uint) 
  (provided-hash (buff 32))
)
  (let 
    (
      (attestation-record (unwrap! 
        (map-get? attestations { attestation-id: attestation-id }) 
        ERR_MESSAGE_NOT_FOUND
      ))
      (stored-hash (get content-hash attestation-record))
    )
    ;; Validate inputs
    (asserts! (is-valid-hash provided-hash) ERR_INVALID_HASH)
    (asserts! (> attestation-id u0) ERR_INVALID_MESSAGE)
    
    (if (is-eq stored-hash provided-hash)
      (begin
        ;; Mark attestation as verified
        (map-set attestations
          { attestation-id: attestation-id }
          (merge attestation-record { verification-status: true })
        )
        
        ;; Increment verification counter
        (let 
          (
            (registry-entry (default-to 
              { attestation-id: u0, verification-attempts: u0 } 
              (map-get? hash-verification-registry { content-hash: provided-hash })
            ))
          )
          (map-set hash-verification-registry
            { content-hash: provided-hash }
            {
              attestation-id: attestation-id,
              verification-attempts: (+ (get verification-attempts registry-entry) u1)
            }
          )
        )
        (ok true)
      )
      (ok false)
    )
  )
)

;; READ-ONLY QUERY FUNCTIONS

;; Retrieves complete attestation record
;;
;; @param attestation-id: Target attestation identifier
;; @returns: Full attestation data or none if not found
(define-read-only (get-attestation-info (attestation-id uint))
  (begin
    (asserts! (> attestation-id u0) ERR_INVALID_MESSAGE)
    (ok (map-get? attestations { attestation-id: attestation-id }))
  )
)

;; Returns total attestations created by a user
;;
;; @param user: Principal to query
;; @returns: Number of attestations originated by the user
(define-read-only (get-user-attestation-count (user principal))
  (begin
    (asserts! (is-valid-principal user) ERR_INVALID_RECIPIENT)
    (ok (default-to u0 
      (get count (map-get? user-attestation-count { user: user }))
    ))
  )
)

;; Returns global attestation counter
;;
;; @returns: Total attestations created across all users
(define-read-only (get-total-attestations)
  (ok (var-get total-attestations))
)

;; Returns current protocol version
;;
;; @returns: Protocol version number
(define-read-only (get-protocol-version)
  (ok (var-get protocol-version))
)

;; Checks if a hash has been attested on-chain
;;
;; @param hash: 32-byte SHA-256 digest to check
;; @returns: true if hash exists in registry, false otherwise
(define-read-only (hash-exists (hash (buff 32)))
  (begin
    (asserts! (is-valid-hash hash) ERR_INVALID_HASH)
    (ok (is-some (map-get? hash-verification-registry { content-hash: hash })))
  )
)

;; Retrieves verification attempt count for a hash
;;
;; @param hash: Content hash to query
;; @returns: Total number of times hash has been verified
(define-read-only (get-verification-attempts (hash (buff 32)))
  (begin
    (asserts! (is-valid-hash hash) ERR_INVALID_HASH)
    (ok (default-to u0 
      (get verification-attempts 
        (map-get? hash-verification-registry { content-hash: hash })
      )
    ))
  )
)

;; ADMINISTRATIVE FUNCTIONS

;; Updates protocol version (owner-only)
;;
;; @param new-version: New semantic version number
;; @returns: Success status or authorization error
;;
;; Security: Restricted to contract owner, requires version increment
(define-public (update-protocol-version (new-version uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (> new-version (var-get protocol-version)) ERR_INVALID_VERSION)
    (var-set protocol-version new-version)
    (ok true)
  )
)