;; Legal Document Notarization Contract
;; Provides tamper-proof document authentication and timestamp verification

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-signature (err u104))
(define-constant err-document-revoked (err u105))
(define-constant err-invalid-hash (err u106))
(define-constant err-signature-exists (err u107))

;; Data Variables
(define-data-var notary-counter uint u0)
(define-data-var authorized-notaries-count uint u0)

;; Data Maps
(define-map notarized-documents
  { document-hash: (buff 32) }
  {
    notary: principal,
    timestamp: uint,
    block-height: uint,
    status: (string-ascii 20),
    document-type: (string-ascii 50),
    signature-count: uint,
    metadata: (string-utf8 256)
  }
)

(define-map document-signatures
  { document-hash: (buff 32), signer: principal }
  {
    signature-data: (buff 65),
    signed-at: uint,
    verified: bool
  }
)

(define-map authorized-notaries
  { notary: principal }
  {
    authorized: bool,
    notarizations: uint,
    authorized-at: uint
  }
)

(define-map notary-reputation
  { notary: principal }
  {
    total-notarizations: uint,
    total-signatures: uint,
    revocations: uint
  }
)

(define-map document-verification-log
  { document-hash: (buff 32), verifier: principal }
  {
    verified-at: uint,
    verification-count: uint
  }
)

;; Read-only functions
(define-read-only (get-document-info (document-hash (buff 32)))
  (ok (map-get? notarized-documents { document-hash: document-hash }))
)

(define-read-only (get-signature-info (document-hash (buff 32)) (signer principal))
  (ok (map-get? document-signatures { document-hash: document-hash, signer: signer }))
)

(define-read-only (is-authorized-notary (notary principal))
  (match (map-get? authorized-notaries { notary: notary })
    entry (ok (get authorized entry))
    (ok false)
  )
)

(define-read-only (get-notary-reputation (notary principal))
  (ok (map-get? notary-reputation { notary: notary }))
)

(define-read-only (get-verification-log (document-hash (buff 32)) (verifier principal))
  (ok (map-get? document-verification-log { document-hash: document-hash, verifier: verifier }))
)

(define-read-only (is-document-valid (document-hash (buff 32)))
  (match (map-get? notarized-documents { document-hash: document-hash })
    entry (ok (is-eq (get status entry) "active"))
    (ok false)
  )
)

(define-read-only (get-document-timestamp (document-hash (buff 32)))
  (match (map-get? notarized-documents { document-hash: document-hash })
    entry (ok (get timestamp entry))
    err-not-found
  )
)

(define-read-only (get-notary-counter)
  (ok (var-get notary-counter))
)

;; Authorization functions
(define-public (authorize-notary (notary principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set authorized-notaries
      { notary: notary }
      {
        authorized: true,
        notarizations: u0,
        authorized-at: block-height
      }
    )
    (var-set authorized-notaries-count (+ (var-get authorized-notaries-count) u1))
    (ok true)
  )
)

(define-public (revoke-notary-authorization (notary principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (match (map-get? authorized-notaries { notary: notary })
      entry
        (begin
          (map-set authorized-notaries
            { notary: notary }
            (merge entry { authorized: false })
          )
          (ok true)
        )
      err-not-found
    )
  )
)

;; Core notarization functions
(define-public (notarize-document 
  (document-hash (buff 32))
  (document-type (string-ascii 50))
  (metadata (string-utf8 256))
)
  (let
    (
      (is-authorized (unwrap! (is-authorized-notary tx-sender) err-unauthorized))
    )
    (asserts! is-authorized err-unauthorized)
    (asserts! (is-none (map-get? notarized-documents { document-hash: document-hash })) err-already-exists)
    (asserts! (> (len document-hash) u0) err-invalid-hash)
    
    (map-set notarized-documents
      { document-hash: document-hash }
      {
        notary: tx-sender,
        timestamp: block-height,
        block-height: block-height,
        status: "active",
        document-type: document-type,
        signature-count: u0,
        metadata: metadata
      }
    )
    
    ;; Update notary stats
    (match (map-get? authorized-notaries { notary: tx-sender })
      entry
        (map-set authorized-notaries
          { notary: tx-sender }
          (merge entry { notarizations: (+ (get notarizations entry) u1) })
        )
      false
    )
    
    ;; Update reputation
    (match (map-get? notary-reputation { notary: tx-sender })
      rep
        (map-set notary-reputation
          { notary: tx-sender }
          (merge rep { total-notarizations: (+ (get total-notarizations rep) u1) })
        )
      (map-set notary-reputation
        { notary: tx-sender }
        { total-notarizations: u1, total-signatures: u0, revocations: u0 }
      )
    )
    
    (var-set notary-counter (+ (var-get notary-counter) u1))
    (ok true)
  )
)

(define-public (add-signature
  (document-hash (buff 32))
  (signature-data (buff 65))
)
  (let
    (
      (document (unwrap! (map-get? notarized-documents { document-hash: document-hash }) err-not-found))
    )
    (asserts! (is-eq (get status document) "active") err-document-revoked)
    (asserts! (is-none (map-get? document-signatures { document-hash: document-hash, signer: tx-sender })) err-signature-exists)
    
    (map-set document-signatures
      { document-hash: document-hash, signer: tx-sender }
      {
        signature-data: signature-data,
        signed-at: block-height,
        verified: true
      }
    )
    
    (map-set notarized-documents
      { document-hash: document-hash }
      (merge document { signature-count: (+ (get signature-count document) u1) })
    )
    
    ;; Update notary reputation
    (match (map-get? notary-reputation { notary: (get notary document) })
      rep
        (map-set notary-reputation
          { notary: (get notary document) }
          (merge rep { total-signatures: (+ (get total-signatures rep) u1) })
        )
      false
    )
    
    (ok true)
  )
)

(define-public (verify-document (document-hash (buff 32)))
  (let
    (
      (document (unwrap! (map-get? notarized-documents { document-hash: document-hash }) err-not-found))
      (current-log (map-get? document-verification-log { document-hash: document-hash, verifier: tx-sender }))
    )
    (asserts! (is-eq (get status document) "active") err-document-revoked)
    
    (match current-log
      log
        (map-set document-verification-log
          { document-hash: document-hash, verifier: tx-sender }
          {
            verified-at: block-height,
            verification-count: (+ (get verification-count log) u1)
          }
        )
      (map-set document-verification-log
        { document-hash: document-hash, verifier: tx-sender }
        {
          verified-at: block-height,
          verification-count: u1
        }
      )
    )
    
    (ok {
      valid: true,
      notary: (get notary document),
      timestamp: (get timestamp document),
      signature-count: (get signature-count document)
    })
  )
)

(define-public (revoke-document (document-hash (buff 32)))
  (let
    (
      (document (unwrap! (map-get? notarized-documents { document-hash: document-hash }) err-not-found))
    )
    (asserts! (or (is-eq tx-sender (get notary document)) (is-eq tx-sender contract-owner)) err-unauthorized)
    (asserts! (is-eq (get status document) "active") err-document-revoked)
    
    (map-set notarized-documents
      { document-hash: document-hash }
      (merge document { status: "revoked" })
    )
    
    ;; Update reputation
    (match (map-get? notary-reputation { notary: (get notary document) })
      rep
        (map-set notary-reputation
          { notary: (get notary document) }
          (merge rep { revocations: (+ (get revocations rep) u1) })
        )
      false
    )
    
    (ok true)
  )
)

;; Initialize contract
(begin
  (map-set authorized-notaries
    { notary: contract-owner }
    {
      authorized: true,
      notarizations: u0,
      authorized-at: block-height
    }
  )
  (var-set authorized-notaries-count u1)
)


;; title: document-notary
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

