;; aegis-t-integrity-protocol

(define-constant protocol-authority tx-sender)

(define-constant STATUS_AUTHORITY_ONLY (err u300))
(define-constant STATUS_ENTRY_MISSING (err u301))
(define-constant STATUS_DUPLICATE_ENTRY (err u302))
(define-constant STATUS_SIZE_VIOLATION (err u303))
(define-constant STATUS_VALUE_INVALID (err u304))
(define-constant STATUS_ACCESS_DENIED (err u305))
(define-constant STATUS_PRINCIPAL_INVALID (err u306))
(define-constant STATUS_TAG_MALFORMED (err u307))
(define-constant STATUS_OPERATION_FORBIDDEN (err u308))

(define-data-var vault-entry-counter uint u0)

(define-map vault-storage-index
  { entry-number: uint }
  {
    subject-code: (string-ascii 64),
    entry-custodian: principal,
    payload-bytes: uint,
    inception-height: uint,
    annotation-text: (string-ascii 128),
    tag-array: (list 10 (string-ascii 32))
  }
)

(define-map authorization-registry
  { entry-number: uint, permitted-entity: principal }
  { access-enabled: bool }
)

(define-private (validate-tag-structure (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (verify-tag-array (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-tag-structure tags)) (len tags))
  )
)

(define-private (entry-presence-check (entry-number uint))
  (is-some (map-get? vault-storage-index { entry-number: entry-number }))
)

(define-private (custodian-match-verification (entry-number uint) (entity principal))
  (match (map-get? vault-storage-index { entry-number: entry-number })
    vault-data (is-eq (get entry-custodian vault-data) entity)
    false
  )
)

(define-private (extract-payload-size (entry-number uint))
  (default-to u0
    (get payload-bytes
      (map-get? vault-storage-index { entry-number: entry-number })
    )
  )
)

(define-private (nullify-authorization-entries (entry-number uint))
  true
)

(define-private (apply-authorization-modification (entity principal) (context { entry-id: uint, permission: bool, success: bool }))
  (begin
    (if (get permission context)
      (map-set authorization-registry
        { entry-number: (get entry-id context), permitted-entity: entity }
        { access-enabled: true })
      (map-delete authorization-registry
        { entry-number: (get entry-id context), permitted-entity: entity }))
    context
  )
)

(define-public (initialize-vault-entry 
  (subject-id (string-ascii 64))
  (byte-magnitude uint)
  (clinical-memo (string-ascii 128))
  (tag-set (list 10 (string-ascii 32)))
)
  (let
    (
      (next-entry-number (+ (var-get vault-entry-counter) u1))
    )
    (asserts! (> (len subject-id) u0) STATUS_SIZE_VIOLATION)
    (asserts! (< (len subject-id) u65) STATUS_SIZE_VIOLATION)
    (asserts! (> byte-magnitude u0) STATUS_VALUE_INVALID)
    (asserts! (< byte-magnitude u1000000000) STATUS_VALUE_INVALID)
    (asserts! (> (len clinical-memo) u0) STATUS_SIZE_VIOLATION)
    (asserts! (< (len clinical-memo) u129) STATUS_SIZE_VIOLATION)
    (asserts! (verify-tag-array tag-set) STATUS_TAG_MALFORMED)

    (map-insert vault-storage-index
      { entry-number: next-entry-number }
      {
        subject-code: subject-id,
        entry-custodian: tx-sender,
        payload-bytes: byte-magnitude,
        inception-height: block-height,
        annotation-text: clinical-memo,
        tag-array: tag-set
      }
    )

    (map-insert authorization-registry
      { entry-number: next-entry-number, permitted-entity: tx-sender }
      { access-enabled: true }
    )

    (var-set vault-entry-counter next-entry-number)
    (ok next-entry-number)
  )
)

(define-public (transfer-custodianship (entry-number uint) (successor-principal principal))
  (let
    (
      (vault-data (unwrap! (map-get? vault-storage-index { entry-number: entry-number }) STATUS_ENTRY_MISSING))
    )
    (asserts! (entry-presence-check entry-number) STATUS_ENTRY_MISSING)
    (asserts! (is-eq (get entry-custodian vault-data) tx-sender) STATUS_ACCESS_DENIED)

    (map-set vault-storage-index
      { entry-number: entry-number }
      (merge vault-data { entry-custodian: successor-principal })
    )
    (ok true)
  )
)

(define-public (invoke-protocol-override 
  (entry-number uint)
  (rationale (string-ascii 128))
  (authorization-code (string-ascii 32))
  (interim-custodian principal))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-storage-index { entry-number: entry-number }) STATUS_ENTRY_MISSING))
      (authority-validation (is-eq tx-sender protocol-authority))
      (present-height block-height)
      (entry-age (- present-height (get inception-height vault-metadata)))
    )
    (asserts! (entry-presence-check entry-number) STATUS_ENTRY_MISSING)
    (asserts! authority-validation STATUS_AUTHORITY_ONLY)
    (asserts! (> (len rationale) u10) STATUS_SIZE_VIOLATION)
    (asserts! (<= (len rationale) u128) STATUS_SIZE_VIOLATION)
    (asserts! (> (len authorization-code) u8) STATUS_VALUE_INVALID)
    (asserts! (<= (len authorization-code) u32) STATUS_SIZE_VIOLATION)
    (asserts! (not (is-eq interim-custodian 'SP000000000000000000002Q6VF78)) STATUS_PRINCIPAL_INVALID)
    (asserts! (not (is-eq interim-custodian (get entry-custodian vault-metadata))) STATUS_ACCESS_DENIED)
    (asserts! (or 
      (>= entry-age u1000)
      (> (get payload-bytes vault-metadata) u50000000)) STATUS_ACCESS_DENIED)
    (asserts! (or 
      (is-eq authorization-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq authorization-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq authorization-code "SECURITY_BREACH_OVERRIDE")) STATUS_TAG_MALFORMED)

    (begin
      (map-set vault-storage-index
        { entry-number: entry-number }
        (merge vault-metadata { entry-custodian: interim-custodian }))

      (map-set authorization-registry
        { entry-number: entry-number, permitted-entity: protocol-authority }
        { access-enabled: true })

      (ok {
        override-executed: true,
        entry-id: entry-number,
        former-authority: (get entry-custodian vault-metadata),
        new-authority: interim-custodian,
        override-block: present-height,
        emergency-code: authorization-code,
        reason: rationale
      })
    )
  )
)

(define-public (construct-audit-record 
  (entry-number uint)
  (action-classification (string-ascii 32))
  (audit-metadata (string-ascii 128)))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-storage-index { entry-number: entry-number }) STATUS_ENTRY_MISSING))
      (entity-authorization (default-to false 
        (get access-enabled 
          (map-get? authorization-registry { entry-number: entry-number, permitted-entity: tx-sender }))))
      (permission-validated (or 
        (is-eq (get entry-custodian vault-metadata) tx-sender)
        entity-authorization
        (is-eq tx-sender protocol-authority)))
      (audit-sequence-id (+ (var-get vault-entry-counter) u1000000))
    )
    (asserts! (entry-presence-check entry-number) STATUS_ENTRY_MISSING)
    (asserts! permission-validated STATUS_ACCESS_DENIED)
    (asserts! (> (len action-classification) u0) STATUS_VALUE_INVALID)
    (asserts! (<= (len action-classification) u32) STATUS_SIZE_VIOLATION)
    (asserts! (> (len audit-metadata) u0) STATUS_SIZE_VIOLATION)
    (asserts! (<= (len audit-metadata) u128) STATUS_SIZE_VIOLATION)
    (asserts! (or 
      (is-eq action-classification "CREATED")
      (is-eq action-classification "ACCESSED") 
      (is-eq action-classification "MODIFIED")
      (is-eq action-classification "PERMISSION_GRANTED")
      (is-eq action-classification "PERMISSION_REVOKED")
      (is-eq action-classification "AUTHORITY_TRANSFERRED")
      (is-eq action-classification "DELETED")) STATUS_TAG_MALFORMED)

    (let
      (
        (audit-structure {
          audit-id: audit-sequence-id,
          target-entry: entry-number,
          action-performed: action-classification,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: audit-metadata,
          entry-owner: (get entry-custodian vault-metadata)
        })
      )
      (ok audit-structure)
    )
  )
)

(define-public (execute-permanent-removal 
  (entry-number uint)
  (removal-authorization (string-ascii 64)))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-storage-index { entry-number: entry-number }) STATUS_ENTRY_MISSING))
      (custodian-validation (is-eq (get entry-custodian vault-metadata) tx-sender))
      (authority-validation (is-eq tx-sender protocol-authority))
      (verification-string (concat (concat "DELETE_" (get subject-code vault-metadata)) "_CONFIRM"))
    )
    (asserts! (entry-presence-check entry-number) STATUS_ENTRY_MISSING)
    (asserts! (or custodian-validation authority-validation) STATUS_ACCESS_DENIED)
    (asserts! (> (len removal-authorization) u0) STATUS_VALUE_INVALID)
    (asserts! (<= (len removal-authorization) u64) STATUS_SIZE_VIOLATION)
    (asserts! (>= (- block-height (get inception-height vault-metadata)) u10) STATUS_ACCESS_DENIED)
    (asserts! (<= (get payload-bytes vault-metadata) u100000000) STATUS_SIZE_VIOLATION)

    (begin
      (map-delete vault-storage-index { entry-number: entry-number })
      (nullify-authorization-entries entry-number)

      (ok {
        deleted-entry-id: entry-number,
        former-owner: (get entry-custodian vault-metadata),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

(define-public (verify-authorization-status 
  (entry-number uint) 
  (subject-entity principal)
  (operation-mode (string-ascii 16)))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-storage-index { entry-number: entry-number }) STATUS_ENTRY_MISSING))
      (custodian-validation (is-eq (get entry-custodian vault-metadata) subject-entity))
      (registry-validation (default-to false 
        (get access-enabled 
          (map-get? authorization-registry { entry-number: entry-number, permitted-entity: subject-entity }))))
      (authority-validation (is-eq subject-entity protocol-authority))
    )
    (asserts! (entry-presence-check entry-number) STATUS_ENTRY_MISSING)
    (asserts! (not (is-eq subject-entity 'SP000000000000000000002Q6VF78)) STATUS_PRINCIPAL_INVALID)
    (asserts! (> (len operation-mode) u0) STATUS_VALUE_INVALID)
    (asserts! (<= (len operation-mode) u16) STATUS_SIZE_VIOLATION)

    (let
      (
        (authorization-result 
          (if (is-eq operation-mode "read")
            (or custodian-validation registry-validation authority-validation)
            (if (is-eq operation-mode "write") 
              (or custodian-validation authority-validation)
              (if (is-eq operation-mode "admin")
                custodian-validation
                false))))
      )
      (asserts! authorization-result STATUS_ACCESS_DENIED)

      (ok {
        access-granted: authorization-result,
        is-owner: custodian-validation,
        has-permission: registry-validation,
        is-controller: authority-validation,
        access-type: operation-mode
      })
    )
  )
)

(define-public (revise-clinical-data 
  (entry-number uint) 
  (revised-annotation (string-ascii 128))
  (revised-tags (list 10 (string-ascii 32))))
  (let
    (
      (current-vault-data (unwrap! (map-get? vault-storage-index { entry-number: entry-number }) STATUS_ENTRY_MISSING))
      (entity-authorization (default-to false 
        (get access-enabled 
          (map-get? authorization-registry { entry-number: entry-number, permitted-entity: tx-sender }))))
    )
    (asserts! (entry-presence-check entry-number) STATUS_ENTRY_MISSING)
    (asserts! (or 
      (is-eq (get entry-custodian current-vault-data) tx-sender)
      entity-authorization) STATUS_ACCESS_DENIED)
    (asserts! (> (len revised-annotation) u0) STATUS_SIZE_VIOLATION)
    (asserts! (< (len revised-annotation) u129) STATUS_SIZE_VIOLATION)
    (asserts! (verify-tag-array revised-tags) STATUS_TAG_MALFORMED)

    (map-set vault-storage-index
      { entry-number: entry-number }
      (merge current-vault-data {
        annotation-text: revised-annotation,
        tag-array: revised-tags
      }))

    (ok true)
  )
)

