(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-ALREADY-REGISTERED (err u101))
(define-constant ERR-NOT-FOUND (err u102))
(define-constant ERR-INVALID-ROLE (err u103))
(define-constant ERR-ROLE-EXPIRED (err u104))
(define-constant ERR-SYSTEM-PAUSED (err u105))
(define-constant ERR-FUNCTION-PAUSED (err u106))
(define-constant ERR-DELEGATION-EXISTS (err u107))
(define-constant ERR-NO-DELEGATION (err u108))
(define-constant ERR-CANNOT-DELEGATE-NONE (err u109))
(define-constant ERR-REQUEST-EXISTS (err u110))
(define-constant ERR-NO-REQUEST (err u111))

(define-constant EVENT-ROLE-GRANTED u1)
(define-constant EVENT-ROLE-REVOKED u2)
(define-constant EVENT-PERMISSION-SET u3)
(define-constant EVENT-SYSTEM-PAUSED u4)
(define-constant EVENT-SYSTEM-UNPAUSED u5)
(define-constant EVENT-FUNCTION-PAUSED u6)
(define-constant EVENT-FUNCTION-UNPAUSED u7)
(define-constant EVENT-DELEGATION-CREATED u8)
(define-constant EVENT-DELEGATION-REVOKED u9)
(define-constant EVENT-ROLE-REQUESTED u10)
(define-constant EVENT-ROLE-REQUEST-DENIED u11)

(define-constant ROLE-NONE u0)
(define-constant ROLE-ADMIN u1)
(define-constant ROLE-MODERATOR u2)
(define-constant ROLE-USER u3)

(define-data-var contract-owner principal tx-sender)
(define-data-var system-paused bool false)
(define-data-var audit-counter uint u0)

(define-map function-paused
    { function-name: (string-ascii 64) }
    { paused: bool }
)

(define-map user-roles 
    { user: principal } 
    { role: uint, expires-at: uint }
)

(define-map role-permissions
    { role: uint, function-name: (string-ascii 64) }
    { allowed: bool }
)

(define-map audit-log
    { audit-id: uint }
    { 
        event-type: uint,
        actor: principal,
        target: (optional principal),
        function-name: (optional (string-ascii 64)),
        role: (optional uint),
        block-height: uint,
        success: bool
    }
)

(define-map role-delegations
    { delegator: principal, delegate: principal }
    { expires-at: uint }
)

(define-map role-requests
    { user: principal }
    { role: uint, reason: (optional (string-ascii 128)), requested-at: uint }
)

(define-public (initialize-permissions)
    (begin
        (try! (is-contract-owner))
        
        ;; Admin permissions
        (map-set role-permissions 
            { role: ROLE-ADMIN, function-name: "grant-role" }
            { allowed: true })
        (map-set role-permissions 
            { role: ROLE-ADMIN, function-name: "revoke-role" }
            { allowed: true })
        (map-set role-permissions 
            { role: ROLE-ADMIN, function-name: "set-permission" }
            { allowed: true })
            
        ;; Moderator permissions
        (map-set role-permissions 
            { role: ROLE-MODERATOR, function-name: "moderate-content" }
            { allowed: true })
        (map-set role-permissions 
            { role: ROLE-MODERATOR, function-name: "flag-content" }
            { allowed: true })
            
        ;; User permissions
        (map-set role-permissions 
            { role: ROLE-USER, function-name: "create-content" }
            { allowed: true })
        (map-set role-permissions 
            { role: ROLE-USER, function-name: "update-profile" }
            { allowed: true })
            
        (ok true)
    )
)

(define-public (emergency-pause)
    (begin
        (try! (is-contract-owner))
        (var-set system-paused true)
        (unwrap-panic (log-audit-event EVENT-SYSTEM-PAUSED none none none true))
        (ok true)
    )
)

(define-public (emergency-unpause)
    (begin
        (try! (is-contract-owner))
        (var-set system-paused false)
        (unwrap-panic (log-audit-event EVENT-SYSTEM-UNPAUSED none none none true))
        (ok true)
    )
)

(define-public (pause-function (function-name (string-ascii 64)))
    (begin
        (try! (is-contract-owner))
        (map-set function-paused
            { function-name: function-name }
            { paused: true }
        )
        (unwrap-panic (log-audit-event EVENT-FUNCTION-PAUSED none (some function-name) none true))
        (ok true)
    )
)

(define-public (unpause-function (function-name (string-ascii 64)))
    (begin
        (try! (is-contract-owner))
        (map-set function-paused
            { function-name: function-name }
            { paused: false }
        )
        (unwrap-panic (log-audit-event EVENT-FUNCTION-UNPAUSED none (some function-name) none true))
        (ok true)
    )
)

(define-public (grant-role (user principal) (new-role uint))
    (begin
        (try! (check-permission tx-sender "grant-role"))
        (asserts! (is-valid-role new-role) ERR-INVALID-ROLE)
        (map-set user-roles
            { user: user }
            { role: new-role, expires-at: u0 }
        )
        (unwrap-panic (log-audit-event EVENT-ROLE-GRANTED (some user) none (some new-role) true))
        (ok true)
    )
)

(define-public (grant-temporary-role (user principal) (new-role uint) (duration-blocks uint))
    (begin
        (try! (check-permission tx-sender "grant-role"))
        (asserts! (is-valid-role new-role) ERR-INVALID-ROLE)
        (asserts! (> duration-blocks u0) ERR-INVALID-ROLE)
        (map-set user-roles
            { user: user }
            { role: new-role, expires-at: (+ stacks-block-height duration-blocks) }
        )
        (unwrap-panic (log-audit-event EVENT-ROLE-GRANTED (some user) none (some new-role) true))
        (ok true)
    )
)

(define-public (extend-role (user principal) (additional-blocks uint))
    (begin
        (try! (check-permission tx-sender "grant-role"))
        (let (
            (current-role-data (unwrap! (map-get? user-roles { user: user }) ERR-NOT-FOUND))
            (current-expiry (get expires-at current-role-data))
            (new-expiry (if (is-eq current-expiry u0)
                        (+ stacks-block-height additional-blocks)
                        (+ current-expiry additional-blocks)))
        )
        (map-set user-roles
            { user: user }
            { role: (get role current-role-data), expires-at: new-expiry }
        )
        (ok true)
        )
    )
)

(define-public (revoke-role (user principal))
    (begin
        (try! (check-permission tx-sender "revoke-role"))
        (map-set user-roles
            { user: user }
            { role: ROLE-NONE, expires-at: u0 }
        )
        (unwrap-panic (log-audit-event EVENT-ROLE-REVOKED (some user) none (some ROLE-NONE) true))
        (ok true)
    )
)

(define-public (delegate-role (delegate principal) (duration-blocks uint))
    (let (
        (delegator-role (get-user-role tx-sender))
        (current-delegation (map-get? role-delegations { delegator: tx-sender, delegate: delegate }))
    )
    (asserts! (is-role-active tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get role delegator-role) ROLE-NONE)) ERR-CANNOT-DELEGATE-NONE)
    (asserts! (is-none current-delegation) ERR-DELEGATION-EXISTS)
    (asserts! (> duration-blocks u0) ERR-INVALID-ROLE)
    (map-set role-delegations
        { delegator: tx-sender, delegate: delegate }
        { expires-at: (+ stacks-block-height duration-blocks) }
    )
    (unwrap-panic (log-audit-event EVENT-DELEGATION-CREATED (some delegate) none (some (get role delegator-role)) true))
    (ok true)
    )
)

(define-public (revoke-delegation (delegate principal))
    (let (
        (delegation (unwrap! (map-get? role-delegations { delegator: tx-sender, delegate: delegate }) ERR-NO-DELEGATION))
    )
    (map-delete role-delegations { delegator: tx-sender, delegate: delegate })
    (unwrap-panic (log-audit-event EVENT-DELEGATION-REVOKED (some delegate) none none true))
    (ok true)
    )
)

(define-public (request-role (role uint) (reason (optional (string-ascii 128))))
    (let (
        (system-pause-check (var-get system-paused))
        (function-pause-check (is-function-paused "request-role"))
        (existing (map-get? role-requests { user: tx-sender }))
    )
    (asserts! (not system-pause-check) ERR-SYSTEM-PAUSED)
    (asserts! (not function-pause-check) ERR-FUNCTION-PAUSED)
    (asserts! (is-valid-role role) ERR-INVALID-ROLE)
    (asserts! (is-none existing) ERR-REQUEST-EXISTS)
    (map-set role-requests
        { user: tx-sender }
        { role: role, reason: reason, requested-at: stacks-block-height }
    )
    (unwrap-panic (log-audit-event EVENT-ROLE-REQUESTED (some tx-sender) none (some role) true))
    (ok true)
    )
)

(define-public (approve-role-request (user principal))
    (let (
        (req (unwrap! (map-get? role-requests { user: user }) ERR-NO-REQUEST))
        (new-role (get role req))
    )
    (try! (check-permission tx-sender "grant-role"))
    (map-set user-roles
        { user: user }
        { role: new-role, expires-at: u0 }
    )
    (map-delete role-requests { user: user })
    (unwrap-panic (log-audit-event EVENT-ROLE-GRANTED (some user) none (some new-role) true))
    (ok true)
    )
)

(define-public (deny-role-request (user principal))
    (begin
        (try! (check-permission tx-sender "grant-role"))
        (unwrap! (map-get? role-requests { user: user }) ERR-NO-REQUEST)
        (map-delete role-requests { user: user })
        (unwrap-panic (log-audit-event EVENT-ROLE-REQUEST-DENIED (some user) none none true))
        (ok true)
    )
)

(define-read-only (get-role-request (user principal))
    (map-get? role-requests { user: user })
)

(define-public (set-permission (role uint) (function-name (string-ascii 64)) (allowed bool))
    (begin
        (try! (check-permission tx-sender "set-permission"))
        (asserts! (is-valid-role role) ERR-INVALID-ROLE)
        (map-set role-permissions
            { role: role, function-name: function-name }
            { allowed: allowed }
        )
        (unwrap-panic (log-audit-event EVENT-PERMISSION-SET none (some function-name) (some role) true))
        (ok true)
    )
)

(define-public (moderate-content (content-id uint))
    (begin
        (try! (check-permission tx-sender "moderate-content"))
        (ok true)
    )
)

(define-public (flag-content (content-id uint))
    (begin
        (try! (check-permission tx-sender "flag-content"))
        (ok true)
    )
)

(define-public (create-content (content-id uint))
    (begin
        (try! (check-permission tx-sender "create-content"))
        (ok true)
    )
)

(define-public (update-profile (profile-id uint))
    (begin
        (try! (check-permission tx-sender "update-profile"))
        (ok true)
    )
)

(define-read-only (get-user-role (user principal))
    (default-to 
        { role: ROLE-NONE, expires-at: u0 }
        (map-get? user-roles { user: user })
    )
)

(define-read-only (is-role-active (user principal))
    (let (
        (user-role-data (get-user-role user))
        (expiry (get expires-at user-role-data))
    )
    (and 
        (not (is-eq (get role user-role-data) ROLE-NONE))
        (or 
            (is-eq expiry u0)
            (< stacks-block-height expiry)
        )
    ))
)

(define-read-only (get-role-expiry (user principal))
    (let (
        (user-role-data (get-user-role user))
    )
    (ok (get expires-at user-role-data))
    )
)

(define-read-only (is-system-paused)
    (var-get system-paused)
)

(define-read-only (is-function-paused (function-name (string-ascii 64)))
    (let (
        (pause-data (default-to 
            { paused: false }
            (map-get? function-paused { function-name: function-name })
        ))
    )
    (get paused pause-data)
    )
)

(define-private (log-audit-event (event-type uint) (target (optional principal)) (function-name (optional (string-ascii 64))) (role (optional uint)) (success bool))
    (let (
        (audit-id (+ (var-get audit-counter) u1))
    )
    (var-set audit-counter audit-id)
    (map-set audit-log
        { audit-id: audit-id }
        {
            event-type: event-type,
            actor: tx-sender,
            target: target,
            function-name: function-name,
            role: role,
            block-height: stacks-block-height,
            success: success
        }
    )
    (print {
        audit-id: audit-id,
        event-type: event-type,
        actor: tx-sender,
        target: target,
        function-name: function-name,
        role: role,
        block-height: stacks-block-height,
        success: success
    })
    (ok audit-id)
    )
)

(define-read-only (get-audit-event (audit-id uint))
    (map-get? audit-log { audit-id: audit-id })
)

(define-read-only (get-total-audit-events)
    (var-get audit-counter)
)

(define-read-only (get-delegation (delegator principal) (delegate principal))
    (map-get? role-delegations { delegator: delegator, delegate: delegate })
)

(define-read-only (is-delegation-active (delegator principal) (delegate principal))
    (match (map-get? role-delegations { delegator: delegator, delegate: delegate })
        delegation-data (< stacks-block-height (get expires-at delegation-data))
        false
    )
)

(define-read-only (has-delegated-permission (delegate principal) (delegator principal) (function-name (string-ascii 64)))
    (let (
        (delegation (map-get? role-delegations { delegator: delegator, delegate: delegate }))
        (delegator-role (get-user-role delegator))
    )
    (match delegation
        delegation-data 
            (if (and 
                    (< stacks-block-height (get expires-at delegation-data))
                    (is-role-active delegator))
                (has-permission delegator function-name)
                (ok false)
            )
        (ok false)
    )
    )
)

(define-read-only (has-permission (user principal) (function-name (string-ascii 64)))
    (let (
        (user-role (get-user-role user))
        (expiry (get expires-at user-role))
        (permission (default-to 
            { allowed: false }
            (map-get? role-permissions 
                { 
                    role: (get role user-role),
                    function-name: function-name
                }
            )
        ))
        (role-expired (and 
            (not (is-eq expiry u0))
            (>= stacks-block-height expiry)
        ))
    )
    (if role-expired
        (ok false)
        (ok (get allowed permission))
    )
    )
)

(define-private (check-permission (user principal) (function-name (string-ascii 64)))
    (let (
        (has-perm (unwrap! (has-permission user function-name) ERR-NOT-AUTHORIZED))
        (system-pause-check (var-get system-paused))
        (function-pause-check (is-function-paused function-name))
    )
    (asserts! (not system-pause-check) ERR-SYSTEM-PAUSED)
    (asserts! (not function-pause-check) ERR-FUNCTION-PAUSED)
    (if has-perm
        (ok true)
        ERR-NOT-AUTHORIZED
    ))
)

(define-private (check-permission-with-delegation (user principal) (function-name (string-ascii 64)))
    (let (
        (has-perm (unwrap! (has-permission user function-name) ERR-NOT-AUTHORIZED))
        (system-pause-check (var-get system-paused))
        (function-pause-check (is-function-paused function-name))
    )
    (asserts! (not system-pause-check) ERR-SYSTEM-PAUSED)
    (asserts! (not function-pause-check) ERR-FUNCTION-PAUSED)
    (ok has-perm)
    )
)

(define-private (is-contract-owner)
    (if (is-eq tx-sender (var-get contract-owner))
        (ok true)
        ERR-NOT-AUTHORIZED
    )
)

(define-private (is-valid-role (role uint))
    (or 
        (is-eq role ROLE-NONE)
        (is-eq role ROLE-ADMIN)
        (is-eq role ROLE-MODERATOR)
        (is-eq role ROLE-USER)
    )
)
