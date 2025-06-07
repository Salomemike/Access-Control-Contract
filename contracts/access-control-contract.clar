(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-ALREADY-REGISTERED (err u101))
(define-constant ERR-NOT-FOUND (err u102))
(define-constant ERR-INVALID-ROLE (err u103))

(define-constant ROLE-NONE u0)
(define-constant ROLE-ADMIN u1)
(define-constant ROLE-MODERATOR u2)
(define-constant ROLE-USER u3)

(define-data-var contract-owner principal tx-sender)

(define-map user-roles 
    { user: principal } 
    { role: uint }
)

(define-map role-permissions
    { role: uint, function-name: (string-ascii 64) }
    { allowed: bool }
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

(define-public (grant-role (user principal) (new-role uint))
    (begin
        (try! (check-permission tx-sender "grant-role"))
        (asserts! (is-valid-role new-role) ERR-INVALID-ROLE)
        (map-set user-roles
            { user: user }
            { role: new-role }
        )
        (ok true)
    )
)

(define-public (revoke-role (user principal))
    (begin
        (try! (check-permission tx-sender "revoke-role"))
        (map-set user-roles
            { user: user }
            { role: ROLE-NONE }
        )
        (ok true)
    )
)

(define-public (set-permission (role uint) (function-name (string-ascii 64)) (allowed bool))
    (begin
        (try! (check-permission tx-sender "set-permission"))
        (asserts! (is-valid-role role) ERR-INVALID-ROLE)
        (map-set role-permissions
            { role: role, function-name: function-name }
            { allowed: allowed }
        )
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
        { role: ROLE-NONE }
        (map-get? user-roles { user: user })
    )
)

(define-read-only (has-permission (user principal) (function-name (string-ascii 64)))
    (let (
        (user-role (get-user-role user))
        (permission (default-to 
            { allowed: false }
            (map-get? role-permissions 
                { 
                    role: (get role user-role),
                    function-name: function-name
                }
            )
        ))
    )
    (ok (get allowed permission))
    )
)

(define-private (check-permission (user principal) (function-name (string-ascii 64)))
    (let (
        (has-perm (unwrap! (has-permission user function-name) ERR-NOT-AUTHORIZED))
    )
    (if has-perm
        (ok true)
        ERR-NOT-AUTHORIZED
    ))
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
