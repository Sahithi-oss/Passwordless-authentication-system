$ErrorActionPreference = "Stop"

$baseUrl = "http://localhost:8080/api"
$runId = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$emailA = "verify.userA.$runId@aegiskey.test"
$emailB = "verify.userB.$runId@aegiskey.test"
$pass = "VerifyPass#2026!"

$results = @()

function Record-Check($name, $passed, $detail) {
    $status = if ($passed) { "PASS" } else { "FAIL" }
    Write-Host "[$status] $name -- $detail"
    $script:results += [PSCustomObject]@{ Check = $name; Status = $status; Detail = $detail }
}

function Invoke-ApiJson($method, $path, $session, $bodyObj) {
    $uri = "$baseUrl$path"
    $params = @{
        Uri             = $uri
        Method          = $method
        WebSession      = $session
        ContentType     = "application/json"
        UseBasicParsing = $true
    }
    if ($null -ne $bodyObj) {
        $params.Body = ($bodyObj | ConvertTo-Json -Depth 6 -Compress)
    }
    try {
        $resp = Invoke-WebRequest @params
        return [PSCustomObject]@{
            StatusCode = [int]$resp.StatusCode
            Body       = if ($resp.Content) { $resp.Content | ConvertFrom-Json } else { $null }
            Raw        = $resp.Content
        }
    } catch {
        $webResp = $_.Exception.Response
        $code = if ($webResp) { [int]$webResp.StatusCode } else { 0 }
        $raw = ""
        if ($webResp) {
            $reader = New-Object System.IO.StreamReader($webResp.GetResponseStream())
            $raw = $reader.ReadToEnd()
        }
        return [PSCustomObject]@{
            StatusCode = $code
            Body       = $null
            Raw        = $raw
        }
    }
}

Write-Host "=== Phase 5 API Verification Script (runId=$runId) ==="

$sessionA = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$sessionB = New-Object Microsoft.PowerShell.Commands.WebRequestSession

# Register userA and userB
$regA = Invoke-ApiJson "POST" "/auth/register" $sessionA @{
    displayName = "Verify User A"; email = $emailA; password = $pass; confirmPassword = $pass
}
$regB = Invoke-ApiJson "POST" "/auth/register" $sessionB @{
    displayName = "Verify User B"; email = $emailB; password = $pass; confirmPassword = $pass
}
Record-Check "Register userA and userB" ($regA.StatusCode -eq 201 -and $regB.StatusCode -eq 201) "userA=$($regA.StatusCode), userB=$($regB.StatusCode)"

# 1. userA PUT /api/vault/meta
$putMeta = Invoke-ApiJson "PUT" "/vault/meta" $sessionA @{
    kdfSalt       = "MTIzNDU2Nzg5MDEyMzQ1Ng"
    kdfIterations = 600000
    keyCheckBlob  = "9s8d7f6g5h4j3k2l1m0n9o8p7q6r5s4t"
    keyCheckIv    = "MTIzNDU2Nzg5MDEy"
}
Record-Check "userA PUT /api/vault/meta" ($putMeta.StatusCode -eq 200 -and $putMeta.Body.initialized -eq $true) "HTTP $($putMeta.StatusCode)"

# 2. userA POST /api/vault/credentials
$postCred = Invoke-ApiJson "POST" "/vault/credentials" $sessionA @{
    rpId          = "localhost"
    credentialId  = "verify-cred-$runId-0001"
    displayName   = "alice@demo.local"
    nickname      = "Verify Key"
    encryptedBlob = "9s8d7f6g5h4j3k2l1m0n9o8p7q6r5s4t"
    iv            = "MTIzNDU2Nzg5MDEy"
    signCount     = 0
    deviceLabel   = "Verify Script"
}
$credId = if ($postCred.Body) { $postCred.Body.id } else { $null }
Record-Check "userA POST /api/vault/credentials" ($postCred.StatusCode -eq 201 -and $null -ne $credId) "HTTP $($postCred.StatusCode), id=$credId"

# 3. userA GET /api/vault/credentials
$getCredsA = Invoke-ApiJson "GET" "/vault/credentials" $sessionA $null
Record-Check "userA GET /api/vault/credentials" ($getCredsA.StatusCode -eq 200 -and $getCredsA.Body.Count -eq 1) "HTTP $($getCredsA.StatusCode), count=$($getCredsA.Body.Count)"

# 4. userB sees empty list
$getCredsB = Invoke-ApiJson "GET" "/vault/credentials" $sessionB $null
Record-Check "userB GET /api/vault/credentials sees empty list" ($getCredsB.StatusCode -eq 200 -and $getCredsB.Body.Count -eq 0) "HTTP $($getCredsB.StatusCode), count=$($getCredsB.Body.Count)"

# 5. userB trying GET, PUT, DELETE on userA's credential by ID
$bGetById = Invoke-ApiJson "GET" "/vault/credentials/$credId" $sessionB $null
$bPutById = Invoke-ApiJson "PUT" "/vault/credentials/$credId" $sessionB @{ nickname = "Hacked" }
$bDelById = Invoke-ApiJson "DELETE" "/vault/credentials/$credId" $sessionB $null
Record-Check "userB GET /api/vault/credentials/{id} blocked (expect 403/404)" ($bGetById.StatusCode -in @(403, 404)) "HTTP $($bGetById.StatusCode)"
Record-Check "userB PUT /api/vault/credentials/{id} blocked (expect 403/404)" ($bPutById.StatusCode -in @(403, 404)) "HTTP $($bPutById.StatusCode)"
Record-Check "userB DELETE /api/vault/credentials/{id} blocked (expect 403/404)" ($bDelById.StatusCode -in @(403, 404)) "HTTP $($bDelById.StatusCode)"

# 6. POST containing plaintext fields ("privateKeyJwk", "d", "kty") rejected
$badPrivateKeyJwk = Invoke-ApiJson "POST" "/vault/credentials" $sessionA @{
    rpId = "localhost"; credentialId = "bad-jwk-$runId-001"; displayName = "x"; encryptedBlob = "9s8d7f6g5h4j3k2l1m0n9o8p7q6r5s4t"; iv = "MTIzNDU2Nzg5MDEy"; privateKeyJwk = @{ kty = "EC"; d = "secret" }
}
$badD = Invoke-ApiJson "POST" "/vault/credentials" $sessionA @{
    rpId = "localhost"; credentialId = "bad-d-$runId-001"; displayName = "x"; encryptedBlob = "9s8d7f6g5h4j3k2l1m0n9o8p7q6r5s4t"; iv = "MTIzNDU2Nzg5MDEy"; d = "secret"
}
$badKty = Invoke-ApiJson "POST" "/vault/credentials" $sessionA @{
    rpId = "localhost"; credentialId = "bad-kty-$runId-001"; displayName = "x"; encryptedBlob = "9s8d7f6g5h4j3k2l1m0n9o8p7q6r5s4t"; iv = "MTIzNDU2Nzg5MDEy"; kty = "EC"
}
Record-Check "POST with plaintext fields (privateKeyJwk, d, kty) rejected" ($badPrivateKeyJwk.StatusCode -eq 400 -and $badD.StatusCode -eq 400 -and $badKty.StatusCode -eq 400) "privateKeyJwk=$($badPrivateKeyJwk.StatusCode), d=$($badD.StatusCode), kty=$($badKty.StatusCode)"

# 7. Oversized payload and unknown field rejected
$hugeBlob = "A" * 30000
$oversized = Invoke-ApiJson "POST" "/vault/credentials" $sessionA @{
    rpId = "localhost"; credentialId = "bad-size-$runId-001"; displayName = "x"; encryptedBlob = $hugeBlob; iv = "MTIzNDU2Nzg5MDEy"
}
$unknownField = Invoke-ApiJson "POST" "/vault/credentials" $sessionA @{
    rpId = "localhost"; credentialId = "bad-unk-$runId-001"; displayName = "x"; encryptedBlob = "9s8d7f6g5h4j3k2l1m0n9o8p7q6r5s4t"; iv = "MTIzNDU2Nzg5MDEy"; unexpectedField = "nope"
}
Record-Check "Oversized payload rejected" ($oversized.StatusCode -eq 400) "HTTP $($oversized.StatusCode)"
Record-Check "Unknown field rejected" ($unknownField.StatusCode -eq 400) "HTTP $($unknownField.StatusCode)"

# 8. userA DELETE /api/vault/credentials/{id}
$delA = Invoke-ApiJson "DELETE" "/vault/credentials/$credId" $sessionA $null
Record-Check "userA DELETE /api/vault/credentials/{id}" ($delA.StatusCode -eq 200) "HTTP $($delA.StatusCode)"

# Cleanup ONLY our own test users via psql
$psql = "C:\Program Files\PostgreSQL\18\bin\psql.exe"
if (Test-Path $psql) {
    $env:PGPASSWORD = if ($env:DB_PASSWORD) { $env:DB_PASSWORD } else { "Siliconlabs@11" }
    & $psql -h localhost -p 5432 -U postgres -d fido2_auth_db -c "DELETE FROM users WHERE email IN ('$emailA', '$emailB');" | Out-Null
    Write-Host "Cleaned up test users: $emailA, $emailB"
}

Write-Host "`nSummary:"
$results | Format-Table -AutoSize
