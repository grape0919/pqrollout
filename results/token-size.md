# JWT size by signature algorithm (Node 24.20.0)

## Token size in bytes

| payload profile | payload JSON | ES256 | RS256 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|---|---|
| minimal | 158 | 362 | 618 | 3508 | 4693 | 6451 |
| typical | 442 | 741 | 997 | 3887 | 5072 | 6830 |
| heavy | 1647 | 2347 | 2603 | 5493 | 6678 | 8436 |

## Does it fit in one browser cookie? (computed against 4096 bytes)

Cookie measured as `session=<token>; Path=/; HttpOnly; Secure; SameSite=Lax`.

| payload profile | ES256 | RS256 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|---|
| minimal | fits (410) | fits (666) | fits (3556) | **too big** (4741) | **too big** (6499) |
| typical | fits (789) | fits (1045) | fits (3935) | **too big** (5120) | **too big** (6878) |
| heavy | fits (2395) | fits (2651) | **too big** (5541) | **too big** (6726) | **too big** (8484) |

## HTTP status when sent as: Authorization: Bearer <token>

| server | payload profile | ES256 | RS256 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|---|---|
| node:http 24.20.0 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| node:http 24.20.0 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| node:http 24.20.0 (default) | heavy | 200 | 200 | 200 | 200 | 200 |
| nginx stable (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| nginx stable (default) | typical | 200 | 200 | 200 | 200 | 200 |
| nginx stable (default) | heavy | 200 | 200 | 200 | 200 | **400** |
| Apache httpd 2.4 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| Apache httpd 2.4 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| Apache httpd 2.4 (default) | heavy | 200 | 200 | 200 | 200 | **400** |
| Caddy 2 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| Caddy 2 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| Caddy 2 (default) | heavy | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | typical | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | heavy | 200 | 200 | 200 | 200 | 200 |

## HTTP status when sent as: Cookie: session=<token>

| server | payload profile | ES256 | RS256 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|---|---|
| node:http 24.20.0 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| node:http 24.20.0 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| node:http 24.20.0 (default) | heavy | 200 | 200 | 200 | 200 | 200 |
| nginx stable (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| nginx stable (default) | typical | 200 | 200 | 200 | 200 | 200 |
| nginx stable (default) | heavy | 200 | 200 | 200 | 200 | **400** |
| Apache httpd 2.4 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| Apache httpd 2.4 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| Apache httpd 2.4 (default) | heavy | 200 | 200 | 200 | 200 | **400** |
| Caddy 2 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| Caddy 2 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| Caddy 2 (default) | heavy | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | typical | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | heavy | 200 | 200 | 200 | 200 | 200 |

## HTTP status when sent as: access token in Authorization and an ID token of the same size in a cookie

| server | payload profile | ES256 | RS256 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|---|---|
| node:http 24.20.0 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| node:http 24.20.0 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| node:http 24.20.0 (default) | heavy | 200 | 200 | 200 | 200 | **431** |
| nginx stable (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| nginx stable (default) | typical | 200 | 200 | 200 | 200 | 200 |
| nginx stable (default) | heavy | 200 | 200 | 200 | 200 | **400** |
| Apache httpd 2.4 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| Apache httpd 2.4 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| Apache httpd 2.4 (default) | heavy | 200 | 200 | 200 | 200 | **400** |
| Caddy 2 (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| Caddy 2 (default) | typical | 200 | 200 | 200 | 200 | 200 |
| Caddy 2 (default) | heavy | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | minimal | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | typical | 200 | 200 | 200 | 200 | 200 |
| HAProxy LTS (default) | heavy | 200 | 200 | 200 | 200 | **431** |
