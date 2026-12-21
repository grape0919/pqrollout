# jose releases and ML-DSA-65 (Node 26.15.0, OpenSSL 3.5.10)

sign: jose signs, node:crypto verifies. verify: node:crypto signs, jose verifies with the key.
jwks: node:crypto signs, jose verifies through a JWKS holding the AKP key.

| jose | sign | verify | jwks |
|---|---|---|---|
| 5.10.0 | no: alg ML-DSA-65 is not supported either by JOSE or your javascript runtime | no: alg ML-DSA-65 is not supported either by JOSE or your javascript runtime | no: Unsupported "alg" value for a JSON Web Key Set |
| 6.0.0 | no: given KeyObject instance cannot be used for this algorithm | no: given KeyObject instance cannot be used for this algorithm | no: Unsupported "alg" value for a JSON Web Key Set |
| 6.0.13 | no: given KeyObject instance cannot be used for this algorithm | no: given KeyObject instance cannot be used for this algorithm | no: Unsupported "alg" value for a JSON Web Key Set |
| 6.1.0 | yes | yes | yes |
| 6.1.3 | yes | yes | yes |
| 6.2.0 | yes | yes | yes |
| 6.2.4 | yes | yes | yes |
| 6.2.5 | yes | yes | yes |
| 6.2.10 | yes | yes | yes |
| 6.2.11 | yes | yes | yes |
| 6.2.19 | yes | yes | yes |
| 6.3.0 | yes | yes | yes |
| 6.3.1 | yes | yes | yes |
