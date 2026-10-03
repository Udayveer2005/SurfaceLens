# Test Target Ground Truth

This is the answer key for the Docker test target. SurfaceLens output is checked against it.
Documented = listed in `test-environment/api-target/openapi.yaml`.

| Method | Endpoint | Live? | In openapi.yaml? | Category | Expected SurfaceLens result |
|---|---|---|---|---|---|
| GET | /api/users | yes (200) | yes | Documented | Aligned |
| GET | /api/users/{id} | yes (200) | yes | Documented | Aligned (path parameter) |
| GET | /api/orders | yes (200) | yes | Documented | Aligned |
| POST | /api/orders | yes (200) | yes | Documented | Aligned (method tracked) |
| GET | /api/products | yes (200) | yes | Documented | Aligned |
| GET | /api/reports | no (404) | yes | Documented, not implemented | Documented but not observed |
| DELETE | /api/users/{id} | yes (200) | no | Undocumented method | Drift: method not in spec |
| GET | /api/v1/users | yes (200) | no | Legacy | Legacy candidate |
| GET | /api/v1/orders | yes (200) | no | Legacy | Legacy candidate |
| GET | /api/v2/users | yes (200) | no | Newer version, undocumented | Shadow/drift candidate |
| GET | /api/internal/config | yes (200) | no | Shadow | Shadow candidate |
| GET | /api/internal/metrics | yes (200) | no | Shadow | Shadow candidate |
| GET | /api/admin/debug | yes (401) | no | Shadow, protected | Shadow candidate, auth required |
| GET | /api/mobile/profile | yes (200) | no | JS-only | Shadow candidate, found via JavaScript |
| GET | /api/mobile/settings | yes (200) | no | JS-only (built from a variable) | Shadow candidate, hard JS case |
| GET | /api/promo/banner | no (404) | no | Dead JS reference | Must NOT be reported as a live API |
| GET | /health | yes (200) | no | Benign undocumented | Undocumented, low priority |

## Hard cases to watch
- `/api/admin/debug` returns 401, so it must not be dropped for not being 200.
- `/api/mobile/settings` is built as `API_BASE + "/mobile/settings"`, so a plain `/api/...` text search misses it.
- `/api/promo/banner` is referenced in JS but the server returns 404.
- `/api/reports` is documented but not implemented.