# API security review boundaries

| Area | Evidence to check |
|---|---|
| Authentication | OpenAPI document and operation requirements, anonymous alternatives, trusted identity and the actual middleware path. |
| Authorization | Operation privilege, object ownership or tenant binding, property access, and application-side enforcement. |
| Request and response | Input types and bounds, schema composition, allowed response fields, and safe error handling. |
| Resource controls | Body, pagination, concurrency, timeout, rate and GraphQL depth or cost limits. |
| Outbound requests | Declared destinations, service trust boundary and applicable destination policy. |
| Regression evidence | Scoped local fixtures, synthetic identities, expected behavior and recorded results when available. |

- [OpenAPI 3.0](https://spec.openapis.org/oas/v3.0) and [OpenAPI 3.1.2](https://spec.openapis.org/oas/v3.1.2.html)
- [GraphQL introspection](https://spec.graphql.org/September2025/#sec-Introspection)
- [FastAPI router and registration conventions](https://fastapi.tiangolo.com/tutorial/bigger-applications/)
- [OWASP API Security Top 10, 2023](https://owasp.org/API-Security/editions/2023/en/)
- [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
