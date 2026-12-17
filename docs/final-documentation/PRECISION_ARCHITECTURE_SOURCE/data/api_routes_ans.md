### 2.2 ANS service (`python -m app.ans.service`, :8100, `app/ans/service.py`): 12 routes
| M | Path | file:line | Auth | Purpose / codes |
|---|---|---|---|---|
|POST|/api/v1/ans/register|service.py:123|**signed registration proof** in body (Ed25519 over the payload incl. endpoint and capabilities; nonce partial-UQ)|201 accepted / 403 with failing check|
|POST|/api/v1/ans/heartbeat|service.py:136|ControlPlaneGuard ans_heartbeat|Liveness; 400 on endpoint change|
|POST|/api/v1/ans/discover|service.py:162|**public**|Capability discovery, ranked with reasons|
|GET|/api/v1/ans/resolve/{did}|service.py:171|**public**|Endpoint, status, capabilities, DID doc|
|GET|/api/v1/ans/agents|service.py:176|**public**|Registry list|
|GET|/api/v1/ans/capabilities|service.py:188|**public**|Capability catalogue|
|GET|/api/v1/ans/agents/{did}/health|service.py:194|**public**|Probe agent endpoint now (outbound request)|
|POST|/api/v1/ans/unregister/{did}|service.py:200|ans_deregister|Deregister|
|GET|/api/v1/ans/discovery/{request_id}|service.py:219|**public**|Past query with reasons|
|POST|/api/v1/ans/sweep|service.py:229|ans_sweep|Liveness sweep|
|GET|/health|service.py:322|public|Registry stats and config|
|GET|/ready|service.py:347|public|Readiness|

The ANS reads are not covered by test_route_security_inventory.py, which only builds `app.main.create_app()`. `/agents/{did}/health` lets an anonymous caller trigger outbound probes to registered endpoints.

