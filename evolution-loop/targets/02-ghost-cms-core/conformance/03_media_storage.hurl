# S2-04: Ghost Large Media Object Storage (>4 KiB upload/read/delete + quota)
# Expects {{large_payload_b64}} (>= 6 KiB payload) supplied by conformance harness

# 1. Non-admin cannot upload media -> 403 before Wasm runs
POST {{host}}/ghost/api/admin/media/upload
Authorization: Token {{member_token}}
{
  "id": "denied-{{uid}}",
  "content_type": "text/plain",
  "data": "forbidden"
}
HTTP 403
[Asserts]
jsonpath "$.errors.role[0]" == "forbidden"

# 2. Admin uploads >4 KiB media object
POST {{host}}/ghost/api/admin/media/upload
Authorization: Token {{admin_token}}
{
  "id": "hero-{{uid}}",
  "content_type": "text/plain",
  "data": "{{large_payload_b64}}"
}
HTTP 201
[Asserts]
jsonpath "$.media" isList
jsonpath "$.media" count == 1
jsonpath "$.media[0].url" == "/ghost/api/content/media/hero-{{uid}}"
jsonpath "$.media[0].bytes" >= 6000

# 3. Public Content API fetches the >4 KiB media object intact
GET {{host}}/ghost/api/content/media/hero-{{uid}}
HTTP 200
[Asserts]
jsonpath "$.media[0].id" == "hero-{{uid}}"
jsonpath "$.media[0].data" == "{{large_payload_b64}}"
jsonpath "$.media[0].bytes" >= 6000

# 4. Admin deletes media object (refunds tenant storage quota)
DELETE {{host}}/ghost/api/admin/media/hero-{{uid}}
Authorization: Token {{admin_token}}
HTTP 204

# 5. Deleted media returns 404
GET {{host}}/ghost/api/content/media/hero-{{uid}}
HTTP 404
[Asserts]
jsonpath "$.errors.media[0]" == "not found"
