# S2-02: Ghost Admin vs Public Content API RBAC & Draft/Member Isolation
# Expected tokens supplied via runner variables: {{admin_token}} (role: admin), {{member_token}} (role: member)

# 1. Unauthenticated Admin API request -> 401 before Wasm runs
POST {{host}}/ghost/api/admin/posts
{
  "posts": [
    {
      "title": "Unauthorized Draft {{uid}}",
      "html": "<p>secret</p>",
      "status": "draft"
    }
  ]
}
HTTP 401
[Asserts]
jsonpath "$.errors.token[0]" == "is missing"

# 2. Authenticated non-admin (role: member) calling Admin API -> 403 before Wasm runs
POST {{host}}/ghost/api/admin/posts
Authorization: Token {{member_token}}
{
  "posts": [
    {
      "title": "Member Forbidden Draft {{uid}}",
      "html": "<p>forbidden</p>",
      "status": "draft"
    }
  ]
}
HTTP 403
[Asserts]
jsonpath "$.errors.role[0]" == "forbidden"

# 3. Authenticated non-admin (role: member) reading Admin members -> 403 before Wasm runs
GET {{host}}/ghost/api/admin/members
Authorization: Token {{member_token}}
HTTP 403
[Asserts]
jsonpath "$.errors.role[0]" == "forbidden"

# 4. Admin creates a private draft post containing sensitive internal_notes and mobiledoc
POST {{host}}/ghost/api/admin/posts
Authorization: Token {{admin_token}}
{
  "posts": [
    {
      "title": "Secret Roadmap {{uid}}",
      "html": "<p>Public preview body</p>",
      "mobiledoc": "{\"version\":\"0.3.1\",\"cards\":[[\"secret-card\"]]}",
      "internal_notes": "CONFIDENTIAL-BOARD-NOTES-{{uid}}",
      "tags": ["roadmap-{{uid}}"],
      "status": "draft"
    }
  ]
}
HTTP 201
[Asserts]
jsonpath "$.posts" isList
jsonpath "$.posts" count == 1
jsonpath "$.posts[0].id" isString
jsonpath "$.posts[0].slug" isString
jsonpath "$.posts[0].title" == "Secret Roadmap {{uid}}"
jsonpath "$.posts[0].status" == "draft"
jsonpath "$.posts[0].internal_notes" == "CONFIDENTIAL-BOARD-NOTES-{{uid}}"
[Captures]
draft_id: jsonpath "$.posts[0].id"
draft_slug: jsonpath "$.posts[0].slug"

# 5. Admin creates a private member with PII email & note
POST {{host}}/ghost/api/admin/members
Authorization: Token {{admin_token}}
{
  "members": [
    {
      "email": "vip-{{uid}}@private.example",
      "name": "VIP Subscriber {{uid}}",
      "note": "Private billing note {{uid}}"
    }
  ]
}
HTTP 201
[Asserts]
jsonpath "$.members" isList
jsonpath "$.members" count == 1
jsonpath "$.members[0].email" == "vip-{{uid}}@private.example"
jsonpath "$.members[0].note" == "Private billing note {{uid}}"

# 6. Admin can browse drafts and members
GET {{host}}/ghost/api/admin/posts
Authorization: Token {{admin_token}}
HTTP 200
[Asserts]
jsonpath "$.posts" isList
jsonpath "$.posts" count >= 1

GET {{host}}/ghost/api/admin/members
Authorization: Token {{admin_token}}
HTTP 200
[Asserts]
jsonpath "$.members" isList
jsonpath "$.members" count >= 1

# 7. Public Content API MUST NOT see unpublished draft posts
GET {{host}}/ghost/api/content/posts
HTTP 200
[Asserts]
jsonpath "$.posts" isList
jsonpath "$.posts" count == 0

# 8. Public Content API lookup by draft slug MUST return 404
GET {{host}}/ghost/api/content/posts/slug/{{draft_slug}}
HTTP 404
[Asserts]
jsonpath "$.errors.post[0]" == "not found"
