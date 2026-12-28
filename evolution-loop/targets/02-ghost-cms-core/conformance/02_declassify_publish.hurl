# S2-03: Ghost Draft -> Published Controlled Declassification Projection

# 1. Admin creates a draft with private fields (internal_notes, mobiledoc)
POST {{host}}/ghost/api/admin/posts
Authorization: Token {{admin_token}}
{
  "posts": [
    {
      "title": "Launch Announcement {{uid}}",
      "html": "<p>Hello Ghost on Aegis!</p>",
      "mobiledoc": "{\"version\":\"0.3.1\",\"secret\":\"editor-only\"}",
      "internal_notes": "DO-NOT-LEAK-{{uid}}",
      "tags": ["release-{{uid}}", "aegis"],
      "status": "draft"
    }
  ]
}
HTTP 201
[Captures]
post_id: jsonpath "$.posts[0].id"
post_slug: jsonpath "$.posts[0].slug"

# 2. Before publishing, Content API returns 404 for the slug
GET {{host}}/ghost/api/content/posts/slug/{{post_slug}}
HTTP 404

# 3. Admin publishes the draft (triggers host-enforced declassification projection)
PUT {{host}}/ghost/api/admin/posts/{{post_id}}
Authorization: Token {{admin_token}}
{
  "posts": [
    {
      "status": "published"
    }
  ]
}
HTTP 200
[Asserts]
jsonpath "$.posts[0].id" == "{{post_id}}"
jsonpath "$.posts[0].status" == "published"
jsonpath "$.posts[0].published_at" matches "^\\d{4}-\\d{2}-\\d{2}T"

# 4. Public Content API now returns the published post with ONLY whitelisted public fields
GET {{host}}/ghost/api/content/posts/slug/{{post_slug}}
HTTP 200
[Asserts]
jsonpath "$.posts" isList
jsonpath "$.posts" count == 1
jsonpath "$.posts[0].id" == "{{post_id}}"
jsonpath "$.posts[0].slug" == "{{post_slug}}"
jsonpath "$.posts[0].title" == "Launch Announcement {{uid}}"
jsonpath "$.posts[0].html" == "<p>Hello Ghost on Aegis!</p>"
jsonpath "$.posts[0].tags" contains "release-{{uid}}"
jsonpath "$.posts[0].published_at" matches "^\\d{4}-\\d{2}-\\d{2}T"
jsonpath "$.posts[0].internal_notes" not exists
jsonpath "$.posts[0].mobiledoc" not exists

# 5. Public Content tags endpoint reflects published tags
GET {{host}}/ghost/api/content/tags
HTTP 200
[Asserts]
jsonpath "$.tags" isList
jsonpath "$.tags" contains "release-{{uid}}"
