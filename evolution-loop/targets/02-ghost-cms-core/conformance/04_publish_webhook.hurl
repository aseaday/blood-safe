# S2-05: Ghost Publish Webhook via Declassification + M1 Network Flow Gate

# 1. Admin creates a draft with private internal_notes
POST {{host}}/ghost/api/admin/posts
Authorization: Token {{admin_token}}
{
  "posts": [
    {
      "title": "Webhook Release {{uid}}",
      "html": "<p>Published via webhook</p>",
      "internal_notes": "PRIVATE-WEBHOOK-SECRET-{{uid}}",
      "tags": ["webhook-{{uid}}"],
      "status": "draft"
    }
  ]
}
HTTP 201
[Captures]
wh_post_id: jsonpath "$.posts[0].id"
wh_post_slug: jsonpath "$.posts[0].slug"

# 2. Admin publishes post with notify_webhook=true -> host declassifies and delivers webhook
PUT {{host}}/ghost/api/admin/posts/{{wh_post_id}}
Authorization: Token {{admin_token}}
{
  "posts": [
    {
      "status": "published",
      "notify_webhook": true
    }
  ]
}
HTTP 200
[Asserts]
jsonpath "$.posts[0].status" == "published"
jsonpath "$.posts[0].webhook_dispatched" == true
jsonpath "$.posts[0].internal_notes" not exists
